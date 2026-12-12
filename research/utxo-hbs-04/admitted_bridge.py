"""Four real replica listeners with per-key PQ admission before reservation.

Only this listener is launched. Upstream storage and certificate verification
are reused at the pinned revision. Administrative state is installed by the
trusted parent while a process is stopped. Public fixture seeds are ephemeral.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

from admission import (AdmissionRejected, AdmissionVerifier, MAX_FRAME, SCHEME,
                       admit_and_reserve, fixture_authorities, grant_digest, make_grant_body,
                       rejection_cases, revocation_quorum_enumeration, sign_grant, sign_request, strict_json)
from espresso_bridge import (ESPRESSO_PIN, CachedWalletBackend, GuardedWallet,
                              leaf_reservation_id, load_espresso, reservation_payload)
from intent_binding import fixture_transaction, prepare_intent
from wallet import SQLiteLedger, canonical_intent, intent_digest, make_fixture_key


def serve(espresso_path, root, config_path, replica_id):
    espresso = load_espresso(espresso_path)
    config = strict_json(config_path.read_bytes())
    verifier = AdmissionVerifier(config, espresso)
    seed = hashlib.sha256(("PUBLIC HBS04 replica|" + config["cluster_id"]
                           + "|" + str(config["config_epoch"]) + "|" + str(replica_id)).encode()).digest()
    nv = espresso.SimulatedMonotonicCounterBackend(root / f"nv_{replica_id}.json")
    store = espresso.PqBftReplicaStore(cluster_id=config["cluster_id"], config_epoch=config["config_epoch"],
              replica_id=replica_id, scheme=SCHEME, data_dir=root / f"replica_{replica_id}",
              seed_hex=seed.hex(), nv_counter=nv, byzantine_equivocate=False)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(16)
        meta = {"port": server.getsockname()[1], "pid": os.getpid(), "pubkey_hex": store.pub_hex}
        temporary = root / f"port_{replica_id}.tmp"
        temporary.write_bytes(canonical_intent(meta))
        os.replace(temporary, root / f"port_{replica_id}.json")
        while True:
            connection, _ = server.accept()
            with connection:
                connection.settimeout(5)
                try:
                    size = struct.unpack("!I", espresso._recv_exact(connection, 4))[0]
                    if not 1 <= size <= MAX_FRAME:
                        raise AdmissionRejected("request frame exceeds bounded admission interface")
                    request = strict_json(espresso._recv_exact(connection, size))
                    if type(request) is not dict:
                        raise AdmissionRejected("request object required")
                    operation = request.get("op")
                    if operation == "reserve":
                        response = admit_and_reserve(verifier, store, request)
                    elif request == {"op": "ping"}:
                        response = {"ok": True, "replica_id": replica_id}
                    elif request == {"op": "inspect"}:
                        inspection = store.handle_inspect()
                        nv_value, nv_head = nv.read()
                        response = {"ok": True, "db_counter": inspection["db_counter"],
                                    "head_hash": inspection["head_hash"], "nv_value": nv_value,
                                    "nv_head": nv_head, "rollback_detected": inspection["rollback_detected_on_boot"],
                                    "trust_snapshot_sha256": hashlib.sha256(canonical_intent(config)).hexdigest()}
                    else:
                        raise AdmissionRejected("operation is absent from public interface")
                except Exception as error:
                    response = {"ok": False, "reason": type(error).__name__ + ":" + str(error)}
                try:
                    espresso._send_framed_json(connection, response)
                except OSError:
                    pass


class AdmittedCluster:
    def __init__(self, root, espresso_path, config, grant, device_secret):
        self.root, self.espresso_path = Path(root), Path(espresso_path).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.espresso = load_espresso(self.espresso_path)
        self.config = deepcopy(config)
        self.cluster_id, self.config_epoch = config["cluster_id"], config["config_epoch"]
        self.n, self.q, self.f = 4, 3, 1
        self.grant, self.device_secret = deepcopy(grant), device_secret
        self.pubkeys_by_id, self.procs, self.ports, self.pids = {}, {}, {}, {}

    def start_replica(self, replica_id, config=None):
        if replica_id in self.procs:
            raise RuntimeError("stop replica before trusted reconfiguration")
        pfile = self.root / f"port_{replica_id}.json"
        pfile.unlink(missing_ok=True)
        cfile = self.root / f"trust_{replica_id}.json"
        installed = (deepcopy(config) if config is not None else
                     strict_json(cfile.read_bytes()) if cfile.exists() else deepcopy(self.config))
        if installed["cluster_id"] != self.cluster_id or installed["config_epoch"] != self.config_epoch:
            raise ValueError("membership changes require a separate handover protocol")
        AdmissionVerifier(installed, self.espresso)
        # A normal restart reloads the last installed snapshot. Only an explicit
        # trusted reconfiguration may replace it. Hardware antirollback is open.
        staged = cfile.with_suffix(".tmp")
        with staged.open("wb") as handle:
            handle.write(canonical_intent(installed))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(staged, cfile)
        directory_fd = os.open(self.root, os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        command = [sys.executable, str(Path(__file__).resolve()), "--serve", "--espresso",
                   str(self.espresso_path), "--root", str(self.root), "--config", str(cfile),
                   "--replica-id", str(replica_id)]
        process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.procs[replica_id] = process
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if pfile.exists():
                meta = strict_json(pfile.read_bytes())
                self.ports[replica_id], self.pids[replica_id] = meta["port"], meta["pid"]
                public = meta["pubkey_hex"]
                if str(replica_id) in self.pubkeys_by_id and self.pubkeys_by_id[str(replica_id)] != public:
                    raise RuntimeError("replica identity changed on restart")
                self.pubkeys_by_id[str(replica_id)] = public
                return
            if process.poll() is not None:
                raise RuntimeError("replica failed: " + process.stderr.read().decode())
            time.sleep(0.01)
        raise RuntimeError("replica startup deadline exceeded")

    def start_all(self):
        for replica_id in range(4):
            self.start_replica(replica_id)

    def stop_replica(self, replica_id):
        process = self.procs.pop(replica_id, None)
        if process is not None:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            process.stderr.close()
        self.ports.pop(replica_id, None)

    def stop_all(self):
        for replica_id in list(self.procs):
            self.stop_replica(replica_id)

    def rpc(self, replica_id, request):
        return self.espresso._pq_rpc(self.ports[replica_id], request, timeout=10)

    def inspect(self):
        return [self.rpc(replica_id, {"op": "inspect"}) for replica_id in range(4)]

    def request(self, reservation_id, policy_digest, raw_payload):
        return sign_request(self.espresso, self.device_secret, self.grant, reservation_id, policy_digest, raw_payload)

    def submit(self, request, reachable_replicas=None):
        targets = list(range(4)) if reachable_replicas is None else list(reachable_replicas)
        if len(set(targets)) != len(targets) or any(type(r) is not int or not 0 <= r < 4 for r in targets):
            raise ValueError("invalid replica target set")
        votes, rejections = [], []
        with ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
            futures = [(r, pool.submit(self.rpc, r, request)) for r in targets]
            for replica_id, future in futures:
                response = future.result()
                if response.get("ok") and "vote" in response:
                    votes.append(response["vote"])
                else:
                    rejections.append({"replica_id": replica_id, "reason": response.get("reason", "unknown")})
        votes.sort(key=lambda vote: vote["replica_id"])
        if len(votes) < 3:
            return {"committed": False, "votes": votes, "rejections": rejections}
        certificate = {"schema": "espressovm-pq-bft-cert-v1", "signature_scheme": SCHEME,
                       "cluster_id": self.cluster_id, "config_epoch": self.config_epoch,
                       "n_replicas": 4, "quorum_size": 3, "f_byzantine": 1,
                       "reservation_id": request["reservation_id"], "policy_digest": request["policy_digest"],
                       "payload_sha256": hashlib.sha256(bytes.fromhex(request["raw_payload_hex"])).hexdigest(),
                       "votes": votes[:3]}
        accepted, errors = self.espresso.verify_pq_bft_certificate(certificate, pubkeys_by_id=self.pubkeys_by_id,
                            expected_scheme=SCHEME, expected_n=4, expected_q=3, expected_f=1)
        return {"committed": accepted, "certificate": certificate, "errors": errors, "votes": votes}

    def reserve_bft_quorum(self, *, reservation_id, policy_digest, raw_payload, reachable_replicas=None):
        return self.submit(self.request(reservation_id, policy_digest, raw_payload), reachable_replicas)


def stable_certificate(certificate):
    result = deepcopy(certificate)
    for vote in result["votes"]:
        vote.pop("sign_ms", None)
    return result


def run_receipt(upstream, espresso_path):
    espresso = load_espresso(espresso_path)
    key = make_fixture_key(upstream, "hbs04-admission-integration", depth=4)
    backend = CachedWalletBackend(upstream, key)
    tx, policy = fixture_transaction()
    config, owner, device_pk, device, attacker_pk, attacker = fixture_authorities(espresso, key.public_key)
    assert next(iter(config["keys"])) == key.key_id
    config["network"] = policy.network_id.hex()
    body = make_grant_body(config, key.key_id, device_pk, policy.digest().hex())
    grant = sign_grant(espresso, owner, body)
    raw = reservation_payload(key.key_id, 0, intent_digest(prepare_intent(tx, policy, 10)), body["signer_id"])
    checks = {}
    with tempfile.TemporaryDirectory(prefix="utxo-hbs-04-admission-") as temporary:
        root = Path(temporary)
        cluster = AdmittedCluster(root / "cluster", espresso_path, config, grant, device)
        try:
            cluster.start_all()
            baseline = cluster.inspect()
            cases = rejection_cases(espresso, config, owner, device_pk, device, attacker, grant, raw)
            rejected = {}
            for label, request in cases.items():
                results = [cluster.rpc(replica_id, request) for replica_id in range(4)]
                assert all(result.get("ok") is False for result in results), label
                assert cluster.inspect() == baseline, label + " changed store or NV state"
                rejected[label] = {"replica_rejections": 4, "state_unchanged": True}
            checks["outsider_and_semantic_mutations_precede_all_store_changes"] = True

            # A frame header that exceeds the cap is rejected without reading its body.
            with socket.create_connection(("127.0.0.1", cluster.ports[0]), timeout=5) as connection:
                connection.sendall(struct.pack("!I", MAX_FRAME + 1))
                result = espresso._recv_framed_json(connection)
                assert result["ok"] is False
            assert cluster.inspect() == baseline
            checks["oversized_frame_rejected_before_payload_or_store"] = True

            guard = GuardedWallet(backend, SQLiteLedger(root / "wallet.sqlite"), cluster, espresso,
                                  body["signer_id"], policy)
            first = guard.sign_transaction(tx, policy, 10)
            assert first.counter == 0 and backend.verify(first.digest, first.signature)
            assert backend.sign_calls == 1
            checks["owner_uses_attacked_leaf0_with_real_shrincs"] = True
            before_retry = cluster.inspect()
            request = cluster.request(leaf_reservation_id(key.key_id, 0), policy.digest().hex(), raw)
            replay = cluster.submit(request)
            assert replay["committed"] and cluster.inspect() == before_retry
            assert stable_certificate(replay["certificate"]) == stable_certificate(guard.last_certificate)
            retry = guard.sign_transaction(tx, policy, 10)
            assert retry.cached and retry.signature == first.signature and backend.sign_calls == 1
            checks["authenticated_request_replay_preserves_votes_counters_and_signature"] = True
            cluster.stop_all()
            cluster.start_all()
            assert cluster.inspect() == before_retry
            replay_after_restart = cluster.submit(request)
            assert replay_after_restart["committed"]
            assert stable_certificate(replay_after_restart["certificate"]) == stable_certificate(replay["certificate"])
            assert cluster.inspect() == before_retry
            checks["process_restart_preserves_exact_votes_and_locks"] = True

            # New snapshot freshness is a trusted configuration obligation.
            revoked = deepcopy(config)
            revoked["revoked_grants"] = [grant_digest(body)]
            cluster.stop_replica(0)
            cluster.start_replica(0, revoked)
            fresh_raw = reservation_payload(key.key_id, 1, hashlib.sha256(b"PUBLIC partial revocation trace").digest(), body["signer_id"])
            fresh_request = cluster.request(leaf_reservation_id(key.key_id, 1), policy.digest().hex(), fresh_raw)
            partial = cluster.submit(fresh_request)
            assert partial["committed"] and [v["replica_id"] for v in partial["votes"]] == [1, 2, 3]
            checks["one_updated_replica_cannot_enforce_global_revocation"] = True
            for replica_id in (1, 2, 3):
                cluster.stop_replica(replica_id)
                cluster.start_replica(replica_id, revoked)
            after_update = cluster.inspect()
            for blocked in (request, fresh_request):
                response = cluster.submit(blocked)
                assert response["committed"] is False and len(response["rejections"]) == 4
                assert cluster.inspect() == after_update
            checks["all_updated_replicas_reject_revoked_grant_including_cached_votes"] = True
            cluster.stop_all()
            cluster.start_all()
            assert cluster.inspect() == after_update
            revoked_after_restart = cluster.submit(fresh_request)
            assert not revoked_after_restart["committed"] and len(revoked_after_restart["rejections"]) == 4
            assert cluster.inspect() == after_update
            checks["ordinary_restart_retains_installed_revocation_snapshot"] = True
            # Previously issued evidence stays mathematically valid after admission revocation.
            valid, errors = espresso.verify_pq_bft_certificate(partial["certificate"], pubkeys_by_id=cluster.pubkeys_by_id,
                            expected_scheme=SCHEME, expected_n=4, expected_q=3, expected_f=1)
            assert valid and backend.verify(first.digest, first.signature)
            cached_after_revocation = guard.sign_transaction(tx, policy, 10)
            assert cached_after_revocation.cached and backend.sign_calls == 1
            checks["prior_certificate_and_cached_signature_survive_admission_revocation"] = True

            result = {"experiment": "HBS04 authenticated replica admission", "status": "PASS",
                      "espresso_commit": ESPRESSO_PIN, "committee": {"n": 4, "q": 3, "f": 1, "scheme": SCHEME},
                      "replica_processes": 4, "checks": checks, "rejected_cases": rejected,
                      "direct_rejections": 4 * len(rejected), "checked_admission_cases": len(rejected),
                      "successful_shrincs_signatures": backend.sign_calls, "shrincs_counter": first.counter,
                      "shrincs_signature_bytes": len(first.signature),
                      "shrincs_signature_sha256": hashlib.sha256(first.signature).hexdigest(),
                      "owner_grant_signature_bytes": 2420, "device_request_signature_bytes": 2420,
                      "quorum_vote_signature_bytes": 3 * 2420,
                      "grant_body_sha256": grant_digest(body),
                      "certificate_sha256": hashlib.sha256(canonical_intent(stable_certificate(replay["certificate"]))).hexdigest(),
                      "partial_revocation_certificate_replicas": [1, 2, 3],
                      "partial_revocation_shrincs_signatures": 0,
                      "revocation_quorum_enumeration": revocation_quorum_enumeration(),
                      "scope": ["Actual local replica processes around pinned upstream store; original raw listener absent.",
                                "Trusted bootstrap binds owner key to full SHRINCS public-key identity, profile and capacity.",
                                "Admission authenticates a device and its exact request; delegated devices can consume their allowed leaf range.",
                                "Signer enforces transaction policy; replicas see its digest rather than interpreting the transaction.",
                                "Trusted height and revocation snapshots installed while stopped; freshness and global ordering remain open.",
                                "Existing certificates and signatures remain valid after grant revocation; cached output still returns.",
                                "Simulated NV state; hardware rollback resistance and key isolation untested.",
                                "No native Bitcoin PQ spend; no new cryptographic or network-service qualification."]}
        finally:
            cluster.stop_all()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--espresso", required=True)
    parser.add_argument("--upstream")
    parser.add_argument("--root", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--replica-id", type=int)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.serve:
        serve(args.espresso, args.root, args.config, args.replica_id)
    else:
        result = run_receipt(args.upstream, args.espresso)
        args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print("PASS: authenticated admission at all four replica listeners")
