"""Bind HBS02 reservations to EspressoVM's pinned ML-DSA certificate service.

Four real loopback replica processes sign reservation evidence. A cooperating
wallet holds SHRINCS keys and a persistent local ledger. Replica NV storage is
simulated. This experiment neither deploys an Espresso spending script nor
protects a key holder who bypasses the guarded wallet or restores all its state.
"""
from copy import deepcopy
from dataclasses import replace
import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from cached_signer import CachedSigner, build_cache
from intent_binding import fixture_transaction, prepare_intent, published_vector

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "utxo-hbs-02"))
from wallet import (CTX, SHRINCSBackend, SQLiteLedger, Wallet, canonical_intent,
                    intent_digest, make_fixture_key)

ESPRESSO_PIN = "07cb0048101ba7749f17a1217bd5df0972eab818"
CLUSTER = "utxo-hbs-03-public-fixture"
EPOCH = 1


class CertificateRejected(RuntimeError):
    pass


def load_espresso(path):
    path = Path(path).resolve()
    def git(*args):
        return subprocess.check_output(["git", "-C", str(path), *args], text=True).strip()
    if git("rev-parse", "HEAD") != ESPRESSO_PIN or git("status", "--porcelain"):
        raise ValueError("EspressoVM checkout must be clean and pinned")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(path / "src"))
    module = importlib.import_module("espressovm.pq_bft_disclosure")
    if Path(module.__file__).resolve() != path / "src/espressovm/pq_bft_disclosure.py":
        raise ValueError("unexpected EspressoVM module")
    return module


def canonical_hash_hex(value):
    if type(value) is not str or len(value) != 64:
        raise ValueError("hash identity requires canonical 32-byte hex")
    decoded = bytes.fromhex(value)
    if len(decoded) != 32 or decoded.hex() != value:
        raise ValueError("hash identity requires canonical lowercase hex")
    return decoded


def leaf_reservation_id(key_id, counter):
    key_bytes = canonical_hash_hex(key_id)
    if type(counter) is not int or not 0 <= counter < 2**64:
        raise ValueError("invalid counter")
    return hashlib.sha256(b"UTXO-HBS-03/SHRINCS-v0.2.0/leaf\0"
                          + key_bytes + counter.to_bytes(8, "big")).hexdigest()


def reservation_payload(key_id, counter, digest, signer_id):
    if type(digest) is not bytes or len(digest) != 32:
        raise ValueError("invalid intent digest")
    canonical_hash_hex(signer_id)
    leaf_reservation_id(key_id, counter)
    return canonical_intent({"schema": "utxo-hbs-03-leaf-request-v1", "key_id": key_id,
                            "counter": counter, "intent_digest": digest.hex(),
                            "signer_id": signer_id})


class CachedWalletBackend(SHRINCSBackend):
    def __init__(self, upstream, key):
        super().__init__(upstream, key)
        self.cached = CachedSigner(upstream, key.secret_key, key.public_key,
                                   build_cache(self.s, key.secret_key, key.public_key))
        self.sign_calls = 0

    def sign(self, digest, counter):
        self.sign_calls += 1
        if counter is None:
            return super().sign(digest, counter)
        return self.cached.sign(digest, CTX, counter)


class GuardedWallet:
    """Assumed trusted signer boundary with pinned committee and local consumed state."""
    def __init__(self, backend, ledger, cluster, espresso, signer_id, policy):
        self.wallet = Wallet(backend, ledger)
        self.backend, self.cluster, self.espresso = backend, cluster, espresso
        self.signer_id = signer_id
        self.pubkeys = dict(cluster.pubkeys_by_id)
        self.cluster_id, self.epoch = cluster.cluster_id, cluster.config_epoch
        self.provisioned_policy_digest = policy.digest().hex()
        self.last_certificate = None

    def check_certificate(self, cert, claim, policy_digest):
        payload = reservation_payload(claim.key_id, claim.counter, claim.digest, self.signer_id)
        expected = {"schema": "espressovm-pq-bft-cert-v1", "signature_scheme": "ML-DSA-44",
                    "cluster_id": self.cluster_id, "config_epoch": self.epoch,
                    "n_replicas": 4, "quorum_size": 3, "f_byzantine": 1,
                    "reservation_id": leaf_reservation_id(claim.key_id, claim.counter),
                    "policy_digest": policy_digest,
                    "payload_sha256": hashlib.sha256(payload).hexdigest()}
        if type(cert) is not dict or any(cert.get(k) != v for k, v in expected.items()):
            raise CertificateRejected("certificate context differs from exact reservation")
        if any(type(cert[k]) is not int for k in ("config_epoch", "n_replicas", "quorum_size", "f_byzantine")):
            raise CertificateRejected("noncanonical certificate integer")
        if type(cert.get("votes")) is not list or any(type(v) is not dict for v in cert["votes"]):
            raise CertificateRejected("malformed vote collection")
        try:
            verified, errors = self.espresso.verify_pq_bft_certificate(
                cert, pubkeys_by_id=self.pubkeys, expected_scheme="ML-DSA-44",
                expected_n=4, expected_q=3, expected_f=1)
        except (ValueError, TypeError, KeyError, OverflowError) as error:
            raise CertificateRejected("malformed certificate") from error
        if not verified:
            raise CertificateRejected("invalid certificate: " + ",".join(errors))

    def sign_transaction(self, tx, policy, height, reachable=None, certificate_filter=None):
        if policy.digest().hex() != self.provisioned_policy_digest:
            raise CertificateRejected("request substituted the provisioned owner policy")
        intent = prepare_intent(tx, policy, height)
        def hook(phase, claim):
            if phase != "after_reserve":
                return
            if claim.counter is None:
                raise CertificateRejected("this bridge experiment requires a stateful reservation")
            payload = reservation_payload(claim.key_id, claim.counter, claim.digest, self.signer_id)
            response = self.cluster.reserve_bft_quorum(
                reservation_id=leaf_reservation_id(claim.key_id, claim.counter),
                policy_digest=policy.digest().hex(), raw_payload=payload,
                reachable_replicas=reachable)
            if not response.get("committed"):
                raise CertificateRejected("reservation quorum unavailable or conflicting")
            cert = response["certificate"]
            if certificate_filter is not None:
                cert = certificate_filter(deepcopy(cert))
            self.check_certificate(cert, claim, policy.digest().hex())
            self.last_certificate = cert
        return self.wallet.sign_intent(intent, hook=hook)


def run_receipt(upstream, espresso_path):
    espresso = load_espresso(espresso_path)
    key = make_fixture_key(upstream, "hbs03-espresso-integration", depth=4)
    backend = CachedWalletBackend(upstream, key)
    tx, policy = fixture_transaction()
    signer_id = hashlib.sha256(b"PUBLIC HBS03 device A").hexdigest()
    checks = {}
    with tempfile.TemporaryDirectory(prefix="utxo-hbs-03-espresso-") as directory:
        root = Path(directory)
        cluster = espresso.PqMultiProcessBftCluster(
            root / "replicas", cluster_id=CLUSTER, config_epoch=EPOCH, scheme="ML-DSA-44",
            n_replicas=4, quorum_size=3, f_byzantine=1, use_simulated_nv_counter=True)
        try:
            cluster.start_all()
            guard = GuardedWallet(backend, SQLiteLedger(root / "wallet.sqlite"), cluster, espresso, signer_id, policy)
            first = guard.sign_transaction(tx, policy, 1, reachable=[0, 1, 2])
            assert first.counter == 0 and backend.verify(first.digest, first.signature)
            checks["valid_quorum_precedes_real_cached_shrincs"] = True
            count = backend.sign_calls
            retry = guard.sign_transaction(tx, policy, 1)
            assert retry.cached and retry.signature == first.signature and backend.sign_calls == count
            checks["retry_returns_cached_bytes_without_new_crypto"] = True
            before_policy = guard.wallet.ledger.state(key.key_id)
            try:
                guard.sign_transaction(tx, replace(policy, max_payment=90_000), 1)
                raise AssertionError("caller replaced provisioned owner policy")
            except CertificateRejected:
                pass
            assert backend.sign_calls == count and guard.wallet.ledger.state(key.key_id) == before_policy
            checks["owner_policy_substitution_rejected_before_reservation"] = True
            certificate_signature_bytes = sum(len(bytes.fromhex(v["signature_hex"]))
                                              for v in guard.last_certificate["votes"])

            altered = replace(tx, outputs=(replace(tx.outputs[0], amount=10_001),
                                            replace(tx.outputs[1], amount=87_999)))
            assert not backend.verify(intent_digest(prepare_intent(altered, policy, 1)), first.signature)
            checks["changed_transaction_rejects_existing_shrincs"] = True

            clone = GuardedWallet(backend, SQLiteLedger(root / "second-device.sqlite"), cluster,
                                  espresso, hashlib.sha256(b"PUBLIC HBS03 device B").hexdigest(), policy)
            try:
                clone.sign_transaction(tx, policy, 1)
                raise AssertionError("another device reused the reserved leaf")
            except CertificateRejected:
                pass
            assert backend.sign_calls == count
            checks["same_key_leaf_other_device_rejected_before_signing"] = True

            # A two-member partition can retain votes, but cannot authorize signing.
            try:
                guard.sign_transaction(altered, policy, 1, reachable=[0, 1])
                raise AssertionError("minority partition authorized signing")
            except CertificateRejected:
                pass
            assert backend.sign_calls == count
            checks["two_replica_partition_emits_no_shrincs"] = True
            guard.wallet.ledger.abandon_pending(key.key_id, intent_digest(prepare_intent(altered, policy, 1)))
            after_partition = guard.sign_transaction(altered, policy, 1, reachable=[0, 1, 2])
            assert after_partition.counter == 2 and backend.verify(after_partition.digest, after_partition.signature)
            checks["partition_recovery_burns_previous_slot"] = True

            # Each altered certificate traverses the real request path after reservation.
            mutations = {
                "cluster": lambda c: {**c, "cluster_id": "foreign-cluster"},
                "epoch": lambda c: {**c, "config_epoch": 2},
                "reservation": lambda c: {**c, "reservation_id": "00" * 32},
                "policy": lambda c: {**c, "policy_digest": "00" * 32},
                "payload": lambda c: {**c, "payload_sha256": "00" * 32},
                "duplicate_vote": lambda c: {**c, "votes": [c["votes"][0]] * 3},
                "short_quorum": lambda c: {**c, "votes": c["votes"][:2]},
                "vote_signature": lambda c: {**c, "votes": [
                    {**c["votes"][0], "signature_hex": "00" * 2420}] + c["votes"][1:]},
                "malformed_vote": lambda c: {**c, "votes": [None] + c["votes"][1:]},
            }
            calls_before = backend.sign_calls
            for offset, (name, mutate) in enumerate(mutations.items(), 2):
                request = replace(tx, outputs=(replace(tx.outputs[0], amount=10_000 + offset),
                                               replace(tx.outputs[1], amount=88_000 - offset)))
                try:
                    guard.sign_transaction(request, policy, 1, certificate_filter=mutate)
                    raise AssertionError("certificate mutation accepted: " + name)
                except CertificateRejected:
                    pass
            assert backend.sign_calls == calls_before
            checks["nine_certificate_mutations_rejected_before_signing"] = True

            # Existing replica RPC trusts its callers. A direct local request can
            # preempt an unused leaf even though the guarded signer enforces policy.
            # This is an admission/availability control on synthetic local fixtures.
            next_leaf = guard.wallet.ledger.state(key.key_id)["next_counter"]
            unsolicited = cluster.reserve_bft_quorum(
                reservation_id=leaf_reservation_id(key.key_id, next_leaf),
                policy_digest=policy.digest().hex(),
                raw_payload=reservation_payload(key.key_id, next_leaf,
                    hashlib.sha256(b"PUBLIC unsolicited reservation").digest(),
                    hashlib.sha256(b"PUBLIC unprovisioned device").hexdigest()))
            assert unsolicited["committed"]
            legitimate = replace(tx, outputs=(replace(tx.outputs[0], amount=10_100),
                                              replace(tx.outputs[1], amount=87_900)))
            try:
                guard.sign_transaction(legitimate, policy, 1)
                raise AssertionError("preempted leaf unexpectedly available")
            except CertificateRejected:
                pass
            assert backend.sign_calls == calls_before
            checks["direct_unadmitted_client_can_preempt_unused_leaf"] = True

            # The generic upstream service accepts application-chosen IDs. Show why
            # putting the intent in that ID creates two independent locks for one leaf.
            negative_certs = []
            for label in (b"negative request A", b"negative request B"):
                digest = hashlib.sha256(label).digest()
                payload = reservation_payload(key.key_id, 15, digest, signer_id)
                response = cluster.reserve_bft_quorum(
                    reservation_id=hashlib.sha256(b"UNSAFE intent namespace" + digest).hexdigest(),
                    policy_digest=policy.digest().hex(), raw_payload=payload)
                assert response["committed"]
                negative_certs.append(response["certificate"])
            assert negative_certs[0]["payload_sha256"] != negative_certs[1]["payload_sha256"]
            checks["unsafe_intent_scoped_ids_create_two_valid_certificates_for_leaf15"] = True

            # Export aggregate evidence and public hashes only, with timings removed.
            hashes = []
            for cert in negative_certs:
                stable = deepcopy(cert)
                for vote in stable["votes"]:
                    vote.pop("sign_ms", None)
                hashes.append(hashlib.sha256(canonical_intent(stable)).hexdigest())
            result = {"status": "PASS", "espresso_commit": ESPRESSO_PIN,
                      "checks": checks, "replica_processes": len(cluster.pids),
                      "committee": {"n": 4, "q": 3, "f": 1, "scheme": "ML-DSA-44"},
                      "quorum_signature_payload_bytes": certificate_signature_bytes,
                      "shrincs_signatures_issued": backend.sign_calls,
                      "shrincs_counters": [first.counter, after_partition.counter],
                      "shrincs_signature_bytes": [len(first.signature), len(after_partition.signature)],
                      "shrincs_signature_sha256": [hashlib.sha256(x.signature).hexdigest()
                                                   for x in (first, after_partition)],
                      "preempted_unused_leaf": next_leaf,
                      "unsafe_namespace_certificate_hashes": hashes,
                      "bip143_vector": published_vector(),
                      "scope": {"processes": "actual loopback EspressoVM replica processes",
                                "replica_monotonic_storage": "simulated files; physical rollback untested",
                                "owner_policy": "digest pinned at trusted fixture provisioning; supplied trusted height",
                                "service_admission": "trusted loopback callers; authenticated owner admission remains open",
                                "authorization": "off-chain transaction envelope; no native Core PQ spending path",
                                "signer": "cooperating trusted wallet; intact SQLite ledger; raw-key bypass remains possible"}}
        finally:
            cluster.stop_all()
    return result


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--espresso", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    receipt = run_receipt(args.upstream, args.espresso)
    args.out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print("PASS: real EspressoVM certificates bound before cached SHRINCS signing")
