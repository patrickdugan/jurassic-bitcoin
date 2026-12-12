"""Bounded abandonment recovery with ideal votes and a real SQLite signer fence.

Replicas retain their original leaf locks. Owner-authorized burn votes set a
terminal flag for the actual key/leaf and never authorize another message at
that leaf. The signer must durably fence the leaf before a recovery helper
requests a certificate for a fresh leaf. Previously issued signatures retain
their validity. A pending callback prevents a fence acknowledgement.

The model assumes authenticated owner actions, ideal replica identities and
retained honest replica state. All holders of a key must use the same protected
signer boundary and its intact database. SQLite restart experiments establish
process-crash observations; they give no hardware anti-rollback guarantee.
"""
from contextlib import contextmanager
from dataclasses import dataclass, replace
import hashlib
import importlib.util
from itertools import combinations, permutations, product
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile


_SOURCE = Path(__file__).resolve().parent.parent / "utxo-hbs-03" / "reservations.py"
_SPEC = importlib.util.spec_from_file_location("_hbs04_prior_reservations", _SOURCE)
_PRIOR = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _PRIOR
_SPEC.loader.exec_module(_PRIOR)
H, Reservation, Certificate = _PRIOR.H, _PRIOR.Reservation, _PRIOR.Certificate
Rejected, NoQuorum, Consumed = _PRIOR.Rejected, _PRIOR.NoQuorum, _PRIOR.Consumed


class InFlight(Consumed):
    """A pending callback needs trusted quiescence before a fence can be acked."""


@dataclass(frozen=True)
class Burn:
    key_id: bytes
    leaf: int
    epoch: int
    committee_id: bytes

    def __post_init__(self):
        if any(type(x) is not bytes or len(x) != 32 for x in
               (self.key_id, self.committee_id)):
            raise ValueError("canonical 32-byte identifiers required")
        if any(type(x) is not int or not 0 <= x < 2**64 for x in
               (self.leaf, self.epoch)):
            raise ValueError("canonical uint64 coordinates required")

    @property
    def slot(self):
        return self.key_id, self.leaf

    @property
    def message_id(self):
        return H(b"UTXO-HBS-04/terminal-burn\0" + self.committee_id + self.key_id
                 + self.leaf.to_bytes(8, "big") + self.epoch.to_bytes(8, "big"))


@dataclass(frozen=True)
class BurnVote:
    replica: int
    message_id: bytes


@dataclass(frozen=True)
class BurnCertificate:
    request: Burn
    votes: tuple


class RecoveryCommittee(_PRIOR.Committee):
    """Fixed membership and epoch; owner approval is an ideal external input."""
    def __init__(self, *, owner_authorized, epoch=0, **kwargs):
        super().__init__(**kwargs)
        if type(epoch) is not int or not 0 <= epoch < 2**64 or not callable(owner_authorized):
            raise ValueError("owner policy and canonical epoch required")
        self.owner_authorized, self.epoch = owner_authorized, epoch
        self.burned = [set() for _ in range(self.n)]
        self.issued_burns = set()

    def _scope(self, request):
        if (type(request) not in (Reservation, Burn)
                or request.committee_id != self.identifier
                or request.epoch != self.epoch
                or not self.owner_authorized(request)):
            raise Rejected("owner authorization, epoch or committee rejected")

    def vote(self, replica, request):
        self._scope(request)
        if type(replica) is not int or not 0 <= replica < self.n:
            raise Rejected("invalid replica")
        if replica not in self.byzantine and request.slot in self.burned[replica]:
            return None
        return super().vote(replica, request)

    def burn_vote(self, replica, request):
        self._scope(request)
        if (type(request) is not Burn or type(replica) is not int
                or not 0 <= replica < self.n):
            raise Rejected("invalid burn request or replica")
        if replica in self.withholding:
            return None
        if replica not in self.byzantine:
            self.burned[replica].add(request.slot)
        vote = BurnVote(replica, request.message_id)
        self.issued_burns.add(vote)
        return vote

    def burn_certificate(self, request, available=None):
        members = tuple(range(self.n) if available is None else available)
        if len(set(members)) != len(members):
            raise Rejected("duplicate requested replica")
        result = BurnCertificate(request, tuple(v for member in members
            if (v := self.burn_vote(member, request)) is not None))
        if not self.verify_burn(result):
            raise NoQuorum("insufficient burn votes; terminal flags remain")
        return result

    def verify_burn(self, certificate):
        if type(certificate) is not BurnCertificate or type(certificate.request) is not Burn:
            return False
        try:
            self._scope(certificate.request)
        except Rejected:
            return False
        if type(certificate.votes) is not tuple:
            return False
        if any(type(v) is not BurnVote or type(v.replica) is not int
               or not 0 <= v.replica < self.n or v not in self.issued_burns
               or v.message_id != certificate.request.message_id for v in certificate.votes):
            return False
        voters = [v.replica for v in certificate.votes]
        return len(voters) >= self.q and len(set(voters)) == len(voters)


def fixture_committee(**kwargs):
    key = H(b"HBS04 public fixture full public-key identity")
    return RecoveryCommittee(owner_authorized=lambda r: r.key_id == key, **kwargs)


def fixture(group, *, digest=b"intent-a", leaf=0, epoch=0):
    return Reservation(H(b"HBS04 public fixture full public-key identity"), leaf,
        H(digest), H(b"HBS04 public fixture enforced signer"), epoch, group.identifier)


def burn_for(request):
    return Burn(request.key_id, request.leaf, request.epoch, request.committee_id)


def probe_output(request):
    """Public deterministic callback stand-in; no cryptographic signature claim."""
    return H(b"HBS04 callback probe\0" + request.key_id
             + request.leaf.to_bytes(8, "big") + request.digest)


class DurableSigner:
    """Single protected signer state, shared by every modeled holder of a key.

    The pending entry commits before invocation. A second database connection
    sees pending and cannot acknowledge a burn. Callback failures stay pending;
    restart never erases that uncertainty. Certificate verification outside a
    transaction is followed by a fence check inside the claiming transaction.
    """
    def __init__(self, path, group, provision, callback=probe_output, capacity=8):
        group._scope(provision)
        if (type(provision) is not Reservation or type(capacity) is not int
                or not 1 <= capacity < 2**63 or provision.leaf >= capacity):
            raise ValueError("invalid signer provision or SQLite integer capacity")
        self.group, self.provision, self.callback, self.capacity = group, provision, callback, capacity
        self.db = sqlite3.connect(str(path), timeout=5, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=DELETE")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS provision (id INTEGER PRIMARY KEY CHECK(id=1), key_id BLOB, signer_id BLOB, committee_id BLOB, epoch INTEGER, capacity INTEGER)")
        self.db.execute("CREATE TABLE IF NOT EXISTS entries (leaf INTEGER PRIMARY KEY, message_id BLOB NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','complete')), output BLOB)")
        self.db.execute("CREATE TABLE IF NOT EXISTS fences (leaf INTEGER PRIMARY KEY, burn_id BLOB NOT NULL)")
        expected = (provision.key_id, provision.signer_id, provision.committee_id, provision.epoch, capacity)
        try:
            with self._transaction():
                row = self.db.execute("SELECT key_id,signer_id,committee_id,epoch,capacity FROM provision WHERE id=1").fetchone()
                if row is None:
                    self.db.execute("INSERT INTO provision VALUES(1,?,?,?,?,?)", expected)
                elif row != expected:
                    raise Rejected("database provision mismatch")
        except BaseException:
            self.db.close()
            raise

    @contextmanager
    def _transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def close(self):
        self.db.close()

    def _scope(self, request):
        self.group._scope(request)
        if (request.key_id != self.provision.key_id or request.leaf >= self.capacity
                or request.epoch != self.provision.epoch
                or (type(request) is Reservation and request.signer_id != self.provision.signer_id)):
            raise Rejected("signer scope or capacity rejected")

    def _claim(self, certificate):
        if not self.group.verify(certificate):
            raise Rejected("valid signing certificate required")
        request = certificate.request
        self._scope(request)
        with self._transaction():
            if self.db.execute("SELECT 1 FROM fences WHERE leaf=?", (request.leaf,)).fetchone():
                raise Consumed("leaf durably fenced")
            row = self.db.execute("SELECT message_id,status,output FROM entries WHERE leaf=?", (request.leaf,)).fetchone()
            if row:
                if row[0] == request.message_id and row[1] == "complete":
                    if type(row[2]) is not bytes or row[2] != probe_output(request):
                        raise Rejected("completed cache is invalid")
                    return False, row[2]
                raise Consumed("leaf already pending or consumed")
            self.db.execute("INSERT INTO entries VALUES(?,?,'pending',NULL)", (request.leaf, request.message_id))
        return True, None

    def _complete(self, request, output):
        if type(output) is not bytes or output != probe_output(request):
            raise Rejected("invalid callback output; pending state retained")
        with self._transaction():
            if self.db.execute("SELECT 1 FROM fences WHERE leaf=?", (request.leaf,)).fetchone():
                raise Consumed("fence appeared during callback")
            row = self.db.execute("SELECT message_id,status FROM entries WHERE leaf=?", (request.leaf,)).fetchone()
            if row != (request.message_id, "pending"):
                raise Consumed("pending invocation mismatch")
            self.db.execute("UPDATE entries SET status='complete',output=? WHERE leaf=?", (output, request.leaf))

    def execute(self, certificate):
        claimed, cached = self._claim(certificate)
        if not claimed:
            return cached
        output = self.callback(certificate.request)
        self._complete(certificate.request, output)
        return output

    def install_burn(self, certificate):
        if not self.group.verify_burn(certificate):
            raise Rejected("valid owner-authorized burn certificate required")
        request = certificate.request
        self._scope(request)
        with self._transaction():
            row = self.db.execute("SELECT status FROM entries WHERE leaf=?", (request.leaf,)).fetchone()
            if row == ("pending",):
                raise InFlight("pending callback requires trusted quiescence")
            prior = self.db.execute("SELECT burn_id FROM fences WHERE leaf=?", (request.leaf,)).fetchone()
            if prior is not None and prior[0] != request.message_id:
                raise Rejected("fence identity mismatch")
            self.db.execute("INSERT OR IGNORE INTO fences VALUES(?,?)", (request.leaf, request.message_id))
        return request.message_id

    def fenced(self, certificate):
        if not self.group.verify_burn(certificate):
            return False
        self._scope(certificate.request)
        row = self.db.execute("SELECT burn_id FROM fences WHERE leaf=?", (certificate.request.leaf,)).fetchone()
        return row == (certificate.request.message_id,)

    def authorize_successor(self, burn_certificate, successor, available=None):
        self._scope(successor)
        if not self.fenced(burn_certificate) or successor.leaf <= burn_certificate.request.leaf:
            raise Rejected("persisted fence and a fresh later leaf required")
        return self.group.certificate(successor, available)


def quorum_enumeration():
    """Every ordered q=3 sign/burn quorum pair with at most one faulty replica."""
    quorums = list(combinations(range(4), 3))
    fault_sets = [set(c) for size in (0, 1) for c in combinations(range(4), size)]
    cases = retained = post_burn_quorums = 0
    minimum_overlap = 4
    for faults, signers, burners in product(fault_sets, quorums, quorums):
        group = fixture_committee(byzantine=faults)
        request = fixture(group)
        old = group.certificate(request, signers)
        burn = group.burn_certificate(burn_for(request), burners)
        cases += 1
        retained += group.verify(old) and group.verify_burn(burn)
        minimum_overlap = min(minimum_overlap, len((set(signers) & set(burners)) - faults))
        for value in (request, replace(request, digest=H(b"intent-b"))):
            try:
                group.certificate(value)
                post_burn_quorums += 1
            except NoQuorum:
                pass
    assert cases == retained == 80 and post_burn_quorums == 0
    return {"n": 4, "q": 3, "f": 1, "ordered_cases": cases,
            "minimum_honest_quorum_overlap": minimum_overlap,
            "old_signing_certificates_still_valid": retained,
            "attempted_post_burn_collections": 2 * cases,
            "quorums_from_fresh_vote_collections_after_burn": post_burn_quorums,
            "previously_emitted_votes_may_be_assembled_later": True}


def callback_order_enumeration():
    """All 10 event orders respecting precheck<begin<finish and burn<retry.

    A rejected burn/retry is retried after the final event. Begin and finish
    expose the private stages only for this model; no signing key is involved.
    """
    schedules = 0
    old_calls = old_blocked = fence_waits = fresh_calls = 0
    for order in permutations(("precheck", "begin", "finish", "burn", "retry")):
        if not (order.index("precheck") < order.index("begin") < order.index("finish")
                and order.index("burn") < order.index("retry")):
            continue
        schedules += 1
        group = fixture_committee()
        old_request, fresh = fixture(group), fixture(group, leaf=1, digest=b"chosen retry")
        old = group.certificate(old_request)
        burn = group.burn_certificate(burn_for(old_request))
        calls = []
        with tempfile.TemporaryDirectory() as directory:
            gate = DurableSigner(Path(directory) / "signer.db", group, old_request,
                lambda request: calls.append(request) or probe_output(request))
            began = False
            for event in order:
                if event == "precheck":
                    assert group.verify(old)
                elif event == "begin":
                    try:
                        began, _ = gate._claim(old)
                        if began:
                            calls.append(old_request)
                            old_calls += 1
                    except Consumed:
                        old_blocked += 1
                elif event == "finish" and began:
                    gate._complete(old_request, probe_output(old_request))
                elif event == "burn":
                    try:
                        gate.install_burn(burn)
                    except InFlight:
                        fence_waits += 1
                elif event == "retry":
                    try:
                        gate.execute(gate.authorize_successor(burn, fresh))
                    except Rejected:
                        pass
            gate.install_burn(burn)
            gate.execute(gate.authorize_successor(burn, fresh))
            assert gate.fenced(burn)
            assert sum(r.leaf == 0 for r in calls) <= 1
            assert sum(r.leaf == 1 for r in calls) == 1
            try:
                gate.execute(old)
                raise AssertionError("delayed certificate bypassed persisted fence")
            except Consumed:
                pass
            fresh_calls += sum(r.leaf == 1 for r in calls)
            gate.close()
    assert schedules == 10 and fresh_calls == 10
    return {"legal_event_orders": schedules, "old_callbacks_started": old_calls,
            "old_claims_blocked_by_fence": old_blocked,
            "fence_attempts_blocked_by_pending_callback": fence_waits,
            "fresh_leaf_callbacks": fresh_calls, "maximum_callbacks_per_leaf_per_schedule": 1,
            "delayed_old_certificate_blocked_after_fence": True}


def split_recovery_trace():
    group = fixture_committee(withholding=(3,))
    a, b = fixture(group), fixture(group, digest=b"intent-b")
    for request, members in ((a, (0, 1)), (b, (2,))):
        for member in members:
            assert group.vote(member, request) is not None
    blocked = 0
    for request in (a, b):
        try:
            group.certificate(request)
        except NoQuorum:
            blocked += 1
    before = [dict(x) for x in group.locks]
    burn = group.burn_certificate(burn_for(a))
    calls = []
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "signer.db"
        gate = DurableSigner(path, group, a, lambda r: calls.append(r) or probe_output(r))
        gate.install_burn(burn)
        gate.close()
        gate = DurableSigner(path, group, a, lambda r: calls.append(r) or probe_output(r))
        fresh = fixture(group, digest=b"owner chosen retry", leaf=1)
        cert = gate.authorize_successor(burn, fresh, (0, 1, 2))
        first = gate.execute(cert)
        cached = gate.execute(cert)
        assert first == cached and calls == [fresh]
        fence_survived = gate.fenced(burn)
        gate.close()
    assert blocked == 2 and group.locks[0].items() >= before[0].items()
    assert all(all(group.locks[i].get(k) == v for k, v in before[i].items()) for i in range(4))
    return {"initial_honest_votes": [2, 1], "byzantine_withholds": True,
            "old_proposals_blocked": blocked, "burn_voters": [v.replica for v in burn.votes],
            "old_vote_locks_retained": True, "fence_survived_database_reopen": fence_survived,
            "fresh_leaf": 1, "fresh_voters": [v.replica for v in cert.votes],
            "fresh_callback_calls_including_retry": len(calls), "retry_bytes_match": first == cached}


def crash_observations():
    """Abrupt child exit after committed pending state and committed fence."""
    result = {}
    for mode in ("pending", "fence"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "signer.db"
            child = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                "--crash-child", mode, str(path)], capture_output=True, timeout=15)
            assert child.returncode == 73, (child.returncode, child.stderr.decode())
            group, calls = fixture_committee(), []
            request = fixture(group)
            cert = group.certificate(request)
            burn = group.burn_certificate(burn_for(request))
            gate = DurableSigner(path, group, request, lambda r: calls.append(r) or probe_output(r))
            try:
                gate.execute(cert)
                raise AssertionError("crash forgot consumed state")
            except Consumed:
                pass
            if mode == "pending":
                try:
                    gate.install_burn(burn)
                    raise AssertionError("unknown pending work acknowledged as quiescent")
                except InFlight:
                    pass
                result[mode] = {"child_exit": 73, "callback_calls_after_restart": len(calls),
                                "fence_acknowledgement_blocked": True}
            else:
                result[mode] = {"child_exit": 73, "callback_calls_after_restart": len(calls),
                                "committed_fence_survived": gate.fenced(burn)}
            gate.close()
    return result


def rollback_control():
    """Restore one honest replica and the protected signer to old snapshots."""
    group = fixture_committee()
    first, second = fixture(group), fixture(group, digest=b"conflicting second intent")
    cert_a = group.certificate(first, (0, 1, 3))
    calls = []
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "signer.db"
        gate = DurableSigner(path, group, first, lambda r: calls.append(r) or probe_output(r))
        gate.execute(cert_a)
        burn = group.burn_certificate(burn_for(first), (0, 1, 3))
        gate.install_burn(burn)
        group.locks[1].clear()
        group.burned[1].clear()
        cert_b = group.certificate(second, (1, 2, 3))
        assert group.verify(cert_a) and group.verify(cert_b)
        try:
            gate.execute(cert_b)
            raise AssertionError("intact signer fence failed")
        except Consumed:
            pass
        gate.close()
        # Explicit full local-state-loss control. The earlier callback output
        # remains available to an external observer despite this restore.
        path.unlink()
        gate = DurableSigner(path, group, first, lambda r: calls.append(r) or probe_output(r))
        gate.execute(cert_b)
        gate.close()
    assert len(calls) == 2 and calls[0].slot == calls[1].slot and calls[0].digest != calls[1].digest
    return {"honest_replica_restored": 1, "byzantine_equivocates": 3,
            "conflicting_old_and_new_certificates_valid": True,
            "intact_signer_database_blocks_conflict": True,
            "after_full_signer_restore_distinct_callbacks_same_leaf": 2}


def isolated_signer_control():
    """A remote fence has no effect on another unsynchronized copy of key state."""
    group = fixture_committee()
    request = fixture(group)
    old = group.certificate(request)
    burn = group.burn_certificate(burn_for(request))
    calls = []
    with tempfile.TemporaryDirectory() as directory:
        online = DurableSigner(Path(directory) / "online.db", group, request)
        isolated = DurableSigner(Path(directory) / "isolated.db", group, request,
                                 lambda r: calls.append(r) or probe_output(r))
        online.install_burn(burn)
        assert online.fenced(burn)
        isolated.execute(old)
        online.close()
        isolated.close()
    assert calls == [request]
    return {"separate_key_state_database": True, "online_fence_committed": True,
            "isolated_signer_delayed_old_callbacks": len(calls),
            "global_revocation_established": False}


def delayed_assembly_trace():
    group = fixture_committee()
    request = fixture(group)
    votes_in_transit = tuple(group.vote(i, request) for i in (0, 1, 3))
    burn = group.burn_certificate(burn_for(request), (0, 2, 3))
    calls = []
    with tempfile.TemporaryDirectory() as directory:
        gate = DurableSigner(Path(directory) / "signer.db", group, request,
                             lambda r: calls.append(r) or probe_output(r))
        gate.install_burn(burn)
        delayed = Certificate(request, votes_in_transit)
        assert group.verify(delayed)
        try:
            gate.execute(delayed)
            raise AssertionError("late assembly bypassed fence")
        except Consumed:
            pass
        gate.close()
    return {"old_votes_assembled_after_burn": True,
            "late_certificate_still_valid": True,
            "callbacks_after_persisted_fence": len(calls)}


def run_receipt():
    return {"experiment": "UTXO-HBS-04 conservative leaf abandonment and signer fence",
            "status": "PASS", "sign_burn_quorums": quorum_enumeration(),
            "callback_event_orders": callback_order_enumeration(),
            "split_vote_recovery": split_recovery_trace(),
            "process_crash_observations": crash_observations(),
            "rollback_negative_control": rollback_control(),
            "isolated_signer_negative_control": isolated_signer_control(),
            "delayed_certificate_assembly": delayed_assembly_trace(),
            "dependencies": {"hbs03_reservations_sha256": hashlib.sha256(_SOURCE.read_bytes()).hexdigest()},
            "scope": {
                "replicas": "Fixed committee and epoch, ideal authenticated votes; honest locks and burn flags are retained.",
                "admission": "Owner authorization is an ideal external predicate for signing and burn actions.",
                "liveness": "Fresh leaf progress needs an available honest quorum and one owner-chosen fresh proposal.",
                "signer": "All key holders share one enforced SQLite journal; raw keys and restored independent signers bypass it.",
                "pending": "Unknown pending callbacks block fence acknowledgement until external trusted quiescence.",
                "revocation": "Old certificates remain cryptographically valid; issued signatures retain validity.",
                "persistence": "Observed process exits and reopen only; hardware rollback, power loss and filesystem faults untested.",
                "membership": "No committee replacement, epoch handoff or same-leaf view-change protocol is implemented.",
                "cryptography": "Deterministic callback probes; no real hash signatures or PQ replica signatures in this model."}}


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--crash-child":
        mode, path = sys.argv[2:]
        group = fixture_committee()
        request = fixture(group)
        cert = group.certificate(request)
        gate = DurableSigner(path, group, request, lambda r: os._exit(73))
        if mode == "pending":
            gate.execute(cert)
        elif mode == "fence":
            gate.install_burn(group.burn_certificate(burn_for(request)))
            os._exit(73)
        raise ValueError("unknown crash mode")
    receipt = run_receipt()
    if len(sys.argv) == 3 and sys.argv[1] == "--out":
        Path(sys.argv[2]).write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    else:
        print(json.dumps(receipt, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
