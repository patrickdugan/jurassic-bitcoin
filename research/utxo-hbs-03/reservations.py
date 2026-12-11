"""Finite reservation model for auditing HBS leaf identity and signer enforcement.

Replica identities and owner approvals are ideal authenticated inputs. Replica
locks and signer history are assumed durable unless a control explicitly restores
old state. This is an independent finite model, not an implementation of BFT,
PQ authentication, Bitcoin validation, or hardware key isolation.
"""
from dataclasses import dataclass
import hashlib
from itertools import combinations, product
import threading


def H(value):
    return hashlib.sha256(value).digest()


class Rejected(RuntimeError):
    pass


class NoQuorum(Rejected):
    pass


class Consumed(Rejected):
    pass


@dataclass(frozen=True)
class Reservation:
    key_id: bytes
    leaf: int
    digest: bytes
    signer_id: bytes
    epoch: int
    committee_id: bytes

    def __post_init__(self):
        if any(type(value) is not bytes or len(value) != 32 for value in
               (self.key_id, self.digest, self.signer_id, self.committee_id)):
            raise ValueError("identifiers and intent digest must be canonical 32-byte values")
        if any(type(value) is not int or not 0 <= value < 2**64
               for value in (self.leaf, self.epoch)):
            raise ValueError("leaf and epoch must be canonical uint64 values")

    @property
    def slot(self):
        # Epoch and payload are deliberately excluded from actual OTS identity.
        return self.key_id, self.leaf

    @property
    def reservation_id(self):
        return H(b"UTXO-HBS-03/SHRINCS-v0.2.0/slot\0" + self.key_id
                 + self.leaf.to_bytes(8, "big"))

    @property
    def message_id(self):
        return H(b"UTXO-HBS-03/reservation-message\0" + self.committee_id
                 + self.reservation_id + self.digest + self.signer_id
                 + self.epoch.to_bytes(8, "big"))


@dataclass(frozen=True)
class Vote:
    replica: int
    message_id: bytes


@dataclass(frozen=True)
class Certificate:
    request: Reservation
    votes: tuple


class Committee:
    """One-vote locks with ideal authentication and explicitly modeled faults.

    Partial votes remain locked after request failure. Byzantine replicas can
    equivocate or withhold. No view-change or ordering algorithm is provided.
    """
    def __init__(self, n=4, f=1, q=3, byzantine=(3,), withholding=()):
        if any(type(x) is not int for x in (n, f, q)) or not 0 <= f < q <= n <= 16:
            raise ValueError("invalid model parameters")
        self.n, self.f, self.q = n, f, q
        self.byzantine, self.withholding = set(byzantine), set(withholding)
        if (len(self.byzantine) > f or any(type(x) is not int or not 0 <= x < n
                for x in self.byzantine | self.withholding)):
            raise ValueError("invalid fault identities")
        self.identifier = H(b"UTXO-HBS-03/ideal-committee\0"
                            + bytes((n, f, q)))
        self.locks = [dict() for _ in range(n)]
        self.issued = set()  # Ideal authenticated transcripts, not a hash signature.

    def lock_identity(self, request):
        return request.reservation_id

    def vote(self, replica, request):
        if (type(replica) is not int or not 0 <= replica < self.n
                or type(request) is not Reservation
                or request.committee_id != self.identifier):
            raise Rejected("identity or committee mismatch")
        if replica in self.withholding:
            return None
        slot, message = self.lock_identity(request), request.message_id
        if replica not in self.byzantine:
            prior = self.locks[replica].get(slot)
            if prior is not None and prior != message:
                return None
            self.locks[replica][slot] = message
        vote = Vote(replica, message)
        self.issued.add(vote)
        return vote

    def certificate(self, request, available=None):
        members = list(range(self.n) if available is None else available)
        if len(set(members)) != len(members):
            raise Rejected("duplicate requested replica")
        votes = tuple(vote for member in members
                      if (vote := self.vote(member, request)) is not None)
        result = Certificate(request, votes)
        if not self.verify(result):
            raise NoQuorum("insufficient consistent votes; partial locks remain")
        return result

    def verify(self, certificate):
        if type(certificate) is not Certificate or type(certificate.request) is not Reservation:
            return False
        request, votes = certificate.request, certificate.votes
        if request.committee_id != self.identifier or type(votes) is not tuple:
            return False
        if any(type(vote) is not Vote or type(vote.replica) is not int
               or not 0 <= vote.replica < self.n or vote not in self.issued
               or vote.message_id != request.message_id for vote in votes):
            return False
        voters = [vote.replica for vote in votes]
        return len(voters) >= self.q and len(set(voters)) == len(voters)


class UnsafePayloadLocks(Committee):
    """Negative control: changed intent is assigned another lock identity."""
    def lock_identity(self, request):
        return H(request.reservation_id + request.digest)


class UnsafeEpochLocks(Committee):
    """Negative control: epoch changes reset the budget of an unchanged OTS key."""
    def lock_identity(self, request):
        return H(request.reservation_id + request.epoch.to_bytes(8, "big"))


class SignerBoundary:
    """Assumed enforced signer with owner policy and durable consumed/cache map.

    The callback receives only certificate-bound values. Owner authorization is
    an ideal policy callback, and raw signing keys must stay inside this boundary.
    History must survive process/device replacement and epoch changes.
    """
    def __init__(self, committee, key_id, signer_id, capacity, epoch, owner_authorized,
                 signing_callback, verification_callback, history=None):
        if (any(type(x) is not bytes or len(x) != 32 for x in (key_id, signer_id))
                or type(capacity) is not int or not 1 <= capacity < 2**64
                or type(epoch) is not int or not 0 <= epoch < 2**64):
            raise ValueError("invalid signer provision")
        self.committee, self.key_id, self.signer_id = committee, key_id, signer_id
        self.capacity, self.epoch = capacity, epoch
        self.owner_authorized, self.signing_callback = owner_authorized, signing_callback
        self.verification_callback = verification_callback
        self.history = {} if history is None else history
        self._lock = threading.Lock()

    def check_request(self, request):
        if (type(request) is not Reservation or request.key_id != self.key_id
                or request.signer_id != self.signer_id or request.epoch != self.epoch
                or request.committee_id != self.committee.identifier
                or request.leaf >= self.capacity or not self.owner_authorized(request)):
            raise Rejected("signer scope, epoch, capacity, or owner policy rejected")

    def execute(self, certificate):
        with self._lock:
            if not self.committee.verify(certificate):
                raise Rejected("valid quorum certificate required")
            request = certificate.request
            self.check_request(request)
            prior = self.history.get(request.slot)
            if prior is not None:
                message_id, status, output = prior
                if message_id == request.message_id and status == "complete":
                    if (type(output) is not bytes or not output
                            or not self.verification_callback(request.key_id, request.leaf,
                                                              request.digest, output)):
                        raise Rejected("invalid completed cache entry")
                    return output
                raise Consumed("slot consumed; pending and withdrawn requests stay consumed")
            self.history[request.slot] = (request.message_id, "pending", None)
            output = self.signing_callback(request.key_id, request.leaf, request.digest)
            if (type(output) is not bytes or not output
                    or not self.verification_callback(request.key_id, request.leaf,
                                                      request.digest, output)):
                raise Rejected("invalid callback output; reservation stays consumed")
            self.history[request.slot] = (request.message_id, "complete", output)
            return output

    def withdraw(self, request):
        """Owner cancellation burns the slot; released signatures retain validity."""
        with self._lock:
            self.check_request(request)
            if request.slot in self.history:
                message_id, status, output = self.history[request.slot]
                if status == "complete":
                    raise Consumed("completed authorization already exists")
            self.history[request.slot] = (request.message_id, "withdrawn", None)


def fixture(committee=None, intent=b"intent-a", leaf=0, epoch=0):
    committee = Committee() if committee is None else committee
    return Reservation(H(b"public fixture full public-key identity"), leaf, H(intent),
                       H(b"public fixture enforced signer"), epoch, committee.identifier)


def enumerate_quorums(n=4, f=1, q=3):
    quorums = list(combinations(range(n), q))
    fault_sets = [set(group) for size in range(f + 1)
                  for group in combinations(range(n), size)]
    total = possible = observed = 0
    witness = None
    minimum_honest_overlap = n
    for faults, a, b in product(fault_sets, quorums, quorums):
        total += 1
        overlap = set(a) & set(b) - faults
        minimum_honest_overlap = min(minimum_honest_overlap, len(overlap))
        can_conflict = not overlap
        possible += can_conflict
        committee = Committee(n, f, q, faults)
        first, second = fixture(committee), fixture(committee, b"intent-b")
        certificate_a = committee.certificate(first, a)
        try:
            certificate_b = committee.certificate(second, b)
            actual = committee.verify(certificate_b)
        except NoQuorum:
            actual = False
        assert committee.verify(certificate_a) and actual == can_conflict
        observed += actual
        if actual and witness is None:
            witness = {"byzantine": sorted(faults), "quorum_a": list(a), "quorum_b": list(b)}
    return {"n": n, "f": f, "q": q, "quorums": len(quorums),
            "fault_sets_at_most_f": len(fault_sets), "ordered_cases": total,
            "minimum_honest_overlap": minimum_honest_overlap,
            "possible_conflicting_certificates": possible,
            "observed_conflicting_certificates": observed, "first_counterexample": witness,
            "intersection_bound": 2 * q - n, "required_strictly_greater_than_f": f}


def run_receipt():
    from dataclasses import replace
    safe, unsafe = enumerate_quorums(), enumerate_quorums(q=2)
    assert safe["observed_conflicting_certificates"] == 0
    assert unsafe["observed_conflicting_certificates"] > 0

    committee = Committee()
    first, second = fixture(committee), fixture(committee, b"intent-b")
    certificate = committee.certificate(first, (0, 1, 3))
    committee.locks[1].clear()  # Deliberate restored honest state.
    other = committee.certificate(second, (1, 2, 3))
    rollback_conflict = committee.verify(certificate) and committee.verify(other)
    assert rollback_conflict

    controls = {}
    for label, cls, changed in (
            ("payload_scoped_identity", UnsafePayloadLocks, {"digest": H(b"intent-b")}),
            ("epoch_scoped_identity", UnsafeEpochLocks, {"epoch": 1, "digest": H(b"intent-b")})):
        group = cls()
        a = fixture(group)
        b = replace(a, **changed)
        ca, cb = group.certificate(a), group.certificate(b)
        controls[label] = group.verify(ca) and group.verify(cb) and a.slot == b.slot
        assert controls[label]

    partition = Committee()
    request = fixture(partition)
    blocked = 0
    for side in ((0, 1), (2, 3)):
        try:
            partition.certificate(request, side)
        except NoQuorum:
            blocked += 1
    healed = partition.verify(partition.certificate(request))

    split = Committee(withholding=(3,))
    a, b = fixture(split), fixture(split, b"intent-b")
    for request, voters in ((a, (0, 1)), (b, (2,))):
        try:
            split.certificate(request, voters)
        except NoQuorum:
            pass
    still_blocked = 0
    for request in (a, b):
        try:
            split.certificate(request)
        except NoQuorum:
            still_blocked += 1
    assert blocked == 2 and healed and still_blocked == 2

    group, calls = Committee(), []
    request = fixture(group)
    certificate = group.certificate(request)
    def callback(key, leaf, digest):
        calls.append((key, leaf, digest))
        return H(key + leaf.to_bytes(8, "big") + digest)
    signer = SignerBoundary(group, request.key_id, request.signer_id, 4, 0,
                            lambda r: r.digest == request.digest, callback,
                            lambda key, leaf, digest, output:
                            output == H(key + leaf.to_bytes(8, "big") + digest))
    output_a = signer.execute(certificate)
    output_b = signer.execute(certificate)
    assert len(calls) == 1 and output_a == output_b
    # Negative relay ignores certificate-bound intent and has no consumed map.
    relay_calls = []
    for actual_digest in (request.digest, H(b"intent-b")):
        assert group.verify(certificate)
        relay_calls.append((request.key_id, request.leaf, actual_digest))
    unbound_reuse = (relay_calls[0][:2] == relay_calls[1][:2]
                    and relay_calls[0][2] != relay_calls[1][2])
    assert unbound_reuse
    return {"experiment": "UTXO-HBS-03 independent reservation model", "status": "PASS",
            "safe_quorum_enumeration": safe, "unsafe_quorum_enumeration": unsafe,
            "honest_lock_rollback_control": {"rolled_back_replicas": [1],
                "distinct_messages_same_slot_have_valid_certificates": rollback_conflict},
            "unsafe_identity_controls": controls,
            "partition": {"two_member_sides_blocked": blocked,
                          "same_proposal_after_healing_certified": healed},
            "competing_proposal_liveness": {"honest_votes_a": 2, "honest_votes_b": 1,
                "byzantine_withholds": True, "proposals_still_blocked_after_healing": still_blocked,
                "view_change_implemented": False},
            "signer_boundary": {"duplicate_certificate_callback_calls": len(calls),
                "duplicate_certificate_cached_bytes_match": output_a == output_b,
                "unsafe_unbound_relay_distinct_messages_same_slot": unbound_reuse},
            "scope": {"authentication": "Ideal authenticated replica identities and owner policy.",
                "state": "Durable locks/history are assumptions; deliberate rollback controls violate them.",
                "ordering": "Independent bounded one-vote model; no production BFT or total ordering protocol.",
                "signatures": "Callback probes only; a raw OTS secret holder can bypass this service.",
                "signer": "Key access must be enforced, with certificate-bound input and persistent consumed/cache history.",
                "epochs": "Committee is fixed; epoch and payload cannot reset a key/leaf lock."}}
