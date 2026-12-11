"""Trusted-root EMULATOR with an untrusted host Merkle map.

The anchor's memory and lock form an assumed trusted boundary. This module
implements no TPM/HSM, durable hardware counter, power-loss protection or key
isolation. Recreating the emulator from an old root restores its old authority.
Signer callbacks must belong to the same trusted boundary.
"""
from dataclasses import dataclass, replace
import hashlib
import threading


def H(data):
    return hashlib.sha256(data).digest()


class AnchorError(RuntimeError):
    pass


class StaleProof(AnchorError):
    pass


class SimulatedCrash(AnchorError):
    pass


@dataclass(frozen=True)
class KeyState:
    index: int
    key_id: bytes
    capacity: int
    counter: int = 0
    disabled: bool = False

    def __post_init__(self):
        if (type(self.index) is not int or not 0 <= self.index < 2**32
                or type(self.key_id) is not bytes or len(self.key_id) != 32
                or type(self.capacity) is not int or not 1 <= self.capacity < 2**64
                or type(self.counter) is not int or not 0 <= self.counter <= self.capacity
                or type(self.disabled) is not bool):
            raise ValueError("noncanonical key state")


def leaf_hash(state):
    return H(b"UTXO-HBS-02/anchor-leaf/v1\0" + state.index.to_bytes(4, "big")
             + state.key_id + state.capacity.to_bytes(8, "big")
             + state.counter.to_bytes(8, "big") + bytes([state.disabled]))


def node_hash(left, right):
    return H(b"UTXO-HBS-02/anchor-node/v1\0" + left + right)


def fold_proof(state, proof, leaf_count):
    if (not 0 <= state.index < leaf_count or len(proof) != leaf_count.bit_length() - 1
            or any(type(x) is not bytes or len(x) != 32 for x in proof)):
        raise StaleProof("invalid index or proof encoding")
    node, index = leaf_hash(state), state.index
    for sibling in proof:
        node = node_hash(sibling, node) if index & 1 else node_hash(node, sibling)
        index //= 2
    return node


class HostMap:
    """Replaceable host-side data. Initial provisioning checks key uniqueness."""
    def __init__(self, states):
        self.states = list(states)
        count = len(self.states)
        if not count or count & (count - 1) or count > 2**16:
            raise ValueError("host map needs a bounded power-of-two count")
        if any(s.index != i for i, s in enumerate(self.states)):
            raise ValueError("state positions must match their indices")
        if len({s.key_id for s in self.states}) != count:
            raise ValueError("duplicate key families create overlapping budgets")

    def _levels(self):
        levels = [tuple(leaf_hash(s) for s in self.states)]
        while len(levels[-1]) > 1:
            row = levels[-1]
            levels.append(tuple(node_hash(row[i], row[i + 1]) for i in range(0, len(row), 2)))
        return levels

    @property
    def root(self):
        return self._levels()[-1][0]

    def clone(self):
        return HostMap(self.states)

    def open(self, index):
        if not 0 <= index < len(self.states):
            raise ValueError("host index outside map")
        proof, position = [], index
        for level in self._levels()[:-1]:
            proof.append(level[position ^ 1])
            position //= 2
        return self.states[index], tuple(proof)

    def install(self, state):
        self.states[state.index] = state


class Anchor:
    """Assumed trusted root plus fixed size; no per-key counter map.

    authorize() advances the root before touching signing material. The
    trusted callback is invoked directly, without exporting a reusable grant.
    Calls use one software lock; hardware requires its own atomic protocol.
    """
    def __init__(self, root, leaf_count):
        if (type(root) is not bytes or len(root) != 32 or type(leaf_count) is not int
                or leaf_count < 1 or leaf_count & (leaf_count - 1) or leaf_count > 2**16):
            raise ValueError("invalid anchor provision")
        self._root, self.leaf_count = root, leaf_count
        self._lock = threading.Lock()

    @classmethod
    def from_host(cls, host):
        validated = HostMap(host.states)  # Trusted initial provisioning only.
        return cls(validated.root, len(validated.states))

    @property
    def root(self):
        return self._root

    def authorize(self, state, proof, intent, signer, install=None, crash_at=None):
        if type(state) is not KeyState:
            raise ValueError("host state must be a canonical KeyState")
        state = KeyState(state.index, state.key_id, state.capacity, state.counter, state.disabled)
        proof = tuple(proof)
        if type(intent) is not bytes or len(intent) != 32:
            raise ValueError("intent must be a 32-byte canonical digest")
        if crash_at not in (None, "after_anchor", "after_host"):
            raise ValueError("unknown crash point")
        with self._lock:
            if fold_proof(state, proof, self.leaf_count) != self._root:
                raise StaleProof("host proof does not open the current anchor")
            if state.disabled or state.counter == state.capacity:
                raise AnchorError("stateful path disabled or exhausted; recovery required")
            advanced = replace(state, counter=state.counter + 1)
            self._root = fold_proof(advanced, proof, self.leaf_count)
            if crash_at == "after_anchor":
                raise SimulatedCrash("root committed; host update and signing did not run")
            if install is not None:
                install(advanced)
            if crash_at == "after_host":
                raise SimulatedCrash("root and host advanced; signing did not run")
            return signer(state.key_id, state.counter, intent)

    def sign(self, host, index, intent, signer, crash_at=None):
        state, proof = host.open(index)
        return self.authorize(state, proof, intent, signer, host.install, crash_at)


def anchor_experiment():
    """Deterministic protocol traces; callback probes are not signatures."""
    host = HostMap([KeyState(0, H(b"public-anchor-key-a"), 4),
                    KeyState(1, H(b"public-anchor-key-b"), 4)])
    anchor = Anchor.from_host(host)
    old_host, old_root = host.clone(), anchor.root
    calls = []
    def probe(key, counter, intent):
        calls.append((key.hex(), counter, intent.hex()))
        return H(key + counter.to_bytes(8, "big") + intent)
    first = H(b"first public intent")
    anchor.sign(host, 0, first, probe)
    stale_rejected = False
    try:
        anchor.sign(old_host, 0, H(b"different public intent"), probe)
    except StaleProof:
        stale_rejected = True
    stale_calls = len(calls)
    # Negative control: replacing BOTH assumed-trusted and host state.
    rolled_anchor = Anchor(old_root, 2)
    rolled_anchor.sign(old_host, 0, H(b"different public intent"), probe)
    same_key_counter = calls[0][:2] == calls[1][:2] and calls[0][2] != calls[1][2]
    crash_host = host.clone()
    crash_anchor = Anchor.from_host(crash_host)
    crash_calls = []
    try:
        crash_anchor.sign(crash_host, 0, first, lambda *a: crash_calls.append(a), "after_anchor")
    except SimulatedCrash:
        pass
    crash_stale_rejected = False
    try:
        crash_anchor.sign(crash_host, 0, first, lambda *a: crash_calls.append(a))
    except StaleProof:
        crash_stale_rejected = True
    assert stale_rejected and stale_calls == 1 and same_key_counter
    assert crash_stale_rejected and not crash_calls
    return {"status": "PASS", "host_only_rollback_rejected": stale_rejected,
            "callbacks_after_stale_request": stale_calls,
            "both_states_rollback_reused_key_counter": same_key_counter,
            "both_states_rollback_counters": [c[1] for c in calls],
            "after_anchor_crash_rejected_stale_host": crash_stale_rejected,
            "callbacks_after_anchor_crash": len(crash_calls),
            "scope": "Software trusted-root emulator with callback probes. Hardware rollback protection and power-loss durability are assumptions."}


def run_receipt(upstream):
    """Add real SHRINCS signatures to the emulator's fault traces."""
    from wallet import SHRINCSBackend, make_fixture_key
    key = make_fixture_key(upstream, "anchor-reset-negative-control", depth=2)
    backend = SHRINCSBackend(upstream, key)
    key_id = bytes.fromhex(key.key_id)
    host = HostMap([KeyState(0, key_id, key.capacity)])
    anchor = Anchor.from_host(host)
    snapshot, old_root = host.clone(), anchor.root
    calls = []
    def sign(actual_key, counter, digest):
        if actual_key != key_id:
            raise AnchorError("callback key identity mismatch")
        calls.append((actual_key, counter, digest))
        signature = backend.sign(digest, counter)
        if not backend.verify(digest, signature):
            raise AnchorError("backend returned invalid signature")
        return signature
    first, second = H(b"anchor first real intent"), H(b"anchor second real intent")
    signature_a = anchor.sign(host, 0, first, sign)
    try:
        anchor.sign(snapshot, 0, second, sign)
        raise AssertionError("host rollback accepted")
    except StaleProof:
        pass
    callbacks_after_stale_request = len(calls)
    recovery = backend.sign(second, None)
    assert backend.verify(second, recovery) and len(recovery) == 5777
    # Deliberate unsupported threat: rollback the assumed-trusted root too.
    signature_b = Anchor(old_root, 1).sign(snapshot, 0, second, sign)
    assert calls[0][:2] == calls[1][:2] and calls[0][2] != calls[1][2]
    assert backend.verify(first, signature_a) and backend.verify(second, signature_b)
    return {"status": "PASS", "emulator": anchor_experiment(),
            "real_crypto": {
                "key_id": key.key_id, "counter_sequence": [row[1] for row in calls],
                "callbacks_after_stale_host_request": callbacks_after_stale_request,
                "both_states_rollback_valid_distinct_messages_same_key_counter": True,
                "stateful_signature_bytes": [len(signature_a), len(signature_b)],
                "signature_sha256": [H(signature_a).hex(), H(signature_b).hex()],
                "stateless_recovery_verified": True, "stateless_recovery_bytes": len(recovery),
                "stateless_recovery_sha256": H(recovery).hex()},
            "scope": "Real pinned SHRINCS on synthetic digests with a software anchor emulator; physical rollback prevention is unimplemented."}
