"""Transaction-derived host services for the pinned RegScript research VM.

This small host accepts canonical *stripped* transaction serialization and a
trusted, ordered tuple of spent outputs. It derives every BIP 341 aggregate
from those records. The records stand in for a node's UTXO lookup: this module
does not validate chain inclusion, finality, or the scripts of other inputs.
P2MR and leaf 0xe8 are the pinned proposal's candidate rules.

The digest implementation deliberately does not call the upstream
SighashContext, its serializers, or its hashing helpers. Tests compare the two
implementations after constructing both from the same parsed transaction.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256


MAX_MONEY = 21_000_000 * 100_000_000
MAX_TX_BYTES = 4_000_000
LEAF_VERSION = 0xE8
VALID_HASH_TYPES = frozenset((0, 1, 2, 3, 0x81, 0x82, 0x83))


def _uint(value: int, bits: int, name: str) -> None:
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f"{name} is outside uint{bits}")


def compact_size(value: int) -> bytes:
    _uint(value, 64, "CompactSize value")
    if value < 253:
        return bytes((value,))
    if value <= 0xFFFF:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xFFFFFFFF:
        return b"\xfe" + value.to_bytes(4, "little")
    return b"\xff" + value.to_bytes(8, "little")


def tagged_hash(tag: bytes, message: bytes) -> bytes:
    prefix = sha256(tag).digest()
    return sha256(prefix + prefix + message).digest()


def _blob(value: bytes, name: str) -> None:
    if type(value) is not bytes:
        raise ValueError(f"{name} must be immutable bytes")
    if len(value) > MAX_TX_BYTES:
        raise ValueError(f"{name} exceeds host size bound")


@dataclass(frozen=True)
class TxIn:
    outpoint: bytes
    sequence: int
    script_sig: bytes = b""

    def __post_init__(self) -> None:
        _blob(self.outpoint, "outpoint")
        if len(self.outpoint) != 36:
            raise ValueError("outpoint must have 36 bytes")
        _uint(self.sequence, 32, "sequence")
        _blob(self.script_sig, "scriptSig")

    def serialize(self) -> bytes:
        return (self.outpoint + compact_size(len(self.script_sig))
                + self.script_sig + self.sequence.to_bytes(4, "little"))


@dataclass(frozen=True)
class TxOut:
    amount: int
    script_pubkey: bytes

    def __post_init__(self) -> None:
        if type(self.amount) is not int or not 0 <= self.amount <= MAX_MONEY:
            raise ValueError("amount outside MoneyRange")
        _blob(self.script_pubkey, "scriptPubKey")

    def serialize(self) -> bytes:
        return (self.amount.to_bytes(8, "little")
                + compact_size(len(self.script_pubkey)) + self.script_pubkey)


@dataclass(frozen=True)
class Transaction:
    version: int
    inputs: tuple[TxIn, ...]
    outputs: tuple[TxOut, ...]
    lock_time: int

    def __post_init__(self) -> None:
        _uint(self.version, 32, "version")
        _uint(self.lock_time, 32, "lock time")
        if type(self.inputs) is not tuple or not self.inputs:
            raise ValueError("transaction needs an immutable nonempty input tuple")
        if type(self.outputs) is not tuple or not self.outputs:
            raise ValueError("transaction needs an immutable nonempty output tuple")
        if any(not isinstance(item, TxIn) for item in self.inputs):
            raise ValueError("invalid input record")
        if any(not isinstance(item, TxOut) for item in self.outputs):
            raise ValueError("invalid output record")
        if len({item.outpoint for item in self.inputs}) != len(self.inputs):
            raise ValueError("duplicate input outpoint")
        if sum(item.amount for item in self.outputs) > MAX_MONEY:
            raise ValueError("output aggregate outside MoneyRange")
        size = (8 + len(compact_size(len(self.inputs)))
                + len(compact_size(len(self.outputs)))
                + sum(40 + len(compact_size(len(item.script_sig)))
                      + len(item.script_sig) for item in self.inputs)
                + sum(8 + len(compact_size(len(item.script_pubkey)))
                      + len(item.script_pubkey) for item in self.outputs))
        if size > MAX_TX_BYTES:
            raise ValueError("stripped transaction exceeds host size bound")

    def serialize(self) -> bytes:
        return (self.version.to_bytes(4, "little")
                + compact_size(len(self.inputs))
                + b"".join(item.serialize() for item in self.inputs)
                + compact_size(len(self.outputs))
                + b"".join(item.serialize() for item in self.outputs)
                + self.lock_time.to_bytes(4, "little"))

    @classmethod
    def parse(cls, raw: bytes) -> Transaction:
        return parse(raw)


class _Reader:
    def __init__(self, raw: bytes):
        self.raw = raw
        self.pos = 0

    @property
    def remaining(self) -> int:
        return len(self.raw) - self.pos

    def take(self, size: int) -> bytes:
        if size < 0 or size > self.remaining:
            raise ValueError("truncated transaction")
        result = self.raw[self.pos:self.pos + size]
        self.pos += size
        return result

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "little")

    def compact(self) -> int:
        first = self.number(1)
        if first < 253:
            return first
        width = {253: 2, 254: 4, 255: 8}[first]
        value = self.number(width)
        if value < {2: 253, 4: 0x10000, 8: 0x100000000}[width]:
            raise ValueError("nonminimal CompactSize")
        return value

    def vector(self) -> bytes:
        return self.take(self.compact())


def parse(raw: bytes) -> Transaction:
    """Parse one canonical stripped transaction; witness framing is excluded."""
    _blob(raw, "serialized transaction")
    reader = _Reader(raw)
    version = reader.number(4)
    count = reader.compact()
    if not count or count > reader.remaining // 41:
        raise ValueError("invalid stripped input count")
    inputs = []
    for _ in range(count):
        outpoint = reader.take(36)
        script_sig = reader.vector()
        sequence = reader.number(4)
        inputs.append(TxIn(outpoint, sequence, script_sig))
    count = reader.compact()
    if not count or count > reader.remaining // 9:
        raise ValueError("invalid output count")
    outputs = []
    for _ in range(count):
        amount = reader.number(8)
        outputs.append(TxOut(amount, reader.vector()))
    lock_time = reader.number(4)
    if reader.remaining:
        raise ValueError("trailing transaction bytes")
    result = Transaction(version, tuple(inputs), tuple(outputs), lock_time)
    if result.serialize() != raw:
        raise ValueError("transaction serialization did not round-trip")
    return result


def tapleaf_hash(program: bytes) -> bytes:
    _blob(program, "program")
    return tagged_hash(b"TapLeaf", bytes((LEAF_VERSION,))
                       + compact_size(len(program)) + program)


def tapbranch(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise ValueError("TapBranch requires two 32-byte hashes")
    return tagged_hash(b"TapBranch", min(left, right) + max(left, right))


def _authentication_error(message: str):
    # Import lazily so canonical parsing remains usable without the VM checkout.
    try:
        from script_vm import ScriptFailure
    except ImportError:
        return ValueError(message)
    return ScriptFailure(message)


class HostContext:
    """Candidate host context derived from a transaction and trusted UTXOs.

    `spent_outputs[i]` must be the authentic output spent by `tx.inputs[i]`.
    The caller, standing in for a validating node, supplies that association.
    Neither the stream nor an aggregate hash can override it through this API.
    """

    leaf_version = LEAF_VERSION

    def __init__(self, raw_tx: bytes, spent_outputs: tuple[TxOut, ...],
                 input_index: int = 0, annex: bytes | None = None):
        self.tx = parse(raw_tx)
        if type(spent_outputs) is not tuple or len(spent_outputs) != len(self.tx.inputs):
            raise ValueError("spent output count must match the input vector")
        if any(not isinstance(item, TxOut) for item in spent_outputs):
            raise ValueError("invalid spent output record")
        if type(input_index) is not int or not 0 <= input_index < len(self.tx.inputs):
            raise ValueError("selected input index outside vector")
        total = sum(item.amount for item in spent_outputs)
        if total > MAX_MONEY:
            raise ValueError("input aggregate outside MoneyRange")
        if sum(item.amount for item in self.tx.outputs) > total:
            raise ValueError("outputs exceed input value")
        current = self.tx.inputs[input_index]
        spent = spent_outputs[input_index]
        if current.script_sig:
            raise ValueError("native P2MR input must have empty scriptSig")
        if len(spent.script_pubkey) != 34 or spent.script_pubkey[:2] != b"\x52\x20":
            raise ValueError("selected spent output must be P2MR")
        if annex is not None:
            _blob(annex, "annex")
            if not annex.startswith(b"\x50"):
                raise ValueError("annex must begin with 0x50")
        self.spent_outputs = spent_outputs
        self.input_index = input_index
        self.annex = annex
        self.version = self.tx.version
        self.lock_time = self.tx.lock_time
        self.input_outpoint = current.outpoint
        self.input_amount = spent.amount
        self.input_scriptpubkey = spent.script_pubkey
        self.input_sequence = current.sequence.to_bytes(4, "little")
        self.sha_prevouts = sha256(b"".join(i.outpoint for i in self.tx.inputs)).digest()
        self.sha_amounts = sha256(b"".join(o.amount.to_bytes(8, "little")
                                           for o in spent_outputs)).digest()
        self.sha_scriptpubkeys = sha256(b"".join(
            compact_size(len(o.script_pubkey)) + o.script_pubkey for o in spent_outputs)).digest()
        self.sha_sequences = sha256(b"".join(i.sequence.to_bytes(4, "little")
                                             for i in self.tx.inputs)).digest()
        self.sha_outputs = sha256(b"".join(o.serialize() for o in self.tx.outputs)).digest()
        self.sha_single_output = (sha256(self.tx.outputs[input_index].serialize()).digest()
                                  if input_index < len(self.tx.outputs) else None)

    def tapleaf_hash(self, encoded_script: bytes) -> bytes:
        return tapleaf_hash(encoded_script)

    def authenticate_leaf(self, program: bytes, control: bytes) -> bytes:
        if (type(control) is not bytes or not 1 <= len(control) <= 4097
                or (len(control) - 1) % 32 or control[0] != 0xE9):
            raise _authentication_error("invalid candidate P2MR control block")
        leaf = self.tapleaf_hash(program)
        root = leaf
        for position in range(1, len(control), 32):
            root = tapbranch(root, control[position:position + 32])
        if self.input_scriptpubkey != b"\x52\x20" + root:
            raise _authentication_error("candidate P2MR commitment mismatch")
        return leaf

    def sigmsg(self, hash_type: int = 0, *, annex_digest: bytes | None = None) -> bytes:
        if type(hash_type) is not int or hash_type not in VALID_HASH_TYPES:
            raise ValueError("undefined BIP 341 hash type")
        chunks = [bytes((hash_type,)), self.version.to_bytes(4, "little"),
                  self.lock_time.to_bytes(4, "little")]
        if not hash_type & 0x80:
            chunks.extend((self.sha_prevouts, self.sha_amounts,
                           self.sha_scriptpubkeys, self.sha_sequences))
        if (hash_type & 3) not in (2, 3):
            chunks.append(self.sha_outputs)
        chunks.append(bytes((2 + (self.annex is not None),)))
        if hash_type & 0x80:
            chunks.extend((self.input_outpoint, self.input_amount.to_bytes(8, "little"),
                           compact_size(len(self.input_scriptpubkey)),
                           self.input_scriptpubkey, self.input_sequence))
        else:
            chunks.append(self.input_index.to_bytes(4, "little"))
        if self.annex is not None:
            actual = sha256(compact_size(len(self.annex)) + self.annex).digest()
            if annex_digest is not None and annex_digest != actual:
                raise ValueError("supplied annex digest disagrees with actual annex")
            chunks.append(actual)
        elif annex_digest is not None:
            raise ValueError("annex digest supplied without an annex")
        if hash_type & 3 == 3:
            if self.sha_single_output is None:
                raise ValueError("SIGHASH_SINGLE has no corresponding output")
            chunks.append(self.sha_single_output)
        return b"".join(chunks)

    def preimage(self, encoded_script: bytes, codesep_pos: int, hash_type: int = 0) -> bytes:
        _uint(codesep_pos, 32, "signature site")
        return (b"\x00" + self.sigmsg(hash_type) + self.tapleaf_hash(encoded_script)
                + b"\x00" + codesep_pos.to_bytes(4, "little"))

    def digest(self, encoded_script: bytes, codesep_pos: int, hash_type: int = 0) -> bytes:
        return tagged_hash(b"TapSighash", self.preimage(encoded_script, codesep_pos, hash_type))
