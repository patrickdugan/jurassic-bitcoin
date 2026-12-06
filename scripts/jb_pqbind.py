#!/usr/bin/env python3
"""BIP-PQBIND (JB-PQBIND-01): Scoped Hash-Adaptor Signatures (KEYTYPE 0x51).

Reference implementation of the BIP-PQBIND Tapscript / P2MR unknown-key type:
  - 33-byte public key: 0x51 || K
  - K = TaggedHash("PQBIND/Key/v1", flags || wots_pk || adaptor_hash || output_commit)
  - Constant-time WOTS+C (n=16 B, w=64, L=27, fixed digit sum S=851 -> exact 850 chain hashes)
  - Single Tapscript stack element <= 520 B (1 B / 33 B / 469 B / 501 B)
  - Locked sighash modes:
      0b00: SIGHASH_DEFAULT (0x00)
      0b01: SIGHASH_ALL | ANYONECANPAY (0x81), mandatory in_idx == 0
      0b10: SIGHASH_SINGLE | ANYONECANPAY (0x83), mandatory in_idx < len(tx.vout)
  - Full BIP 341 Taproot P2TR output tweaking, TapSighash, and BIP 144 witness serialization.

This module is research software for differential evaluation against Bitcoin Core 31.1
on local testnet4 / regtest. KEYTYPE 0x51 is unallocated and NOT active consensus.
"""

from __future__ import annotations

import hashlib
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Sequence

# ---------------------------------------------------------------------------
# Constants & secp256k1 parameters (BIP 340 / 341)
# ---------------------------------------------------------------------------

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
# BIP 341 canonical NUMS internal key H = lift_x(0x50929b74...)
BIP341_NUMS_X = bytes.fromhex(
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
)

KEYTYPE_PQBIND = 0x51
PQBIND_KEY_VERSION = 0x51
MAX_SCRIPT_ELEMENT = 520

# Flags bitfield
MODE_DEFAULT = 0x00          # SIGHASH_DEFAULT (0x00)
MODE_ALL_ACP = 0x01          # SIGHASH_ALL | ANYONECANPAY (0x81), in_idx == 0
MODE_SINGLE_ACP = 0x02       # SIGHASH_SINGLE | ANYONECANPAY (0x83), in_idx < len(vout)
MODE_RESERVED = 0x03

FLAG_HAS_WOTS = 0x04
FLAG_HAS_ADAPTOR = 0x08
FLAG_HAS_OUT_COMMIT = 0x10
FLAGS_RESERVED_MASK = 0xE0

MODE_TO_SIGHASH = {
    MODE_DEFAULT: 0x00,
    MODE_ALL_ACP: 0x81,
    MODE_SINGLE_ACP: 0x83,
}

# WOTS+C parameters: n=16 B (128-bit chains), w=64 (6-bit digits), L=27, S=851
WOTS_N = 16
WOTS_W = 64
WOTS_MAX_DIGIT = WOTS_W - 1  # 63
WOTS_L = 27
WOTS_TARGET_SUM = 851
WOTS_VERIFY_STEPS = WOTS_L * WOTS_MAX_DIGIT - WOTS_TARGET_SUM  # exact 850 hashes

ZERO32 = bytes(32)

# Bitcoin Tapscript opcodes
OP_0 = 0x00
OP_1 = 0x51
OP_DROP = 0x75
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_SHA256 = 0xA8
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKLOCKTIMEVERIFY = 0xB1
OP_CHECKSEQUENCEVERIFY = 0xB2
OP_CHECKSIGADD = 0xBA
OP_RETURN = 0x6A


class PQBindReject(ValueError):
    """Consensus rejection under BIP-PQBIND."""


# ---------------------------------------------------------------------------
# Hashing & secp256k1 point arithmetic
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


_TAG_CACHE: dict[str, bytes] = {}


def tagged_hash(tag: str, data: bytes) -> bytes:
    prefix = _TAG_CACHE.get(tag)
    if prefix is None:
        h = sha256(tag.encode("ascii"))
        prefix = h + h
        _TAG_CACHE[tag] = prefix
    return sha256(prefix + data)


def point_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % SECP_P, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def point_mul(p: tuple[int, int], k: int) -> tuple[int, int] | None:
    k %= SECP_N
    res = None
    addend = p
    while k:
        if k & 1:
            res = point_add(res, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return res


def lift_x(x_bytes: bytes) -> tuple[int, int]:
    if len(x_bytes) != 32:
        raise ValueError("x-only pubkey must be 32 bytes")
    x = int.from_bytes(x_bytes, "big")
    if x >= SECP_P:
        raise ValueError("x >= field prime")
    y_sq = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y_sq, (SECP_P + 1) // 4, SECP_P)
    if pow(y, 2, SECP_P) != y_sq:
        raise ValueError("x not on secp256k1")
    return (x, y if (y & 1) == 0 else SECP_P - y)


def taproot_tweak_pubkey(
    internal_x: bytes, merkle_root: bytes
) -> tuple[bytes, int]:
    """Return (output_x_32b, parity_bit) for BIP 341 P2TR."""
    P = lift_x(internal_x)
    t = int.from_bytes(tagged_hash("TapTweak", internal_x + merkle_root), "big")
    if t >= SECP_N:
        raise ValueError("TapTweak >= SECP_N")
    Q = point_add(P, point_mul(SECP_G, t))
    if Q is None:
        raise ValueError("TapTweak hit point at infinity")
    return Q[0].to_bytes(32, "big"), (Q[1] & 1)


# ---------------------------------------------------------------------------
# Script encoding & Taproot Merkle tree
# ---------------------------------------------------------------------------

def compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative compact_size")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def push_data(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b"\x00"
    if n <= 75:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", n) + data
    raise ValueError("push too large")


def encode_script_num(value: int) -> bytes:
    """Minimal CScriptNum encoding."""
    if value == 0:
        return b""
    neg = value < 0
    abs_val = -value if neg else value
    out = bytearray()
    while abs_val:
        out.append(abs_val & 0xFF)
        abs_val >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def push_int(value: int) -> bytes:
    if value == 0:
        return bytes([OP_0])
    if 1 <= value <= 16:
        return bytes([0x50 + value])
    return push_data(encode_script_num(value))


def tapleaf_hash(script: bytes, leaf_version: int = 0xC0) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)


def tapbranch_hash(a: bytes, b: bytes) -> bytes:
    assert len(a) == 32 and len(b) == 32
    return tagged_hash("TapBranch", a + b if a < b else b + a)


@dataclass(frozen=True)
class TapTree:
    """Binary Merkle tree of Tapscripts (supports 1..65536 leaves)."""

    leaves: tuple[bytes, ...]
    root: bytes
    paths: tuple[tuple[bytes, ...], ...]
    internal_x: bytes
    output_x: bytes
    parity: int

    @property
    def script_pubkey(self) -> bytes:
        return b"\x51\x20" + self.output_x

    def control_block(self, leaf_index: int) -> bytes:
        return bytes([0xC0 | self.parity]) + self.internal_x + b"".join(self.paths[leaf_index])


def build_tap_tree(
    leaves: Sequence[bytes], internal_x: bytes = BIP341_NUMS_X
) -> TapTree:
    """Build a balanced binary Taproot Merkle tree and control blocks."""
    if not leaves:
        raise ValueError("TapTree requires at least one leaf")
    leaf_tuple = tuple(leaves)
    n = len(leaf_tuple)
    # Build recursive tree returning (hash, list_of_(leaf_idx, path))
    def _build(indices: list[int]) -> tuple[bytes, dict[int, list[bytes]]]:
        if len(indices) == 1:
            idx = indices[0]
            return tapleaf_hash(leaf_tuple[idx]), {idx: []}
        mid = len(indices) // 2
        lh, lpaths = _build(indices[:mid])
        rh, rpaths = _build(indices[mid:])
        merged: dict[int, list[bytes]] = {}
        for idx, p in lpaths.items():
            merged[idx] = p + [rh]
        for idx, p in rpaths.items():
            merged[idx] = p + [lh]
        return tapbranch_hash(lh, rh), merged

    root, path_map = _build(list(range(n)))
    paths = tuple(tuple(path_map[i]) for i in range(n))
    output_x, parity = taproot_tweak_pubkey(internal_x, root)
    return TapTree(
        leaves=leaf_tuple,
        root=root,
        paths=paths,
        internal_x=internal_x,
        output_x=output_x,
        parity=parity,
    )


def verify_control_block(
    script_pubkey: bytes, leaf_script: bytes, control_block: bytes
) -> bytes:
    """Verify BIP 341 Taproot script-path commitment and return tapleaf_hash."""
    if len(script_pubkey) != 34 or script_pubkey[:2] != b"\x51\x20":
        raise PQBindReject("not a P2TR output")
    if len(control_block) < 33 or (len(control_block) - 33) % 32 != 0:
        raise PQBindReject("invalid control block length")
    leaf_ver = control_block[0] & 0xFE
    parity = control_block[0] & 0x01
    if leaf_ver != 0xC0:
        raise PQBindReject(f"unsupported tapleaf version 0x{leaf_ver:02x}")
    internal_x = control_block[1:33]
    leaf_h = tapleaf_hash(leaf_script, leaf_ver)
    cur = leaf_h
    for off in range(33, len(control_block), 32):
        sib = control_block[off : off + 32]
        cur = tapbranch_hash(cur, sib)
    out_x, exp_parity = taproot_tweak_pubkey(internal_x, cur)
    if out_x != script_pubkey[2:] or exp_parity != parity:
        raise PQBindReject("control block Taproot commitment mismatch")
    return leaf_h


# ---------------------------------------------------------------------------
# SegWit Transaction & BIP 341 TapSighash
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TxIn:
    prev_txid_le: bytes   # 32 bytes internal byte order
    vout: int
    script_sig: bytes = b""
    sequence: int = 0xFFFFFFFD

    def outpoint(self) -> bytes:
        assert len(self.prev_txid_le) == 32
        return self.prev_txid_le + struct.pack("<I", self.vout)


@dataclass(frozen=True)
class TxOut:
    value: int
    script_pubkey: bytes

    def serialize(self) -> bytes:
        return struct.pack("<Q", self.value) + compact_size(len(self.script_pubkey)) + self.script_pubkey


@dataclass(frozen=True)
class PrevOut:
    value: int
    script_pubkey: bytes


@dataclass(frozen=True)
class SegWitTx:
    version: int
    vin: tuple[TxIn, ...]
    vout: tuple[TxOut, ...]
    witnesses: tuple[tuple[bytes, ...], ...]
    locktime: int = 0

    def serialize_base(self) -> bytes:
        parts = [struct.pack("<i", self.version), compact_size(len(self.vin))]
        for inp in self.vin:
            parts.append(inp.outpoint())
            parts.append(compact_size(len(inp.script_sig)) + inp.script_sig)
            parts.append(struct.pack("<I", inp.sequence))
        parts.append(compact_size(len(self.vout)))
        for out in self.vout:
            parts.append(out.serialize())
        parts.append(struct.pack("<I", self.locktime))
        return b"".join(parts)

    def serialize_witness(self) -> bytes:
        has_wit = any(len(w) > 0 for w in self.witnesses)
        if not has_wit:
            return self.serialize_base()
        assert len(self.witnesses) == len(self.vin)
        parts = [struct.pack("<i", self.version), b"\x00\x01", compact_size(len(self.vin))]
        for inp in self.vin:
            parts.append(inp.outpoint())
            parts.append(compact_size(len(inp.script_sig)) + inp.script_sig)
            parts.append(struct.pack("<I", inp.sequence))
        parts.append(compact_size(len(self.vout)))
        for out in self.vout:
            parts.append(out.serialize())
        for stack in self.witnesses:
            parts.append(compact_size(len(stack)))
            for item in stack:
                parts.append(compact_size(len(item)) + item)
        parts.append(struct.pack("<I", self.locktime))
        return b"".join(parts)

    def txid_bytes_le(self) -> bytes:
        return dsha256(self.serialize_base())

    def txid_hex(self) -> str:
        return self.txid_bytes_le()[::-1].hex()

    def wtxid_hex(self) -> str:
        return dsha256(self.serialize_witness())[::-1].hex()

    def weight(self) -> int:
        base = len(self.serialize_base())
        total = len(self.serialize_witness())
        return base * 3 + total

    def vsize(self) -> int:
        return (self.weight() + 3) // 4


def tx_sha_outputs(tx: SegWitTx) -> bytes:
    return sha256(b"".join(o.serialize() for o in tx.vout))


def tap_sighash(
    tx: SegWitTx,
    prevouts: Sequence[PrevOut],
    in_idx: int,
    hash_type: int,
    tapleaf: bytes,
    *,
    key_version: int = PQBIND_KEY_VERSION,
    codesep_pos: int = 0xFFFFFFFF,
    annex: bytes | None = None,
) -> bytes:
    """Exact BIP 341 TapSighash for script-path execution (ext_flag=1)."""
    if hash_type not in (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83):
        raise PQBindReject(f"invalid BIP341 hash_type 0x{hash_type:02x}")
    if not (0 <= in_idx < len(tx.vin)) or len(prevouts) != len(tx.vin):
        raise PQBindReject("prevout/input index mismatch")
    base_type = hash_type & 0x03
    acp = bool(hash_type & 0x80)
    buf = bytearray([0x00, hash_type])
    buf += struct.pack("<iI", tx.version, tx.locktime)
    if not acp:
        buf += sha256(b"".join(i.outpoint() for i in tx.vin))
        buf += sha256(b"".join(struct.pack("<Q", p.value) for p in prevouts))
        buf += sha256(
            b"".join(compact_size(len(p.script_pubkey)) + p.script_pubkey for p in prevouts)
        )
        buf += sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.vin))
    if base_type in (0, 1):
        buf += tx_sha_outputs(tx)
    spend_type = 0x02 + (1 if annex is not None else 0)
    buf.append(spend_type)
    if acp:
        inp = tx.vin[in_idx]
        po = prevouts[in_idx]
        buf += inp.outpoint()
        buf += struct.pack("<Q", po.value)
        buf += compact_size(len(po.script_pubkey)) + po.script_pubkey
        buf += struct.pack("<I", inp.sequence)
    else:
        buf += struct.pack("<I", in_idx)
    if annex is not None:
        buf += sha256(compact_size(len(annex)) + annex)
    if base_type == 3:
        if in_idx >= len(tx.vout):
            raise PQBindReject("SIGHASH_SINGLE missing matching output")
        buf += sha256(tx.vout[in_idx].serialize())
    buf += tapleaf + bytes([key_version]) + struct.pack("<I", codesep_pos)
    return tagged_hash("TapSighash", bytes(buf))


# ---------------------------------------------------------------------------
# Constant-time WOTS+C (n=16 B, w=64, L=27, fixed sum S=851)
# ---------------------------------------------------------------------------

def _chain_step(pk_seed: bytes, chain_idx: int, step_idx: int, node: bytes) -> bytes:
    return sha256(
        b"PQBIND/Chain/v1" + pk_seed + bytes([chain_idx, step_idx]) + node
    )[:WOTS_N]


def _chain_advance(
    pk_seed: bytes, chain_idx: int, start: int, steps: int, node: bytes
) -> bytes:
    cur = node
    for s in range(start, start + steps):
        cur = _chain_step(pk_seed, chain_idx, s, cur)
    return cur


def _extract_wots_digits(digest: bytes) -> tuple[int, ...]:
    """Extract L=27 6-bit digits (162 bits MSB-first) from a 32-byte digest."""
    val = int.from_bytes(digest[:21], "big") >> 6  # top 162 of 168 bits
    digits = [0] * WOTS_L
    for i in range(WOTS_L - 1, -1, -1):
        digits[i] = val & 0x3F
        val >>= 6
    return tuple(digits)


def wots_msg_digits(
    salt: bytes, ctr: int, sighash_digest: bytes, adaptor_hash: bytes
) -> tuple[int, ...]:
    msg = tagged_hash(
        "PQBIND/Msg/v1",
        salt + struct.pack("<I", ctr) + sighash_digest + adaptor_hash,
    )
    return _extract_wots_digits(msg)


@dataclass(frozen=True)
class WotsKeyPair:
    pk_seed: bytes              # 16 bytes
    sk_nodes: tuple[bytes, ...] # 27 x 16 bytes
    pk_root: bytes              # 32 bytes

    @classmethod
    def generate(cls, seed: bytes | None = None) -> "WotsKeyPair":
        master = seed if seed is not None else secrets.token_bytes(32)
        pk_seed = tagged_hash("PQBIND/Seed/v1", master)[:WOTS_N]
        sk = tuple(
            tagged_hash("PQBIND/SK/v1", master + bytes([i]))[:WOTS_N]
            for i in range(WOTS_L)
        )
        tops = [
            _chain_advance(pk_seed, i, 0, WOTS_MAX_DIGIT, sk[i])
            for i in range(WOTS_L)
        ]
        pk_root = tagged_hash("PQBIND/WOTS/v1", pk_seed + b"".join(tops))
        return cls(pk_seed=pk_seed, sk_nodes=sk, pk_root=pk_root)

    def sign(
        self,
        sighash_digest: bytes,
        adaptor_hash: bytes = ZERO32,
        *,
        salt: bytes | None = None,
        max_trials: int = 100_000,
    ) -> tuple[bytes, dict]:
        """Sign sighash_digest + adaptor_hash, returning (468B WOTS+C payload, metrics)."""
        salt_b = salt if salt is not None else secrets.token_bytes(WOTS_N)
        assert len(salt_b) == WOTS_N and len(sighash_digest) == 32 and len(adaptor_hash) == 32
        t0 = time.perf_counter()
        for ctr in range(max_trials):
            digits = wots_msg_digits(salt_b, ctr, sighash_digest, adaptor_hash)
            if sum(digits) == WOTS_TARGET_SUM:
                chains = b"".join(
                    _chain_advance(self.pk_seed, i, 0, digits[i], self.sk_nodes[i])
                    for i in range(WOTS_L)
                )
                payload = self.pk_seed + salt_b + struct.pack("<I", ctr) + chains
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                return payload, {
                    "ctr": ctr,
                    "trials": ctr + 1,
                    "sign_ms": round(elapsed_ms, 3),
                    "digit_sum": sum(digits),
                    "payload_bytes": len(payload),
                }
        raise RuntimeError(f"WOTS+C counter exhausted {max_trials} trials")


def verify_wots_payload(
    payload: bytes, sighash_digest: bytes, adaptor_hash: bytes
) -> tuple[bytes, int]:
    """Verify WOTS+C payload; return (computed pk_root, exact chain_hash_count)."""
    expected_len = WOTS_N + WOTS_N + 4 + WOTS_L * WOTS_N  # 468 bytes
    if len(payload) != expected_len:
        raise PQBindReject(f"WOTS+C payload length {len(payload)} != {expected_len}")
    pk_seed = payload[0:16]
    salt = payload[16:32]
    (ctr,) = struct.unpack("<I", payload[32:36])
    digits = wots_msg_digits(salt, ctr, sighash_digest, adaptor_hash)
    if sum(digits) != WOTS_TARGET_SUM:
        raise PQBindReject(f"WOTS+C digit sum {sum(digits)} != {WOTS_TARGET_SUM}")
    tops = []
    chain_hashes = 0
    off = 36
    for i in range(WOTS_L):
        node = payload[off : off + WOTS_N]
        off += WOTS_N
        rem = WOTS_MAX_DIGIT - digits[i]
        chain_hashes += rem
        tops.append(_chain_advance(pk_seed, i, digits[i], rem, node))
    assert chain_hashes == WOTS_VERIFY_STEPS
    pk_root = tagged_hash("PQBIND/WOTS/v1", pk_seed + b"".join(tops))
    return pk_root, chain_hashes


# ---------------------------------------------------------------------------
# BIP-PQBIND Key Commitment, Witness Builder & Consensus Verifier
# ---------------------------------------------------------------------------

def pqbind_key_commitment(
    flags: int,
    wots_pk: bytes = ZERO32,
    adaptor_hash: bytes = ZERO32,
    output_commit: bytes = ZERO32,
) -> bytes:
    """Compute the 33-byte KEYTYPE 0x51 public key: 0x51 || K."""
    if flags & FLAGS_RESERVED_MASK:
        raise ValueError("reserved flag bits set")
    if (flags & 0x03) == MODE_RESERVED:
        raise ValueError("reserved sighash mode")
    if not (flags & FLAG_HAS_WOTS) and wots_pk != ZERO32:
        raise ValueError("HAS_WOTS=0 requires zero wots_pk")
    if not (flags & FLAG_HAS_ADAPTOR) and adaptor_hash != ZERO32:
        raise ValueError("HAS_ADAPTOR=0 requires zero adaptor_hash")
    if not (flags & FLAG_HAS_OUT_COMMIT) and output_commit != ZERO32:
        raise ValueError("HAS_OUT_COMMIT=0 requires zero output_commit")
    K = tagged_hash(
        "PQBIND/Key/v1", bytes([flags]) + wots_pk + adaptor_hash + output_commit
    )
    return bytes([KEYTYPE_PQBIND]) + K


def make_pqbind_leaf(pk33: bytes) -> bytes:
    assert len(pk33) == 33 and pk33[0] == KEYTYPE_PQBIND
    return push_data(pk33) + bytes([OP_CHECKSIG])


def make_cltv_pqbind_leaf(locktime: int, pk33: bytes) -> bytes:
    assert len(pk33) == 33 and pk33[0] == KEYTYPE_PQBIND
    return push_int(locktime) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP]) + push_data(pk33) + bytes([OP_CHECKSIG])


def make_csv_pqbind_leaf(delay: int, pk33: bytes) -> bytes:
    assert len(pk33) == 33 and pk33[0] == KEYTYPE_PQBIND
    return push_int(delay) + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP]) + push_data(pk33) + bytes([OP_CHECKSIG])


def make_quorum_pqbind_leaf(pks: Sequence[bytes], threshold: int) -> bytes:
    """t-of-n PQBIND quorum using OP_CHECKSIG / OP_CHECKSIGADD."""
    assert len(pks) >= threshold >= 1
    out = bytearray()
    for i, pk in enumerate(pks):
        assert len(pk) == 33 and pk[0] == KEYTYPE_PQBIND
        out += push_data(pk)
        out.append(OP_CHECKSIG if i == 0 else OP_CHECKSIGADD)
    out += push_int(threshold) + bytes([OP_EQUAL])
    return bytes(out)


def build_pqbind_witness_item(
    flags: int,
    tx: SegWitTx,
    prevouts: Sequence[PrevOut],
    in_idx: int,
    tapleaf: bytes,
    *,
    wots_key: WotsKeyPair | None = None,
    adaptor_preimage: bytes | None = None,
    salt: bytes | None = None,
) -> tuple[bytes, dict]:
    """Construct the single <=520 B BIP-PQBIND witness element."""
    mode = flags & 0x03
    if mode == MODE_RESERVED or (flags & FLAGS_RESERVED_MASK):
        raise ValueError("invalid flags")
    hash_type = MODE_TO_SIGHASH[mode]
    adaptor_hash = ZERO32
    if flags & FLAG_HAS_ADAPTOR:
        if adaptor_preimage is None or len(adaptor_preimage) != 32:
            raise ValueError("HAS_ADAPTOR requires 32-byte adaptor_preimage")
        adaptor_hash = sha256(adaptor_preimage)
    out = bytearray([flags])
    metrics: dict = {"flags": f"0x{flags:02x}", "sighash_type": f"0x{hash_type:02x}"}
    if flags & FLAG_HAS_WOTS:
        if wots_key is None:
            raise ValueError("HAS_WOTS requires WotsKeyPair")
        sh = tap_sighash(tx, prevouts, in_idx, hash_type, tapleaf)
        wots_payload, w_metrics = wots_key.sign(sh, adaptor_hash, salt=salt)
        out += wots_payload
        metrics["wots"] = w_metrics
    if flags & FLAG_HAS_ADAPTOR:
        assert adaptor_preimage is not None
        out += adaptor_preimage
    item = bytes(out)
    assert len(item) <= MAX_SCRIPT_ELEMENT, f"witness item {len(item)} > 520"
    metrics["witness_item_bytes"] = len(item)
    return item, metrics


def verify_pqbind_checksig(
    pk33: bytes,
    sig: bytes,
    tx: SegWitTx,
    prevouts: Sequence[PrevOut],
    in_idx: int,
    tapleaf: bytes,
    *,
    codesep_pos: int = 0xFFFFFFFF,
) -> tuple[bool, dict]:
    """Normative BIP-PQBIND verification rule for OP_CHECKSIG[VERIFY|ADD].

    Empty sig follows BIP 342 empty-sig behavior (returns False, no abort).
    Invalid nonempty sig raises PQBindReject (immediate script abort).
    """
    if len(pk33) != 33 or pk33[0] != KEYTYPE_PQBIND:
        raise PQBindReject("not a KEYTYPE 0x51 public key")
    if len(sig) == 0:
        return False, {"empty": True}
    if len(sig) > MAX_SCRIPT_ELEMENT:
        raise PQBindReject(f"witness item exceeds {MAX_SCRIPT_ELEMENT} bytes")

    flags = sig[0]
    if flags & FLAGS_RESERVED_MASK:
        raise PQBindReject(f"reserved flag bits set in 0x{flags:02x}")
    mode = flags & 0x03
    if mode == MODE_RESERVED:
        raise PQBindReject("reserved sighash mode 0b11")

    has_wots = bool(flags & FLAG_HAS_WOTS)
    has_adaptor = bool(flags & FLAG_HAS_ADAPTOR)
    has_out_commit = bool(flags & FLAG_HAS_OUT_COMMIT)

    # Anti-output-sharing-burn and SIGHASH_SINGLE bounds
    if mode == MODE_ALL_ACP and in_idx != 0:
        raise PQBindReject(f"MODE_ALL_ACP requires in_idx==0, got {in_idx}")
    if mode == MODE_SINGLE_ACP and in_idx >= len(tx.vout):
        raise PQBindReject(
            f"MODE_SINGLE_ACP out-of-range: in_idx={in_idx} >= len(vout)={len(tx.vout)}"
        )

    expected_len = 1 + (468 if has_wots else 0) + (32 if has_adaptor else 0)
    if len(sig) != expected_len:
        raise PQBindReject(f"sig length {len(sig)} != expected {expected_len} for flags 0x{flags:02x}")

    off = 1
    wots_payload = sig[off : off + 468] if has_wots else b""
    off += 468 if has_wots else 0
    adaptor_preimage = sig[off : off + 32] if has_adaptor else b""

    adaptor_hash = sha256(adaptor_preimage) if has_adaptor else ZERO32

    if has_out_commit:
        if mode in (MODE_DEFAULT, MODE_ALL_ACP):
            output_commit = tx_sha_outputs(tx)
        else:
            output_commit = sha256(tx.vout[in_idx].serialize())
    else:
        output_commit = ZERO32

    chain_hashes = 0
    if has_wots:
        hash_type = MODE_TO_SIGHASH[mode]
        sh = tap_sighash(tx, prevouts, in_idx, hash_type, tapleaf, codesep_pos=codesep_pos)
        wots_pk, chain_hashes = verify_wots_payload(wots_payload, sh, adaptor_hash)
    else:
        wots_pk = ZERO32

    computed_K = tagged_hash(
        "PQBIND/Key/v1", bytes([flags]) + wots_pk + adaptor_hash + output_commit
    )
    if computed_K != pk33[1:]:
        raise PQBindReject("PQBIND key commitment mismatch (wrong key, adaptor, flag, or outputs)")

    return True, {
        "flags": f"0x{flags:02x}",
        "sighash_mode": mode,
        "has_wots": has_wots,
        "has_adaptor": has_adaptor,
        "has_out_commit": has_out_commit,
        "chain_hashes": chain_hashes,
        "witness_item_bytes": len(sig),
    }


def _parse_minimal_script(script: bytes) -> list[tuple[int, bytes | None]]:
    """Decode Tapscript opcodes and pushes."""
    ops: list[tuple[int, bytes | None]] = []
    pos = 0
    n = len(script)
    while pos < n:
        op = script[pos]
        pos += 1
        if 1 <= op <= 75:
            if pos + op > n:
                raise PQBindReject("truncated pushdata")
            ops.append((op, script[pos : pos + op]))
            pos += op
        elif op == 0x4C:
            if pos >= n:
                raise PQBindReject("truncated OP_PUSHDATA1")
            ln = script[pos]
            pos += 1
            if pos + ln > n:
                raise PQBindReject("truncated OP_PUSHDATA1 payload")
            ops.append((op, script[pos : pos + ln]))
            pos += ln
        else:
            ops.append((op, None))
    return ops


def _decode_script_num(data: bytes) -> int:
    if len(data) == 0:
        return 0
    if len(data) > 5:
        raise PQBindReject("script num too long")
    val = int.from_bytes(data, "little")
    if data[-1] & 0x80:
        mask = 1 << (8 * len(data) - 1)
        return -(val & ~mask)
    return val


def verify_pqbind_tapscript_input(
    tx: SegWitTx, prevouts: Sequence[PrevOut], in_idx: int
) -> dict:
    """Verify a Tapscript input using the BIP-PQBIND unknown-key rules.

    Supports single-key, CLTV-gated, CSV-gated, and t-of-n OP_CHECKSIGADD quorum leaves.
    """
    wit = tx.witnesses[in_idx]
    if len(wit) < 2:
        raise PQBindReject("Tapscript witness needs at least [script, control_block]")
    script = wit[-2]
    control = wit[-1]
    stack: list[bytes] = list(wit[:-2])
    for item in stack:
        if len(item) > MAX_SCRIPT_ELEMENT:
            raise PQBindReject("witness stack item > 520 B")

    leaf_h = verify_control_block(prevouts[in_idx].script_pubkey, script, control)
    ops = _parse_minimal_script(script)
    checks: list[dict] = []
    total_chain_hashes = 0

    for opcode, payload in ops:
        if payload is not None:
            stack.append(payload)
        elif opcode == OP_0:
            stack.append(b"")
        elif 0x51 <= opcode <= 0x60:
            stack.append(encode_script_num(opcode - 0x50))
        elif opcode == OP_DROP:
            if not stack:
                raise PQBindReject("OP_DROP stack underflow")
            stack.pop()
        elif opcode == OP_SHA256:
            if not stack:
                raise PQBindReject("OP_SHA256 stack underflow")
            stack.append(sha256(stack.pop()))
        elif opcode == OP_EQUAL:
            if len(stack) < 2:
                raise PQBindReject("OP_EQUAL stack underflow")
            b, a = stack.pop(), stack.pop()
            stack.append(b"\x01" if a == b else b"")
        elif opcode == OP_EQUALVERIFY:
            if len(stack) < 2:
                raise PQBindReject("OP_EQUALVERIFY stack underflow")
            b, a = stack.pop(), stack.pop()
            if a != b:
                raise PQBindReject("OP_EQUALVERIFY failed")
        elif opcode == OP_CHECKLOCKTIMEVERIFY:
            if not stack:
                raise PQBindReject("OP_CLTV stack underflow")
            lock = _decode_script_num(stack[-1])
            if lock < 0 or tx.vin[in_idx].sequence == 0xFFFFFFFF:
                raise PQBindReject("OP_CLTV invalid locktime or final sequence")
            if (tx.locktime < 500_000_000) != (lock < 500_000_000):
                raise PQBindReject("OP_CLTV locktime domain mismatch")
            if tx.locktime < lock:
                raise PQBindReject(f"OP_CLTV unsatisfied: tx.locktime {tx.locktime} < {lock}")
        elif opcode == OP_CHECKSEQUENCEVERIFY:
            if not stack:
                raise PQBindReject("OP_CSV stack underflow")
            req = _decode_script_num(stack[-1])
            if req < 0:
                raise PQBindReject("OP_CSV negative")
            if tx.version < 2:
                raise PQBindReject("OP_CSV requires tx.version >= 2")
            seq = tx.vin[in_idx].sequence
            if seq & (1 << 31):
                raise PQBindReject("OP_CSV sequence disable flag set")
            if (seq & 0xFFFF) < (req & 0xFFFF):
                raise PQBindReject(f"OP_CSV unsatisfied: seq {seq & 0xFFFF} < {req & 0xFFFF}")
        elif opcode in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
            if len(stack) < 2:
                raise PQBindReject("OP_CHECKSIG stack underflow")
            pk = stack.pop()
            sig = stack.pop()
            ok, meta = verify_pqbind_checksig(pk, sig, tx, prevouts, in_idx, leaf_h)
            total_chain_hashes += meta.get("chain_hashes", 0)
            checks.append(meta)
            if opcode == OP_CHECKSIGVERIFY:
                if not ok:
                    raise PQBindReject("OP_CHECKSIGVERIFY empty signature")
            else:
                stack.append(b"\x01" if ok else b"")
        elif opcode == OP_CHECKSIGADD:
            if len(stack) < 3:
                raise PQBindReject("OP_CHECKSIGADD stack underflow")
            pk = stack.pop()
            acc = _decode_script_num(stack.pop())
            sig = stack.pop()
            ok, meta = verify_pqbind_checksig(pk, sig, tx, prevouts, in_idx, leaf_h)
            total_chain_hashes += meta.get("chain_hashes", 0)
            checks.append(meta)
            stack.append(encode_script_num(acc + (1 if ok else 0)))
        else:
            raise PQBindReject(f"unsupported opcode 0x{opcode:02x} in reference interpreter")

    if len(stack) != 1 or not any(b != 0 for b in stack[0]):
        raise PQBindReject("Tapscript cleanstack/truthiness failure")

    return {
        "ok": True,
        "tapleaf_hash": leaf_h.hex(),
        "checks": checks,
        "total_chain_hashes": total_chain_hashes,
        "script_bytes": len(script),
        "control_block_bytes": len(control),
    }
