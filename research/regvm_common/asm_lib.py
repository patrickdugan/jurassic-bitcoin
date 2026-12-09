"""Reusable RegScript assembly macros for covenants, rollovers, and field math."""
from __future__ import annotations

from hashlib import sha256

from .host import LEAF_VERSION, compact_size


def tag_hex(tag: bytes) -> str:
    return sha256(tag).digest().hex()


def script_num_hex(n: int) -> str:
    """Minimal little-endian Bitcoin ScriptNum hex for nonnegative integers."""
    if n < 0:
        raise ValueError("expected nonnegative integer")
    if n == 0:
        return ""
    raw = bytearray()
    v = n
    while v > 0:
        raw.append(v & 0xFF)
        v >>= 8
    if raw[-1] & 0x80:
        raw.append(0x00)
    return raw.hex()


def const_num(reg: str, n: int) -> str:
    if n == 0:
        return f"MOVE {reg} z0\n"
    if 1 <= n <= 15:
        return f"MOVE {reg} b{n}\n"
    return f"CONST {reg} 0x{script_num_hex(n)}\n"


def encode_le64(dst: str, src: str) -> str:
    """Convert a validated nonnegative ScriptNum (< 2^63) into exact 8-byte LE."""
    return (
        f"JOIN {dst} {src} z8\n"
        f"SLICE {dst} bytes {dst} 0 8 8\n"
    )


def tapbranch_sorted(dst_left: str, right: str, tmp_done: str, tmp_lt: str,
                     tmp_a: str, tmp_b: str, tmp_eq: str) -> str:
    """Compute TapBranch(min(dst_left, right), max(dst_left, right)) into dst_left."""
    return f"""MOVE {tmp_done} z0
MOVE {tmp_lt} z0
REPEAT 8
  IF {tmp_done}
  ELSE
    SLICE {tmp_a} bytes[i] {dst_left} 0 4 5
    SLICE {tmp_b} bytes[i] {right} 0 4 5
    EQUAL {tmp_eq} {tmp_a} {tmp_b}
    IF {tmp_eq}
    ELSE
      BYTEREV {tmp_a} {tmp_a}
      BYTEREV {tmp_b} {tmp_b}
      LT {tmp_lt} {tmp_a} {tmp_b}
      MOVE {tmp_done} b1
    END
  END
END
CONST {tmp_a} 0x{tag_hex(b'TapBranch')}
IF {tmp_lt}
  HASH {dst_left} 32 {tmp_a} {tmp_a} {dst_left} {right}
ELSE
  HASH {dst_left} 32 {tmp_a} {tmp_a} {right} {dst_left}
END
"""


def state_leaf_prefix_hex(state_len: int) -> str:
    """TapLeaf header for an unspendable sibling leaf committing `state_len` bytes.

    Leaf script: VERIFY b0 (b0 13 10) || CONST r0 <state_len bytes> (b0 00 <cs(state_len)> <state>).
    """
    prefix_code = bytes.fromhex("b01310b000") + compact_size(state_len)
    total_len = len(prefix_code) + state_len
    return (bytes([LEAF_VERSION]) + compact_size(total_len) + prefix_code).hex()


def state_leaf_program(state: bytes) -> bytes:
    return bytes.fromhex("b01310b000") + compact_size(len(state)) + state


def bind_sighash_default_single_input(
    *,
    version: int = 2,
    lock_time: int = 0,
    sequence: int = 0xFFFFFFFD,
    outpoint_reg: str = "r0",
    amount_reg: str = "r1",
    script_reg: str = "r2",
    leaf_reg: str = "r4",
    outputs_hash_reg: str = "r5",
    sighash_dst: str = "r14",
    scratch_seq: str = "r3",
    scratch_a: str = "r11",
    scratch_b: str = "r12",
    scratch_c: str = "r13",
) -> str:
    """Reconstruct BIP-341 DEFAULT sighash for 1 input (index 0, no annex) and verify."""
    header = b"\x00\x00" + version.to_bytes(4, "little") + lock_time.to_bytes(4, "little")
    return f"""HASH {outpoint_reg} 32 {outpoint_reg}
HASH {amount_reg} 32 {amount_reg}
HASH {script_reg} 32 {script_reg}
CONST {scratch_seq} 0x{sequence.to_bytes(4, 'little').hex()}
HASH {scratch_seq} 32 {scratch_seq}
CONST {scratch_a} 0x{tag_hex(b'TapSighash')}
CONST {scratch_b} 0x{header.hex()}
CONST {scratch_c} 0xffffffff
HASH {scratch_c} 32 {scratch_a} {scratch_a} {scratch_b} {outpoint_reg} {amount_reg} {script_reg} {scratch_seq} {outputs_hash_reg} b2 z4 {leaf_reg} b0 {scratch_c}
SIGHASH {sighash_dst} DEFAULT
VERIFY_EQUAL {sighash_dst} {scratch_c}
"""


def bind_sighash_default_prebuilt_vectors(
    *,
    version: int = 2,
    lock_time: int = 0,
    input_index_reg: str = "z4",
    sha_prevouts_reg: str = "r0",
    sha_amounts_reg: str = "r1",
    sha_scripts_reg: str = "r2",
    sha_sequences_reg: str = "r3",
    leaf_reg: str = "r4",
    outputs_hash_reg: str = "r5",
    sighash_dst: str = "r14",
    scratch_a: str = "r11",
    scratch_b: str = "r12",
    scratch_c: str = "r13",
) -> str:
    """Verify BIP-341 DEFAULT sighash from pre-hashed input/output vectors."""
    header = b"\x00\x00" + version.to_bytes(4, "little") + lock_time.to_bytes(4, "little")
    return f"""CONST {scratch_a} 0x{tag_hex(b'TapSighash')}
CONST {scratch_b} 0x{header.hex()}
CONST {scratch_c} 0xffffffff
HASH {scratch_c} 32 {scratch_a} {scratch_a} {scratch_b} {sha_prevouts_reg} {sha_amounts_reg} {sha_scripts_reg} {sha_sequences_reg} {outputs_hash_reg} b2 {input_index_reg} {leaf_reg} b0 {scratch_c}
SIGHASH {sighash_dst} DEFAULT
VERIFY_EQUAL {sighash_dst} {scratch_c}
"""
