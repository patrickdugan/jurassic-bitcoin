#!/usr/bin/env python3
"""REGVM-02: Generalized keyless covenants in native RegScript.

Builds, assembles, and differentially executes (C11 libregister.so + Python VM):
  1. Dynamic multi-recipient split with variable amounts, Merkle-authenticated
     transition table (via native PATH), bounded fees, and CPFP P2A anchor.
  2. Recursive reserve rollover (MATT-style P2MR state-leaf evolution across
     multiple epochs with partial withdrawal and program-leaf invariance).
  3. Multi-leaf P2MR covenant with normal settlement, ABS_HEIGHT expiry refund,
     and REL_BLOCKS recovery/cancellation.
  4. Multi-input value conservation binding every BIP-341 transaction field
     for both input 0 and input 1, preventing cross-input double-counting.
  5. Deliberately weakened controls demonstrating why each binding check matters.

All transactions use deterministic synthetic fixtures only.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from regvm_common.asm_lib import (  # noqa: E402
    bind_sighash_default_prebuilt_vectors,
    bind_sighash_default_single_input,
    const_num,
    encode_le64,
    script_num_hex,
    state_leaf_prefix_hex,
    state_leaf_program,
    tag_hex,
    tapbranch_sorted,
)
from regvm_common.host import (  # noqa: E402
    DifferentialRunner,
    HostContext,
    MAX_MONEY,
    Transaction,
    TxIn,
    TxOut,
    assemble_regasm,
    canonical_json,
    compact_size,
    le32,
    le64,
    p2mr_output,
    p2mr_root_from_leaves,
    p2mr_siblings_for,
    scan_program_stats,
    tapbranch,
    tapleaf_hash,
)

HERE = Path(__file__).resolve().parent
SEQUENCE_RBF = 0xFFFFFFFD
SEQUENCE_LOCKTIME = 0xFFFFFFFE
MIN_FEE = 500
MAX_FEE = 10_000
EXPIRY_HEIGHT = 900_000
RECOVERY_DELAY = 144
P2A_ANCHOR_AMOUNT = 330
P2A_ANCHOR_SPK = bytes.fromhex("51024e73")  # BIP standard Pay-to-Anchor (OP_1 PUSH2 0x4e73)


def addressed_merkle_tree(prefix: bytes, leaves: list[bytes], w: int = 1) -> tuple[bytes, list[list[bytes]]]:
    """Build an addressed binary Merkle tree matching RegScript PATH (node:depth, w:32).

    At height h = 1..d, node at parent index p = idx >> 1 is:
      SHA256(prefix || BE(h, w) || BE(p, w) || left || right)
    """
    n = len(leaves)
    if n == 0 or (n & (n - 1)) != 0:
        raise ValueError("leaf count must be power of two")
    depth = n.bit_length() - 1
    levels: list[list[bytes]] = [list(leaves)]
    for h in range(1, depth + 1):
        prev = levels[-1]
        nxt = []
        for p in range(len(prev) // 2):
            left, right = prev[2 * p], prev[2 * p + 1]
            h_bytes = h.to_bytes(w, "big")
            p_bytes = p.to_bytes(w, "big")
            nxt.append(sha256(prefix + h_bytes + p_bytes + left + right).digest())
        levels.append(nxt)
    proofs: list[list[bytes]] = []
    for leaf_idx in range(n):
        idx = leaf_idx
        sibs = []
        for lvl in range(depth):
            sibs.append(levels[lvl][idx ^ 1])
            idx >>= 1
        proofs.append(sibs)
    return levels[-1][0], proofs


def synth_root(label: str) -> bytes:
    return sha256(f"REGVM-02/public/root/{label}".encode()).digest()


def synth_outpoint(label: str, vout: int = 0) -> bytes:
    return sha256(f"REGVM-02/public/outpoint/{label}".encode()).digest() + le32(vout)


# ---------------------------------------------------------------------------
# Program 1: Dynamic multi-recipient variable payout + bounded fee + P2A CPFP
# ---------------------------------------------------------------------------
def build_multi_recipient_source(
    policy_merkle_root: bytes,
    merkle_prefix: bytes,
    depth: int,
    *,
    include_p2a_anchor: bool = False,
    weaken_drop_verify: bool = False,
) -> str:
    """Variable 2-recipient split authenticated by Merkle root of (destA || destB || minA || maxA).

    Witness stream layout:
      [36] outpoint, [8] input_amount_le64, [35] len+p2mr_spk, [32] leaf_hash,
      [1] leaf_index, [32] dest_a_root, [32] dest_b_root, [8] amt_a_le64, [8] amt_b_le64,
      [32 * depth] addressed Merkle siblings (leaf-to-root)
    Transition leaf = SHA256(dest_a_root || dest_b_root || amt_a_le64 || amt_b_le64).
    """
    anchor_bytes = (
        le64(P2A_ANCHOR_AMOUNT) + compact_size(len(P2A_ANCHOR_SPK)) + P2A_ANCHOR_SPK
    )
    anchor_fee_deduct = P2A_ANCHOR_AMOUNT if include_p2a_anchor else 0
    if include_p2a_anchor:
        outputs_hash_asm = f"""
CONST r9 0x225220
CONST r10 0x{anchor_bytes.hex()}
HASH r5 32 r6 r9 r7 r8 r9 r11 r10
"""
    else:
        outputs_hash_asm = """
CONST r9 0x225220
HASH r5 32 r6 r9 r7 r8 r9 r11
"""

    bind_asm = bind_sighash_default_single_input(
        version=2, lock_time=0, sequence=SEQUENCE_RBF,
        outpoint_reg="r0", amount_reg="r1", script_reg="r2",
        leaf_reg="r4", outputs_hash_reg="r5",
    )
    if weaken_drop_verify:
        bind_asm = bind_asm.removesuffix("VERIFY_EQUAL r14 r13\n")

    return f"""# REGVM-02 Program 1: Dynamic multi-recipient variable payout + bounded fee
READ r0 36
READ r1 8
READ r2 35
READ r4 32
# Read dynamic transition opening: leaf_index (1B), destA (32B), destB (32B), amtA (8B), amtB (8B)
READ r3 1
READ r7 32
READ r11 32
READ r6 8
READ r8 8
# Authenticate transition leaf in committed policy Merkle tree via native PATH
HASH r12 32 r7 r11 r6 r8
CONST r13 0x{merkle_prefix.hex()}
PATH r12 r13 r3 node:{depth} 1:32 r12
CONST r13 0x{policy_merkle_root.hex()}
VERIFY_EQUAL r12 r13
# Enforce positive payouts: 0 < amtA, 0 < amtB
LT r10 z0 r6
VERIFY r10
LT r10 z0 r8
VERIFY r10
# Enforce exact conservation & bounded fee: MIN_FEE <= input - (amtA + amtB + anchor) <= MAX_FEE
ADD r12 r6 r8
{f"CONST r13 0x{script_num_hex(anchor_fee_deduct)}" + chr(10) + "ADD r12 r12 r13" if anchor_fee_deduct else ""}
LT r10 r12 r1
VERIFY r10
SUB r13 r1 r12
{const_num("r10", MIN_FEE - 1)}
LT r10 r10 r13
VERIFY r10
{const_num("r10", MAX_FEE + 1)}
LT r10 r13 r10
VERIFY r10
# Canonical LE64 amounts already read in r6 (8B) and r8 (8B); re-encode from validated ScriptNum
{encode_le64("r6", "r6")}{encode_le64("r8", "r8")}{outputs_hash_asm}{bind_asm}"""


# ---------------------------------------------------------------------------
# Program 2: Recursive reserve rollover (MATT-style P2MR state-leaf)
# ---------------------------------------------------------------------------
def build_recursive_rollover_source(
    withdrawal_merkle_root: bytes,
    merkle_prefix: bytes,
    depth: int,
    *,
    max_epoch: int = 250,
) -> str:
    """Recursive reserve rollover with partial withdrawal and bounded fee.

    State committed in sibling P2MR leaf: state_bytes (33B) = epoch(1B) || history_hash(32B).
    Next state = (epoch + 1) || SHA256(history_hash || recipient_root || withdraw_amt_le64).
    Output 0: remaining reserve locked to P2MR(same_program_leaf, new_state_leaf).
    Output 1: partial withdrawal paid to Merkle-authenticated recipient_root.
    """
    state_prefix = state_leaf_prefix_hex(33)
    return f"""# REGVM-02 Program 2: Recursive reserve rollover with partial withdrawal
READ r0 36
READ r1 8
READ r4 32
# Current state: epoch (1B), history_hash (32B)
READ r3 1
READ r14 32
# Reconstruct spent P2MR root = TapBranch(this_leaf=r4, TapLeaf(old_state))
CONST r11 0x{tag_hex(b'TapLeaf')}
CONST r12 0x{state_prefix}
HASH r7 32 r11 r11 r12 r3 r14
MOVE r8 r4
{tapbranch_sorted("r7", "r8", "r9", "r10", "r11", "r12", "r13")}CONST r9 0x225220
JOIN r2 r9 r7
# Save r0, r1, r2, r4 on altstack while authenticating withdrawal and computing next state
TOALT r0
TOALT r1
TOALT r2
TOALT r4
# Read withdrawal authorization: leaf_index (1B), recipient_root (32B), withdraw_amt (8B), fee (8B)
READ r5 1
READ r6 32
READ r7 8
READ r8 8
# Authenticate withdrawal (epoch || recipient_root || withdraw_amt) in Merkle tree
HASH r9 32 r3 r6 r7
CONST r10 0x{merkle_prefix.hex()}
PATH r9 r10 r5 node:{depth} 1:32 r9
CONST r10 0x{withdrawal_merkle_root.hex()}
VERIFY_EQUAL r9 r10
# Check bounded fee and strict positive remainder for rollover
LT r10 z0 r7
VERIFY r10
{const_num("r10", MIN_FEE - 1)}
LT r10 r10 r8
VERIFY r10
{const_num("r10", MAX_FEE + 1)}
LT r10 r8 r10
VERIFY r10
# Restore r4, r2, r1, r0 (LIFO)
FROMALT r4
FROMALT r2
FROMALT r1
FROMALT r0
ADD r10 r7 r8
LT r11 r10 r1
VERIFY r11
SUB r9 r1 r10
{encode_le64("r9", "r9")}{encode_le64("r7", "r7")}# Save encoded amounts and recipient on stack before TapBranch
TOALT r0
TOALT r1
TOALT r2
TOALT r4
TOALT r6
TOALT r7
TOALT r9
# Advance epoch: epoch < max_epoch, new_epoch = epoch + 1 (1B)
JOIN r3 r3 b0
{const_num("r12", max_epoch)}
LT r13 r3 r12
VERIFY r13
ADD r3 r3 b1
SLICE r3 bytes r3 0 1 1
# Compute new history_hash = SHA256(old_history || recipient || withdraw_amt_le64)
HASH r14 32 r14 r6 r7
# Compute new P2MR root = TapBranch(this_leaf=r4, TapLeaf(new_state))
CONST r11 0x{tag_hex(b'TapLeaf')}
CONST r12 0x{state_prefix}
HASH r7 32 r11 r11 r12 r3 r14
MOVE r8 r4
{tapbranch_sorted("r7", "r8", "r9", "r10", "r11", "r12", "r13")}# Restore saved values
FROMALT r9
FROMALT r7
FROMALT r6
FROMALT r4
FROMALT r2
FROMALT r1
FROMALT r0
# Serialize outputs: Out0 = (rem_le64=r9, P2MR(new_root=r7)), Out1 = (w_le64=r7_saved, P2MR(recipient=r6))
# Oops: r7 holds new_root right now; use stack cleanly! Wait: FROMALT r7 overwrote new_root!
"""


def build_recursive_rollover_source_clean(
    withdrawal_merkle_root: bytes,
    merkle_prefix: bytes,
    depth: int,
    *,
    max_epoch: int = 250,
) -> str:
    """Clean register allocation for recursive P2MR rollover + partial withdrawal."""
    state_prefix = state_leaf_prefix_hex(33)
    return f"""# REGVM-02 Program 2: Recursive reserve rollover (MATT state-leaf + withdrawal)
READ r0 36
READ r1 8
READ r4 32
READ r3 1
READ r14 32
# 1. Reconstruct spent P2MR scriptPubKey from old state leaf (epoch=r3, hist=r14)
CONST r11 0x{tag_hex(b'TapLeaf')}
CONST r12 0x{state_prefix}
HASH r7 32 r11 r11 r12 r3 r14
MOVE r8 r4
{tapbranch_sorted("r7", "r8", "r9", "r10", "r11", "r12", "r13")}CONST r9 0x225220
JOIN r2 r9 r7
# 2. Park input opening on altstack (bottom->top: r0, r1, r2, r4)
TOALT r0
TOALT r1
TOALT r2
TOALT r4
# 3. Read & authenticate withdrawal: idx(1B), recipient(32B), withdraw_amt(8B), fee(8B)
READ r5 1
READ r6 32
READ r7 8
READ r8 8
HASH r9 32 r3 r6 r7
CONST r10 0x{merkle_prefix.hex()}
PATH r9 r10 r5 node:{depth} 1:32 r9
CONST r10 0x{withdrawal_merkle_root.hex()}
VERIFY_EQUAL r9 r10
# 4. Bounded fee & positive rollover conservation
LT r10 z0 r7
VERIFY r10
{const_num("r10", MIN_FEE - 1)}
LT r10 r10 r8
VERIFY r10
{const_num("r10", MAX_FEE + 1)}
LT r10 r8 r10
VERIFY r10
# Pop r4, r2, r1 to check r7 + r8 < r1, then push r1, r2, r4 back
FROMALT r4
FROMALT r2
FROMALT r1
ADD r10 r7 r8
LT r11 r10 r1
VERIFY r11
SUB r5 r1 r10
{encode_le64("r5", "r5")}{encode_le64("r7", "r7")}# Push r1, r2, r4, recipient(r6), withdraw_le64(r7), rem_le64(r5) onto altstack
TOALT r1
TOALT r2
TOALT r4
TOALT r6
TOALT r7
TOALT r5
# 5. Increment epoch and evolve history_hash
JOIN r3 r3 b0
{const_num("r12", max_epoch)}
LT r13 r3 r12
VERIFY r13
ADD r3 r3 b1
SLICE r3 bytes r3 0 1 1
HASH r14 32 r14 r6 r7
# 6. Compute new_root in r7 = TapBranch(r4, TapLeaf(new_state))
CONST r11 0x{tag_hex(b'TapLeaf')}
CONST r12 0x{state_prefix}
HASH r7 32 r11 r11 r12 r3 r14
MOVE r8 r4
{tapbranch_sorted("r7", "r8", "r9", "r10", "r11", "r12", "r13")}# Move new_root to r6_tmp via result stack, restore altstack cleanly
MOVE stack r7
FROMALT r5
FROMALT r7
FROMALT r6
FROMALT r4
FROMALT r2
FROMALT r1
FROMALT r0
TAKE r8 z0
# Now: r5=rem_le64, r8=new_root, r7=withdraw_le64, r6=recipient_root
CONST r9 0x225220
HASH r5 32 r5 r9 r8 r7 r9 r6
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQUENCE_RBF)}"""


# ---------------------------------------------------------------------------
# Program 3: Expiry (ABS_HEIGHT) & Recovery/Cancel (REL_BLOCKS) leaves
# ---------------------------------------------------------------------------
def build_expiry_leaf_source(depositor_root: bytes, expiry_height: int) -> str:
    return f"""# REGVM-02 Program 3a: ABS_HEIGHT expiry refund leaf
CONST r10 0x{script_num_hex(expiry_height)}
TIMELOCK ABS_HEIGHT r10
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r7 8
{const_num("r10", MIN_FEE - 1)}
LT r10 r10 r7
VERIFY r10
{const_num("r10", MAX_FEE + 1)}
LT r10 r7 r10
VERIFY r10
LT r10 r7 r1
VERIFY r10
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{depositor_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=expiry_height, sequence=SEQUENCE_LOCKTIME)}"""


def build_recovery_leaf_source(recovery_root: bytes, delay_blocks: int) -> str:
    return f"""# REGVM-02 Program 3b: REL_BLOCKS recovery / cancellation leaf
CONST r10 0x{script_num_hex(delay_blocks)}
TIMELOCK REL_BLOCKS r10
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r7 8
{const_num("r10", MIN_FEE - 1)}
LT r10 r10 r7
VERIFY r10
{const_num("r10", MAX_FEE + 1)}
LT r10 r7 r10
VERIFY r10
LT r10 r7 r1
VERIFY r10
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{recovery_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=delay_blocks)}"""


# ---------------------------------------------------------------------------
# Program 4: Multi-input (2-input) full-field value conservation covenant
# ---------------------------------------------------------------------------
def build_multi_input_conservation_source(
    dest_a_root: bytes,
    dest_b_root: bytes,
    *,
    expected_input_index: int,
    weaken_ignore_index: bool = False,
) -> str:
    """2-input covenant proving in0 + in1 == out0 + out1 + fee with full BIP-341 field binding.

    Witness stream:
      [36] outpoint_0, [36] outpoint_1,
      [8] amt_0, [8] amt_1,
      [35] spk_0 (with compact size), [35] spk_1 (with compact size),
      [32] leaf_hash,
      [8] out_a_amt, [8] out_b_amt
    """
    idx_le4 = le32(expected_input_index).hex()
    idx_asm = (
        "READ r9 4\n" if weaken_ignore_index else f"CONST r9 0x{idx_le4}\n"
    )
    return f"""# REGVM-02 Program 4: 2-input value conservation + full BIP-341 field binding (idx={expected_input_index})
READ r0 36
READ r1 36
HASH r0 32 r0 r1
READ r6 8
READ r7 8
HASH r1 32 r6 r7
READ r2 35
READ r3 35
HASH r2 32 r2 r3
CONST r3 0x{(le32(SEQUENCE_RBF) * 2).hex()}
HASH r3 32 r3
READ r4 32
READ r8 8
READ r10 8
# Strictly positive inputs and outputs
LT r11 z0 r6
VERIFY r11
LT r11 z0 r7
VERIFY r11
LT r11 z0 r8
VERIFY r11
LT r11 z0 r10
VERIFY r11
# Multi-input conservation: MIN_FEE <= (in0 + in1) - (outA + outB) <= MAX_FEE
ADD r11 r6 r7
ADD r12 r8 r10
LT r13 r12 r11
VERIFY r13
SUB r13 r11 r12
{const_num("r11", MIN_FEE - 1)}
LT r11 r11 r13
VERIFY r11
{const_num("r11", MAX_FEE + 1)}
LT r11 r13 r11
VERIFY r11
# Encode outputs and hash complete 2-output vector
{encode_le64("r8", "r8")}{encode_le64("r10", "r10")}CONST r11 0x225220
CONST r6 0x{dest_a_root.hex()}
CONST r7 0x{dest_b_root.hex()}
HASH r5 32 r8 r11 r6 r10 r11 r7
{idx_asm}{bind_sighash_default_prebuilt_vectors(version=2, lock_time=0, input_index_reg="r9")}"""


def run_suite(upstream: Path, write_artifacts: bool = False) -> dict:
    prefix = b"REGVM02/TRANS/"
    dest_a = synth_root("alice")
    dest_b = synth_root("bob")
    dest_c = synth_root("carol")
    dest_attacker = synth_root("attacker")
    depositor_root = synth_root("depositor_refund")
    recovery_root = synth_root("cold_recovery")

    # Build 16-entry transition Merkle table (depth 4)
    transitions = [
        (dest_a, dest_b, 60_000, 38_000),
        (dest_a, dest_c, 70_000, 28_500),
        (dest_b, dest_c, 50_000, 48_000),
        (dest_a, dest_b, 59_670, 38_000),  # with 330-sat P2A anchor (total 98,000 -> fee 2,000)
    ]
    while len(transitions) < 16:
        idx = len(transitions)
        transitions.append((synth_root(f"rA_{idx}"), synth_root(f"rB_{idx}"), 40_000 + idx * 100, 50_000 - idx * 100))
    trans_leaves = [
        sha256(da + db + le64(aa) + le64(ab)).digest()
        for (da, db, aa, ab) in transitions
    ]
    trans_root, trans_proofs = addressed_merkle_tree(prefix, trans_leaves, w=1)

    # Assemble all programs
    src_multi = build_multi_recipient_source(trans_root, prefix, 4, include_p2a_anchor=False)
    prog_multi = assemble_regasm(src_multi, upstream)

    src_multi_p2a = build_multi_recipient_source(trans_root, prefix, 4, include_p2a_anchor=True)
    prog_multi_p2a = assemble_regasm(src_multi_p2a, upstream)

    src_multi_weak = build_multi_recipient_source(trans_root, prefix, 4, weaken_drop_verify=True)
    prog_multi_weak = assemble_regasm(src_multi_weak, upstream)

    # Withdrawal Merkle tree for recursive rollover (epochs 0 and 1)
    w_entries = [
        (0, dest_a, 20_000),
        (1, dest_b, 25_000),
        (2, dest_c, 15_000),
        (3, dest_a, 10_000),
    ]
    w_leaves = [sha256(bytes([ep]) + rc + le64(am)).digest() for (ep, rc, am) in w_entries]
    w_root, w_proofs = addressed_merkle_tree(b"REGVM02/ROLL/", w_leaves, w=1)
    src_roll = build_recursive_rollover_source_clean(w_root, b"REGVM02/ROLL/", 2)
    prog_roll = assemble_regasm(src_roll, upstream)

    src_expiry = build_expiry_leaf_source(depositor_root, EXPIRY_HEIGHT)
    prog_expiry = assemble_regasm(src_expiry, upstream)

    src_recovery = build_recovery_leaf_source(recovery_root, RECOVERY_DELAY)
    prog_recovery = assemble_regasm(src_recovery, upstream)

    src_mi0 = build_multi_input_conservation_source(dest_a, dest_b, expected_input_index=0)
    prog_mi0 = assemble_regasm(src_mi0, upstream)
    src_mi1 = build_multi_input_conservation_source(dest_a, dest_b, expected_input_index=1)
    prog_mi1 = assemble_regasm(src_mi1, upstream)
    src_mi_weak = build_multi_input_conservation_source(
        dest_a, dest_b, expected_input_index=0, weaken_ignore_index=True
    )
    prog_mi_weak = assemble_regasm(src_mi_weak, upstream)

    # Verify zero SUCCESS markers in all production programs
    for pname, pbytes in [
        ("multi_recipient", prog_multi),
        ("multi_recipient_p2a", prog_multi_p2a),
        ("recursive_rollover", prog_roll),
        ("expiry_refund", prog_expiry),
        ("recovery_cancel", prog_recovery),
        ("multi_input_0", prog_mi0),
        ("multi_input_1", prog_mi1),
    ]:
        st = scan_program_stats(pbytes, upstream)
        if st["has_success_marker"]:
            raise AssertionError(f"Program {pname} contains a SUCCESS marker")

    fail_sib = tapleaf_hash(assemble_regasm("VERIFY b0\n", upstream))
    receipts = []

    with DifferentialRunner(upstream) as runner:
        # ---- 1. Dynamic multi-recipient split + bounded fee + CPFP P2A ----
        spk_m, ctrl_m, _ = p2mr_output(prog_multi, (fail_sib,))
        op0 = synth_outpoint("multi_0")
        da, db, aa, ab = transitions[0]  # 60k + 38k = 98k -> fee 2,000
        tx_m0 = Transaction(
            2, (TxIn(op0, SEQUENCE_RBF),),
            (TxOut(aa, b"\x52\x20" + da), TxOut(ab, b"\x52\x20" + db)), 0,
        )
        spent_m0 = (TxOut(100_000, spk_m),)
        stream_m0 = (
            op0 + le64(100_000) + compact_size(len(spk_m)) + spk_m + tapleaf_hash(prog_multi)
            + bytes([0]) + da + db + le64(aa) + le64(ab) + b"".join(trans_proofs[0])
        )
        receipts.append(runner.execute_case(
            name="multi_recipient_valid_idx0_fee2000", category="multi_recipient",
            expected_accept=True, program=prog_multi, control=ctrl_m,
            tx=tx_m0, spent=spent_m0, stream=stream_m0,
        ))

        # Dynamic second recipient selection (idx=1, fee=1,500)
        da1, db1, aa1, ab1 = transitions[1]
        tx_m1 = Transaction(
            2, (TxIn(op0, SEQUENCE_RBF),),
            (TxOut(aa1, b"\x52\x20" + da1), TxOut(ab1, b"\x52\x20" + db1)), 0,
        )
        stream_m1 = (
            op0 + le64(100_000) + compact_size(len(spk_m)) + spk_m + tapleaf_hash(prog_multi)
            + bytes([1]) + da1 + db1 + le64(aa1) + le64(ab1) + b"".join(trans_proofs[1])
        )
        receipts.append(runner.execute_case(
            name="multi_recipient_valid_idx1_fee1500", category="multi_recipient",
            expected_accept=True, program=prog_multi, control=ctrl_m,
            tx=tx_m1, spent=spent_m0, stream=stream_m1,
        ))

        # Fee boundary tests: MIN_FEE (500) valid, MIN_FEE-1 (499) reject, MAX_FEE (10000) valid, MAX_FEE+1 (10001) reject
        for label, in_amt, exp in [
            ("fee_exact_min_500", aa + ab + MIN_FEE, True),
            ("fee_below_min_499", aa + ab + MIN_FEE - 1, False),
            ("fee_exact_max_10000", aa + ab + MAX_FEE, True),
            ("fee_above_max_10001", aa + ab + MAX_FEE + 1, False),
        ]:
            sp = (TxOut(in_amt, spk_m),)
            st = (
                op0 + le64(in_amt) + compact_size(len(spk_m)) + spk_m + tapleaf_hash(prog_multi)
                + bytes([0]) + da + db + le64(aa) + le64(ab) + b"".join(trans_proofs[0])
            )
            receipts.append(runner.execute_case(
                name=f"multi_recipient_{label}", category="fee_bounds",
                expected_accept=exp, program=prog_multi, control=ctrl_m,
                tx=tx_m0, spent=sp, stream=st,
            ))

        # Mutation rejections: unauthorized recipient, wrong Merkle proof, tampered output amount, annex added
        tx_bad_dest = Transaction(
            2, (TxIn(op0, SEQUENCE_RBF),),
            (TxOut(aa, b"\x52\x20" + dest_attacker), TxOut(ab, b"\x52\x20" + db)), 0,
        )
        receipts.append(runner.execute_case(
            name="multi_recipient_reject_attacker_dest", category="mutation_rejection",
            expected_accept=False, program=prog_multi, control=ctrl_m,
            tx=tx_bad_dest, spent=spent_m0, stream=stream_m0,
        ))
        bad_stream_proof = bytearray(stream_m0)
        bad_stream_proof[-1] ^= 0x01
        receipts.append(runner.execute_case(
            name="multi_recipient_reject_bad_merkle_proof", category="mutation_rejection",
            expected_accept=False, program=prog_multi, control=ctrl_m,
            tx=tx_m0, spent=spent_m0, stream=bytes(bad_stream_proof),
        ))
        receipts.append(runner.execute_case(
            name="multi_recipient_reject_annex_injection", category="mutation_rejection",
            expected_accept=False, program=prog_multi, control=ctrl_m,
            tx=tx_m0, spent=spent_m0, stream=stream_m0, annex=b"\x50REGVM02",
        ))

        # CPFP Pay-to-Anchor (3-output settlement: Alice + Bob + 330-sat P2A anchor)
        spk_p2a, ctrl_p2a, _ = p2mr_output(prog_multi_p2a, (fail_sib,))
        da3, db3, aa3, ab3 = transitions[3]
        tx_p2a = Transaction(
            2, (TxIn(op0, SEQUENCE_RBF),),
            (
                TxOut(aa3, b"\x52\x20" + da3),
                TxOut(ab3, b"\x52\x20" + db3),
                TxOut(P2A_ANCHOR_AMOUNT, P2A_ANCHOR_SPK),
            ),
            0,
        )
        spent_p2a = (TxOut(100_000, spk_p2a),)
        stream_p2a = (
            op0 + le64(100_000) + compact_size(len(spk_p2a)) + spk_p2a + tapleaf_hash(prog_multi_p2a)
            + bytes([3]) + da3 + db3 + le64(aa3) + le64(ab3) + b"".join(trans_proofs[3])
        )
        receipts.append(runner.execute_case(
            name="multi_recipient_cpfp_p2a_valid", category="fee_bumping",
            expected_accept=True, program=prog_multi_p2a, control=ctrl_p2a,
            tx=tx_p2a, spent=spent_p2a, stream=stream_p2a,
        ))
        # Dropping P2A anchor must fail
        tx_p2a_drop = Transaction(
            2, (TxIn(op0, SEQUENCE_RBF),),
            (TxOut(aa3, b"\x52\x20" + da3), TxOut(ab3, b"\x52\x20" + db3)), 0,
        )
        receipts.append(runner.execute_case(
            name="multi_recipient_cpfp_p2a_missing_reject", category="mutation_rejection",
            expected_accept=False, program=prog_multi_p2a, control=ctrl_p2a,
            tx=tx_p2a_drop, spent=spent_p2a, stream=stream_p2a,
        ))

        # Deliberately weakened control: verify dropped -> attacker destination accepted!
        spk_w, ctrl_w, _ = p2mr_output(prog_multi_weak, (fail_sib,))
        spent_w = (TxOut(100_000, spk_w),)
        stream_w = (
            op0 + le64(100_000) + compact_size(len(spk_w)) + spk_w + tapleaf_hash(prog_multi_weak)
            + bytes([0]) + da + db + le64(aa) + le64(ab) + b"".join(trans_proofs[0])
        )
        receipts.append(runner.execute_case(
            name="weakened_control_verify_removed_accepts_redirect", category="weakened_control",
            expected_accept=True, program=prog_multi_weak, control=ctrl_w,
            tx=tx_bad_dest, spent=spent_w, stream=stream_w,
        ))

        # ---- 2. Recursive reserve rollover across 2 consecutive epochs (0 -> 1 -> 2) ----
        roll_leaf = tapleaf_hash(prog_roll)
        hist = sha256(b"REGVM-02/genesis-history").digest()
        cur_op = synth_outpoint("rollover_genesis")
        cur_bal = 100_000
        for hop in (0, 1):
            ep, rcpt, w_amt = w_entries[hop]
            fee = 1_000
            old_state = bytes([ep]) + hist
            old_state_leaf = tapleaf_hash(state_leaf_program(old_state))
            old_spk, old_ctrl, _ = p2mr_output(prog_roll, (old_state_leaf,))
            new_hist = sha256(hist + rcpt + le64(w_amt)).digest()
            new_state = bytes([ep + 1]) + new_hist
            new_state_leaf = tapleaf_hash(state_leaf_program(new_state))
            new_root = tapbranch(roll_leaf, new_state_leaf)
            rem = cur_bal - w_amt - fee
            tx_hop = Transaction(
                2, (TxIn(cur_op, SEQUENCE_RBF),),
                (TxOut(rem, b"\x52\x20" + new_root), TxOut(w_amt, b"\x52\x20" + rcpt)), 0,
            )
            spent_hop = (TxOut(cur_bal, old_spk),)
            stream_hop = (
                cur_op + le64(cur_bal) + roll_leaf + bytes([ep]) + hist
                + bytes([hop]) + rcpt + le64(w_amt) + le64(fee) + b"".join(w_proofs[hop])
            )
            receipts.append(runner.execute_case(
                name=f"recursive_rollover_hop_{hop}_to_{hop + 1}_valid", category="recursive_rollover",
                expected_accept=True, program=prog_roll, control=old_ctrl,
                tx=tx_hop, spent=spent_hop, stream=stream_hop,
            ))
            if hop == 0:
                # Negative control: try to break program invariance by replacing rollover output with attacker root
                tx_break_cov = Transaction(
                    2, (TxIn(cur_op, SEQUENCE_RBF),),
                    (TxOut(rem, b"\x52\x20" + dest_attacker), TxOut(w_amt, b"\x52\x20" + rcpt)), 0,
                )
                receipts.append(runner.execute_case(
                    name="recursive_rollover_reject_covenant_escape", category="mutation_rejection",
                    expected_accept=False, program=prog_roll, control=old_ctrl,
                    tx=tx_break_cov, spent=spent_hop, stream=stream_hop,
                ))
                # Negative control: skipping epoch increment (staying at epoch 0)
                stale_state_leaf = tapleaf_hash(state_leaf_program(bytes([0]) + new_hist))
                stale_root = tapbranch(roll_leaf, stale_state_leaf)
                tx_stale = Transaction(
                    2, (TxIn(cur_op, SEQUENCE_RBF),),
                    (TxOut(rem, b"\x52\x20" + stale_root), TxOut(w_amt, b"\x52\x20" + rcpt)), 0,
                )
                receipts.append(runner.execute_case(
                    name="recursive_rollover_reject_stale_epoch", category="mutation_rejection",
                    expected_accept=False, program=prog_roll, control=old_ctrl,
                    tx=tx_stale, spent=spent_hop, stream=stream_hop,
                ))
            # Advance synthetic UTXO chain to Output 0 of tx_hop
            cur_op = sha256(sha256(tx_hop.serialize()).digest()).digest() + le32(0)
            cur_bal = rem
            hist = new_hist

        # ---- 3. Multi-leaf P2MR tree: Normal + ABS_HEIGHT Expiry + REL_BLOCKS Recovery ----
        tree_leaves = [tapleaf_hash(prog_multi), tapleaf_hash(prog_expiry), tapleaf_hash(prog_recovery)]
        tree_root = p2mr_root_from_leaves(tree_leaves)
        tree_spk = b"\x52\x20" + tree_root
        op_tree = synth_outpoint("multi_leaf_covenant")

        # 3a. Expiry refund (valid at lockTime = 900,000, rejected at 899,999)
        ctrl_exp = b"\xe9" + b"".join(p2mr_siblings_for(tree_leaves, 1))
        fee_exp = 1_000
        tx_exp_ok = Transaction(
            2, (TxIn(op_tree, SEQUENCE_LOCKTIME),),
            (TxOut(100_000 - fee_exp, b"\x52\x20" + depositor_root),), EXPIRY_HEIGHT,
        )
        spent_tree = (TxOut(100_000, tree_spk),)
        stream_exp = (
            op_tree + le64(100_000) + compact_size(len(tree_spk)) + tree_spk
            + tapleaf_hash(prog_expiry) + le64(fee_exp)
        )
        receipts.append(runner.execute_case(
            name="expiry_refund_abs_height_valid", category="expiry_recovery",
            expected_accept=True, program=prog_expiry, control=ctrl_exp,
            tx=tx_exp_ok, spent=spent_tree, stream=stream_exp,
        ))
        tx_exp_early = Transaction(
            2, (TxIn(op_tree, SEQUENCE_LOCKTIME),),
            (TxOut(100_000 - fee_exp, b"\x52\x20" + depositor_root),), EXPIRY_HEIGHT - 1,
        )
        receipts.append(runner.execute_case(
            name="expiry_refund_premature_locktime_reject", category="mutation_rejection",
            expected_accept=False, program=prog_expiry, control=ctrl_exp,
            tx=tx_exp_early, spent=spent_tree, stream=stream_exp,
        ))

        # 3b. Recovery / cancellation (valid at sequence = 144, rejected at 143)
        ctrl_rec = b"\xe9" + b"".join(p2mr_siblings_for(tree_leaves, 2))
        tx_rec_ok = Transaction(
            2, (TxIn(op_tree, RECOVERY_DELAY),),
            (TxOut(100_000 - fee_exp, b"\x52\x20" + recovery_root),), 0,
        )
        stream_rec = (
            op_tree + le64(100_000) + compact_size(len(tree_spk)) + tree_spk
            + tapleaf_hash(prog_recovery) + le64(fee_exp)
        )
        receipts.append(runner.execute_case(
            name="recovery_cancel_rel_blocks_valid", category="expiry_recovery",
            expected_accept=True, program=prog_recovery, control=ctrl_rec,
            tx=tx_rec_ok, spent=spent_tree, stream=stream_rec,
        ))
        tx_rec_early = Transaction(
            2, (TxIn(op_tree, RECOVERY_DELAY - 1),),
            (TxOut(100_000 - fee_exp, b"\x52\x20" + recovery_root),), 0,
        )
        receipts.append(runner.execute_case(
            name="recovery_cancel_premature_sequence_reject", category="mutation_rejection",
            expected_accept=False, program=prog_recovery, control=ctrl_rec,
            tx=tx_rec_early, spent=spent_tree, stream=stream_rec,
        ))

        # ---- 4. Multi-input (2-input) conservation + full BIP-341 field binding ----
        spk_i0, ctrl_i0, _ = p2mr_output(prog_mi0, (fail_sib,))
        spk_i1, ctrl_i1, _ = p2mr_output(prog_mi1, (fail_sib,))
        op_a = synth_outpoint("multi_in_a")
        op_b = synth_outpoint("multi_in_b")
        in0_amt, in1_amt = 60_000, 50_000  # sum = 110,000
        out0_amt, out1_amt = 70_000, 38_500  # sum = 108,500 -> fee = 1,500
        tx_mi = Transaction(
            2,
            (TxIn(op_a, SEQUENCE_RBF), TxIn(op_b, SEQUENCE_RBF)),
            (TxOut(out0_amt, b"\x52\x20" + dest_a), TxOut(out1_amt, b"\x52\x20" + dest_b)),
            0,
        )
        spent_mi = (TxOut(in0_amt, spk_i0), TxOut(in1_amt, spk_i1))
        common_prefix = (
            op_a + op_b + le64(in0_amt) + le64(in1_amt)
            + compact_size(len(spk_i0)) + spk_i0
            + compact_size(len(spk_i1)) + spk_i1
        )
        stream_i0 = common_prefix + tapleaf_hash(prog_mi0) + le64(out0_amt) + le64(out1_amt)
        stream_i1 = common_prefix + tapleaf_hash(prog_mi1) + le64(out0_amt) + le64(out1_amt)
        all_wits_mi = ([stream_i0, prog_mi0, ctrl_i0], [stream_i1, prog_mi1, ctrl_i1])

        receipts.append(runner.execute_case(
            name="multi_input_conservation_idx0_valid", category="multi_input",
            expected_accept=True, program=prog_mi0, control=ctrl_i0,
            tx=tx_mi, spent=spent_mi, stream=stream_i0, input_index=0,
            all_input_witnesses=all_wits_mi,
        ))
        receipts.append(runner.execute_case(
            name="multi_input_conservation_idx1_valid", category="multi_input",
            expected_accept=True, program=prog_mi1, control=ctrl_i1,
            tx=tx_mi, spent=spent_mi, stream=stream_i1, input_index=1,
            all_input_witnesses=all_wits_mi,
        ))
        # Reject swapping input_index (executing prog_mi0 at input_index 1 fails!)
        spent_swap = (TxOut(in1_amt, spk_i1), TxOut(in0_amt, spk_i0))
        tx_swap = Transaction(
            2,
            (TxIn(op_b, SEQUENCE_RBF), TxIn(op_a, SEQUENCE_RBF)),
            tx_mi.outputs, 0,
        )
        stream_swap_bad = (
            op_b + op_a + le64(in1_amt) + le64(in0_amt)
            + compact_size(len(spk_i1)) + spk_i1
            + compact_size(len(spk_i0)) + spk_i0
            + tapleaf_hash(prog_mi0) + le64(out0_amt) + le64(out1_amt)
        )
        receipts.append(runner.execute_case(
            name="multi_input_reject_wrong_index_alias", category="mutation_rejection",
            expected_accept=False, program=prog_mi0, control=ctrl_i0,
            tx=tx_swap, spent=spent_swap, stream=stream_swap_bad, input_index=1,
        ))
        # Reject value skimming across inputs (out0 lowered by 9,000 -> fee = 10,500 > MAX_FEE)
        tx_skim = Transaction(
            2, tx_mi.inputs,
            (TxOut(out0_amt - 9_000, b"\x52\x20" + dest_a), TxOut(out1_amt, b"\x52\x20" + dest_b)),
            0,
        )
        stream_skim = common_prefix + tapleaf_hash(prog_mi0) + le64(out0_amt - 9_000) + le64(out1_amt)
        receipts.append(runner.execute_case(
            name="multi_input_reject_fee_skimming", category="mutation_rejection",
            expected_accept=False, program=prog_mi0, control=ctrl_i0,
            tx=tx_skim, spent=spent_mi, stream=stream_skim, input_index=0,
        ))
        # Reject field mutations: version=3, lock_time=1
        receipts.append(runner.execute_case(
            name="multi_input_reject_version_mutation", category="mutation_rejection",
            expected_accept=False, program=prog_mi0, control=ctrl_i0,
            tx=Transaction(3, tx_mi.inputs, tx_mi.outputs, 0),
            spent=spent_mi, stream=stream_i0, input_index=0,
        ))
        receipts.append(runner.execute_case(
            name="multi_input_reject_locktime_mutation", category="mutation_rejection",
            expected_accept=False, program=prog_mi0, control=ctrl_i0,
            tx=Transaction(2, tx_mi.inputs, tx_mi.outputs, 1),
            spent=spent_mi, stream=stream_i0, input_index=0,
        ))
        # Weakened control: ignoring input_index allows index 1 to execute the index-0 program!
        spk_miw, ctrl_miw, _ = p2mr_output(prog_mi_weak, (fail_sib,))
        spent_miw = (TxOut(in1_amt, spk_i1), TxOut(in0_amt, spk_miw))
        stream_miw = (
            op_b + op_a + le64(in1_amt) + le64(in0_amt)
            + compact_size(len(spk_i1)) + spk_i1
            + compact_size(len(spk_miw)) + spk_miw
            + tapleaf_hash(prog_mi_weak) + le64(out0_amt) + le64(out1_amt) + le32(1)
        )
        receipts.append(runner.execute_case(
            name="weakened_control_unbound_index_accepts_idx1", category="weakened_control",
            expected_accept=True, program=prog_mi_weak, control=ctrl_miw,
            tx=tx_swap, spent=spent_miw, stream=stream_miw, input_index=1,
        ))

    programs_summary = {}
    for pname, psrc, pbytes in [
        ("multi_recipient", src_multi, prog_multi),
        ("multi_recipient_p2a", src_multi_p2a, prog_multi_p2a),
        ("recursive_rollover", src_roll, prog_roll),
        ("expiry_refund", src_expiry, prog_expiry),
        ("recovery_cancel", src_recovery, prog_recovery),
        ("multi_input_idx0", src_mi0, prog_mi0),
        ("multi_input_idx1", src_mi1, prog_mi1),
    ]:
        st = scan_program_stats(pbytes, upstream)
        st["sha256"] = sha256(pbytes).hexdigest()
        programs_summary[pname] = st
        if write_artifacts:
            (HERE / "programs").mkdir(parents=True, exist_ok=True)
            (HERE / "programs" / f"{pname}.regasm").write_text(psrc, encoding="utf-8", newline="\n")
            (HERE / "programs" / f"{pname}.hex").write_text(pbytes.hex() + "\n", encoding="utf-8", newline="\n")

    result = {
        "schema": "regvm-02-receipt-v1",
        "totals": {
            "cases": len(receipts),
            "accepts": sum(r.accepted for r in receipts),
            "rejects": sum(not r.accepted for r in receipts),
            "categories": dict(sorted(Counter(r.category for r in receipts).items())),
        },
        "programs": programs_summary,
        "cases": [asdict(r) for r in receipts],
    }
    if write_artifacts:
        (HERE / "receipt.json").write_text(canonical_json(result), encoding="utf-8", newline="\n")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    res = run_suite(args.upstream, write_artifacts=args.write)
    print(canonical_json({
        "totals": res["totals"],
        "program_sizes": {k: v["program_bytes"] for k, v in res["programs"].items()},
        "key_spends": [
            {
                "name": c["name"],
                "witness_B": c["serialized_witness_bytes"],
                "vB": c["tx_vbytes"],
                "work": c["budget_spent"],
                "avail": c["budget_available"],
                "hashes": c["hash_calls"],
            }
            for c in res["cases"]
            if c["accepted"] and c["category"] != "weakened_control"
        ],
    }), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
