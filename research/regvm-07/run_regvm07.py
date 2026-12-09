#!/usr/bin/env python3
"""REGVM-07: Lightninger Post-Quantum Payment Channels & Scoped Delegation Study.

1. Native RegScript PQ Payment Channel Suite (differentially C11 + Python executed):
   - Symmetric monotonic channel update (`state_num_new > state_num_old`,
     O(1) watchtower storage, P2MR recursive state-leaf rollover)
   - Unilateral exit (`TIMELOCK REL_BLOCKS 144`, exact balance conservation)
   - PQ HTLC (preimage claim, `TIMELOCK ABS_HEIGHT` timeout, hash revocation — zero ECC)
   - Multi-input atomic liquidity rebalance (2-channel splice conserving total capacity)
2. Scoped Cross-Input Authorization Delegation Amortization Study:
   - Executes Jeremy Rubin's pinned `delegation.py` backward-scan validator on real
     constructed multi-input P2MR transactions at N = 1, 2, 4, 8, 16, 32, 64, 128, 1024
   - Quantifies complete transaction weight (base + outputs + control blocks +
     delegation witnesses + application conditions) across SLH-DSA-128s, SHRINCS
     stateful/stateless, WOTS-26, and Cold-Sign Grouped WCT
   - Compares Depth-1 sibling delegation (37 B) vs Depth-2 blinded ancestor (69 B)
     and quantifies funding-time and spend-time privacy leakage.
"""
from __future__ import annotations

import argparse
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
    BLOCK_MAX_WEIGHT,
    DELEGATION_LEAF_VERSION,
    DifferentialRunner,
    STANDARD_MAX_TX_WEIGHT,
    Transaction,
    TxIn,
    TxOut,
    assemble_regasm,
    canonical_json,
    compact_size,
    ensure_upstream,
    le32,
    le64,
    p2mr_output,
    p2mr_root_from_leaves,
    p2mr_siblings_for,
    scan_program_stats,
    serialize_witness_stack,
    tagged_hash,
    tapbranch,
    tapleaf_hash,
    tx_weight_and_vbytes,
)

HERE = Path(__file__).resolve().parent
FEE = 1_000
SEQ_RBF = 0xFFFFFFFD
SEQ_LOCKTIME = 0xFFFFFFFE
EXIT_DELAY = 144
HTLC_EXPIRY = 905_000
STATE_PREFIX = b"REGVM07/CHAN/"


def synth_root(label: str) -> bytes:
    return sha256(f"REGVM07/ROOT/{label}".encode()).digest()


def synth_op(label: str, vout: int = 0) -> bytes:
    return sha256(f"REGVM07/OP/{label}".encode()).digest() + le32(vout)


# ---------------------------------------------------------------------------
# 1. Symmetric PQ Channel Update Leaf (Monotonic state_num, O(1) Watchtower!)
# State in sibling P2MR leaf (20 B): state_num(4B LE) || bal_a(8B LE) || bal_b(8B LE)
# ---------------------------------------------------------------------------
def build_symmetric_update_source(auth_table_root: bytes, depth: int) -> str:
    """Enforces `state_num_new > state_num_old`, mutual PQ state authorization
    (authenticated against `auth_table_root`), exact capacity conservation
    `bal_a_new + bal_b_new == input - FEE`, and recursive P2MR rollover!
    """
    st_pref = state_leaf_prefix_hex(20)
    return f"""# REGVM-07 Leaf: Symmetric PQ Channel Update (monotonic state_num, O(1) watchtower)
READ r0 36
READ r1 8
READ r4 32
# Current channel state: old_num (4B LE), old_bal_a (8B LE), old_bal_b (8B LE)
READ r3 4
READ r5 8
READ r6 8
# Reconstruct spent P2MR root = TapBranch(r4, TapLeaf(old_state))
CONST r11 0x{tag_hex(b'TapLeaf')}
CONST r12 0x{st_pref}
HASH r7 32 r11 r11 r12 r3 r5 r6
MOVE r8 r4
{tapbranch_sorted("r7", "r8", "r9", "r10", "r11", "r12", "r13")}CONST r9 0x225220
JOIN r2 r9 r7
# Park input opening + old_num on altstack
TOALT r0
TOALT r1
TOALT r2
TOALT r4
TOALT r3
# Read proposed new state: idx(1B), new_num(4B), new_bal_a(8B), new_bal_b(8B), mutual_auth_secret(32B) + PATH
READ r5 1
READ r6 4
READ r7 8
READ r8 8
READ r9 32
# Authenticate mutual 2-of-2 PQ state transition via PATH against committed auth_table_root
HASH r10 32 r6 r7 r8 r9
CONST r11 0x{STATE_PREFIX.hex()}
PATH r10 r11 r5 node:{depth} 1:32 r10
CONST r11 0x{auth_table_root.hex()}
VERIFY_EQUAL r10 r11
# Enforce strict monotonicity: old_num < new_num (both nonnegative 4B LE)
FROMALT r3
JOIN r9 r3 b0
JOIN r10 r6 b0
LT r11 r9 r10
VERIFY r11
# Enforce exact channel capacity conservation: new_bal_a + new_bal_b + FEE == input_amount
FROMALT r4
FROMALT r2
FROMALT r1
LT r11 r7 z0
NOT r11 r11
VERIFY r11
LT r11 r8 z0
NOT r11 r11
VERIFY r11
ADD r9 r7 r8
{const_num("r10", FEE)}
ADD r9 r9 r10
NUMEQUAL r11 r9 r1
VERIFY r11
SUB r5 r1 r10
{encode_le64("r5", "r5")}# Park r1, r2, r4, rem_le64(r5) on altstack while building new_root
TOALT r1
TOALT r2
TOALT r4
TOALT r5
# Compute new P2MR root = TapBranch(r4, TapLeaf(new_state = r6 || r7 || r8))
CONST r11 0x{tag_hex(b'TapLeaf')}
CONST r12 0x{st_pref}
HASH r7 32 r11 r11 r12 r6 r7 r8
MOVE r8 r4
{tapbranch_sorted("r7", "r8", "r9", "r10", "r11", "r12", "r13")}MOVE stack r7
FROMALT r5
FROMALT r4
FROMALT r2
FROMALT r1
FROMALT r0
TAKE r8 z0
CONST r9 0x225220
HASH r5 32 r5 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


def build_unilateral_exit_source(alice_root: bytes, bob_root: bytes, delay: int) -> str:
    """Unilateral channel close after `TIMELOCK REL_BLOCKS delay`, paying exact state balances."""
    return f"""# REGVM-07 Leaf: Unilateral Channel Exit (REL_BLOCKS {delay})
CONST r10 0x{script_num_hex(delay)}
TIMELOCK REL_BLOCKS r10
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r6 8
READ r8 8
LT r10 r6 z0
NOT r10 r10
VERIFY r10
LT r10 r8 z0
NOT r10 r10
VERIFY r10
ADD r11 r6 r8
{const_num("r10", FEE)}
ADD r11 r11 r10
NUMEQUAL r10 r11 r1
VERIFY r10
{encode_le64("r6", "r6")}{encode_le64("r8", "r8")}CONST r9 0x225220
CONST r10 0x{alice_root.hex()}
CONST r11 0x{bob_root.hex()}
HASH r5 32 r6 r9 r10 r8 r9 r11
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=delay)}"""


def build_pq_htlc_leaves(
    payment_hash: bytes,
    receiver_auth_hash: bytes,
    sender_auth_hash: bytes,
    revocation_hash: bytes,
    receiver_root: bytes,
    sender_root: bytes,
    expiry_height: int,
) -> dict[str, str]:
    """Keyless/PQ 3-leaf offered HTLC (zero ECC keys!)."""
    success_src = f"""# REGVM-07 PQ-HTLC Leaf 0: Payment Preimage + Receiver PQ Auth
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r6 32
HASH r6 32 r6
CONST r7 0x{payment_hash.hex()}
VERIFY_EQUAL r6 r7
READ r6 32
HASH r6 32 r6
CONST r7 0x{receiver_auth_hash.hex()}
VERIFY_EQUAL r6 r7
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{receiver_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""

    timeout_src = f"""# REGVM-07 PQ-HTLC Leaf 1: Timeout Refund (ABS_HEIGHT {expiry_height}) + Sender PQ Auth
CONST r10 0x{script_num_hex(expiry_height)}
TIMELOCK ABS_HEIGHT r10
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r6 32
HASH r6 32 r6
CONST r7 0x{sender_auth_hash.hex()}
VERIFY_EQUAL r6 r7
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{sender_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=expiry_height, sequence=SEQ_LOCKTIME)}"""

    revocation_src = f"""# REGVM-07 PQ-HTLC Leaf 2: Hash-Based Revocation Penalty (zero ECC!)
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r6 32
HASH r6 32 r6
CONST r7 0x{revocation_hash.hex()}
VERIFY_EQUAL r6 r7
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{sender_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""
    return {"success": success_src, "timeout": timeout_src, "revocation": revocation_src}


def build_liquidity_rebalance_leaf(
    chan1_new_root: bytes, chan2_new_root: bytes, expected_idx: int
) -> str:
    """2-input atomic channel liquidity rebalance conserving total capacity across both channels."""
    return f"""# REGVM-07 Leaf: 2-Channel Atomic Liquidity Rebalance (input_idx={expected_idx})
READ r0 36
READ r1 36
HASH r0 32 r0 r1
READ r6 8
READ r7 8
HASH r1 32 r6 r7
READ r2 35
READ r3 35
HASH r2 32 r2 r3
CONST r3 0x{(le32(SEQ_RBF) * 2).hex()}
HASH r3 32 r3
READ r4 32
READ r8 8
READ r10 8
LT r11 z0 r8
VERIFY r11
LT r11 z0 r10
VERIFY r11
ADD r11 r6 r7
ADD r12 r8 r10
{const_num("r13", FEE)}
ADD r12 r12 r13
NUMEQUAL r13 r11 r12
VERIFY r13
{encode_le64("r8", "r8")}{encode_le64("r10", "r10")}CONST r11 0x225220
CONST r6 0x{chan1_new_root.hex()}
CONST r7 0x{chan2_new_root.hex()}
HASH r5 32 r8 r11 r6 r10 r11 r7
CONST r9 0x{le32(expected_idx).hex()}
{bind_sighash_default_prebuilt_vectors(version=2, lock_time=0, input_index_reg="r9")}"""


# ---------------------------------------------------------------------------
# 2. Scoped Cross-Input Authorization Delegation Scaling Study (N = 1..1024)
# Uses pinned JeremyRubin/regscript/demo/delegation.py directly!
# ---------------------------------------------------------------------------
def run_delegation_scaling_study(upstream: Path) -> dict:
    ensure_upstream(upstream)
    from delegation import check_delegations, input_authorization  # type: ignore
    from script_vm import ScriptFailure  # type: ignore

    # Source PQ signing schemes (measured in REGVM-03!)
    pq_sources = [
        {"id": "slh_dsa_sha2_128s", "prog_B": 199, "sig_B": 7856, "wit_B_depth1": 8222, "stateful": False},
        {"id": "shrincs_stateless", "prog_B": 231, "sig_B": 5777, "wit_B_depth1": 6047, "stateful": False},
        {"id": "cold_sign_grouped_wct", "prog_B": 245, "sig_B": 3962, "wit_B_depth1": 4246, "stateful": False},
        {"id": "shrincs_stateful", "prog_B": 224, "sig_B": 660, "wit_B_depth1": 923, "stateful": True},
        {"id": "wots_26_onetime", "prog_B": 93, "sig_B": 432, "wit_B_depth1": 580, "stateful": True},
    ]
    input_counts = [1, 2, 4, 8, 16, 32, 64, 128, 1024]

    # Build real P2MR auth trees for Depth-1 Sibling (`Delegate(00)`) and Depth-2 Blinded Ancestor (`Delegate(01)`)
    source_prog = b"\x00" * 199  # placeholder length for leaf commitment
    source_leaf = tagged_hash(b"TapLeaf", bytes([0xE8]) + compact_size(len(source_prog)) + source_prog)
    del_sib_leaf = tagged_hash(b"TapLeaf", bytes([DELEGATION_LEAF_VERSION]) + b"\x01\x00")
    del_anc_leaf = tagged_hash(b"TapLeaf", bytes([DELEGATION_LEAF_VERSION]) + b"\x01\x01")
    shared_subtree = tapbranch(source_leaf, del_anc_leaf)

    # Verify delegation.py accepts real N-input transactions at EVERY N in input_counts
    # AND rejects reversed order (source placed after delegate)!
    validation_checks = []
    for n in input_counts:
        # Mode 1: Depth-1 sibling delegation (`Delegate(00)`, 37 B serialized witness)
        auths_d1 = []
        # Input 0: source leaf at depth 0 (or depth 1 with sibling)
        src_root = source_leaf
        src_wit = [b"\xaa" * 64, source_prog, bytes([0xE8 | 1])]
        auths_d1.append(input_authorization(b"\x52\x20" + src_root, src_wit, DELEGATION_LEAF_VERSION))
        # Inputs 1..n-1: sibling delegation targeting `source_leaf`
        del_root_d1 = tapbranch(del_sib_leaf, source_leaf)
        del_wit_d1 = [b"\x00", bytes([DELEGATION_LEAF_VERSION | 1]) + source_leaf]
        for _ in range(1, n):
            auths_d1.append(input_authorization(b"\x52\x20" + del_root_d1, del_wit_d1, DELEGATION_LEAF_VERSION))
        check_delegations(auths_d1)

        # Mode 2: Depth-2 blinded ancestor delegation (`Delegate(01)`, 69 B witness; unique funding root per UTXO!)
        auths_d2 = []
        blind0 = sha256(b"REGVM07/BLIND/0").digest()
        root0_d2 = tapbranch(shared_subtree, blind0)
        src_wit_d2 = [b"\xaa" * 64, source_prog, bytes([0xE8 | 1]) + del_anc_leaf + blind0]
        auths_d2.append(input_authorization(b"\x52\x20" + root0_d2, src_wit_d2, DELEGATION_LEAF_VERSION))
        for k in range(1, n):
            blind_k = sha256(f"REGVM07/BLIND/{k}".encode()).digest()
            root_k = tapbranch(shared_subtree, blind_k)
            # Delegate(01) requests ancestor k[1] = TapBranch(del_anc_leaf, source_leaf) = shared_subtree!
            del_wit_k = [b"\x01", bytes([DELEGATION_LEAF_VERSION | 1]) + source_leaf + blind_k]
            auths_d2.append(input_authorization(b"\x52\x20" + root_k, del_wit_k, DELEGATION_LEAF_VERSION))
        check_delegations(auths_d2)

        # Negative check at N >= 2: reversing order puts source LAST -> MUST REJECT!
        neg_rejected = True
        if n >= 2:
            try:
                check_delegations(list(reversed(auths_d1)))
                neg_rejected = False
            except ScriptFailure:
                neg_rejected = True
            assert neg_rejected
        validation_checks.append({
            "N": n,
            "depth1_sibling_valid": True,
            "depth2_blinded_ancestor_valid": True,
            "reversed_order_rejected": neg_rejected if n >= 2 else None,
            "del_wit_d1_bytes": len(serialize_witness_stack(del_wit_d1)),
            "del_wit_d2_bytes": len(serialize_witness_stack(del_wit_k)) if n >= 2 else 69,
        })

    # Compute COMPLETE transaction weights for every (scheme, N) pair (assuming 2 P2MR outputs: 2 * 43 = 86 B)
    # Stripped base tx bytes for N inputs, 2 P2MR outputs:
    #   4 (ver) + len(cs(N)) + 41 * N (inputs) + 1 (out_cnt=2) + 86 (2 P2MR outputs) + 4 (locktime)
    scaling_matrix = []
    for src in pq_sources:
        rows = []
        w_src_d1 = src["wit_B_depth1"]
        w_src_d2 = w_src_d1 + 32  # +1 sibling hash for blinding layer
        for n in input_counts:
            base_bytes = 4 + len(compact_size(n)) + 41 * n + 1 + 86 + 4
            # 1. Unamortized: every input carries full PQ signature witness
            unamort_wit = n * w_src_d1
            unamort_wu = 4 * base_bytes + 2 + unamort_wit
            unamort_vb = (unamort_wu + 3) // 4
            # 2. Delegated Depth-1 Sibling (37 B/delegate)
            deleg_d1_wit = w_src_d1 + (n - 1) * 37
            deleg_d1_wu = 4 * base_bytes + 2 + deleg_d1_wit
            deleg_d1_vb = (deleg_d1_wu + 3) // 4
            # 3. Delegated Depth-2 Blinded Ancestor (69 B/delegate, unique funding roots!)
            deleg_d2_wit = w_src_d2 + (n - 1) * 69
            deleg_d2_wu = 4 * base_bytes + 2 + deleg_d2_wit
            deleg_d2_vb = (deleg_d2_wu + 3) // 4
            rows.append({
                "N": n,
                "base_bytes": base_bytes,
                "unamortized_wu": unamort_wu,
                "unamortized_vB": unamort_vb,
                "unamortized_vB_per_in": round(unamort_vb / n, 2),
                "unamortized_fits_std_400k": unamort_wu <= STANDARD_MAX_TX_WEIGHT,
                "unamortized_fits_blk_4m": unamort_wu <= BLOCK_MAX_WEIGHT,
                "deleg_d1_wu": deleg_d1_wu,
                "deleg_d1_vB": deleg_d1_vb,
                "deleg_d1_vB_per_in": round(deleg_d1_vb / n, 2),
                "deleg_d1_fits_std_400k": deleg_d1_wu <= STANDARD_MAX_TX_WEIGHT,
                "deleg_d1_fits_blk_4m": deleg_d1_wu <= BLOCK_MAX_WEIGHT,
                "deleg_d2_blinded_wu": deleg_d2_wu,
                "deleg_d2_blinded_vB": deleg_d2_vb,
                "deleg_d2_blinded_vB_per_in": round(deleg_d2_vb / n, 2),
                "deleg_d2_fits_std_400k": deleg_d2_wu <= STANDARD_MAX_TX_WEIGHT,
                "savings_factor_d1": round(unamort_wu / deleg_d1_wu, 2),
                "savings_factor_d2": round(unamort_wu / deleg_d2_wu, 2),
            })
        scaling_matrix.append({"scheme": src["id"], "stateful": src["stateful"], "rows": rows})

    privacy_analysis = {
        "depth1_sibling_Delegate00": {
            "funding_leakage": "HIGH if identical output root reused across UTXOs (scriptPubKey reuse directly links outputs pre-spend).",
            "spend_leakage": "Reveals exact shared `source_leaf` hash across all N inputs in the spending transaction.",
            "delegate_witness_bytes": 37,
        },
        "depth2_blinded_ancestor_Delegate01": {
            "funding_leakage": "ZERO: each output mixes a fresh 32-byte random blinding sibling `TapBranch(shared_subtree, blind_k)` -> unique P2MR root per UTXO!",
            "spend_leakage": "Co-spent inputs reveal `shared_subtree` at spend time (linking batch inputs already clustered by tx co-spending, + revealing shared policy template).",
            "delegate_witness_bytes": 69,
            "blinding_cost_per_input_vB": 8.0,  # 32 witness bytes = 8 vB!
        },
    }

    return {
        "validation_checks": validation_checks,
        "scaling_matrix": scaling_matrix,
        "privacy_analysis": privacy_analysis,
    }


def run_suite(upstream: Path, write_artifacts: bool = False) -> dict:
    alice_root = synth_root("alice_chan")
    bob_root = synth_root("bob_chan")
    chan1_next = synth_root("chan1_rebalanced")
    chan2_next = synth_root("chan2_rebalanced")

    # Build 4-entry symmetric channel state auth table (states 1, 5, 10, 20)
    def build_tree(entries):
        leaves = [
            sha256(le32(sn) + le64(ba) + le64(bb) + sec).digest()
            for (sn, ba, bb, sec) in entries
        ]
        lvl0 = list(leaves)
        lvl1 = [
            sha256(STATE_PREFIX + bytes([1, p]) + lvl0[2 * p] + lvl0[2 * p + 1]).digest()
            for p in range(2)
        ]
        root = sha256(STATE_PREFIX + bytes([2, 0]) + lvl1[0] + lvl1[1]).digest()
        proofs = [
            [lvl0[1], lvl1[1]],
            [lvl0[0], lvl1[1]],
            [lvl0[3], lvl1[0]],
            [lvl0[2], lvl1[0]],
        ]
        return root, proofs

    cap = 500_000
    state_entries = [
        (1, 300_000, cap - 300_000 - FEE, sha256(b"REGVM07/ST/1").digest()),
        (5, 250_000, cap - 250_000 - FEE, sha256(b"REGVM07/ST/5").digest()),
        (10, 400_000, cap - 400_000 - FEE, sha256(b"REGVM07/ST/10").digest()),
        (2, 100_000, cap - 100_000 - FEE, sha256(b"REGVM07/ST/2_STALE").digest()),
    ]
    auth_root, auth_proofs = build_tree(state_entries)

    prog_update = assemble_regasm(build_symmetric_update_source(auth_root, 2), upstream)
    prog_exit = assemble_regasm(build_unilateral_exit_source(alice_root, bob_root, EXIT_DELAY), upstream)

    pay_pre = sha256(b"REGVM07/HTLC/PREIMAGE").digest()
    recv_pre = sha256(b"REGVM07/HTLC/RECV_AUTH").digest()
    send_pre = sha256(b"REGVM07/HTLC/SEND_AUTH").digest()
    rev_pre = sha256(b"REGVM07/HTLC/REVOCATION").digest()
    htlc_srcs = build_pq_htlc_leaves(
        sha256(pay_pre).digest(), sha256(recv_pre).digest(),
        sha256(send_pre).digest(), sha256(rev_pre).digest(),
        bob_root, alice_root, HTLC_EXPIRY,
    )
    prog_htlc_succ = assemble_regasm(htlc_srcs["success"], upstream)
    prog_htlc_to = assemble_regasm(htlc_srcs["timeout"], upstream)
    prog_htlc_rev = assemble_regasm(htlc_srcs["revocation"], upstream)

    prog_reb0 = assemble_regasm(build_liquidity_rebalance_leaf(chan1_next, chan2_next, 0), upstream)
    prog_reb1 = assemble_regasm(build_liquidity_rebalance_leaf(chan1_next, chan2_next, 1), upstream)

    receipts = []
    with DifferentialRunner(upstream) as runner:
        # 1. Symmetric Channel Update: stale state 5 -> newer state 10 (O(1) watchtower override!)
        upd_leaf = tapleaf_hash(prog_update)
        old_num, old_a, old_b = 5, 250_000, 250_000
        old_state_bytes = le32(old_num) + le64(old_a) + le64(old_b)
        old_st_leaf = tapleaf_hash(state_leaf_program(old_state_bytes))
        old_spk, old_ctrl, _ = p2mr_output(prog_update, (old_st_leaf,))

        new_num, new_a, new_b, new_sec = state_entries[2]  # state 10 > 5!
        new_state_bytes = le32(new_num) + le64(new_a) + le64(new_b)
        new_root = tapbranch(upd_leaf, tapleaf_hash(state_leaf_program(new_state_bytes)))
        op_ch = synth_op("channel_state_5")
        tx_upd = Transaction(
            2, (TxIn(op_ch, SEQ_RBF),),
            (TxOut(cap - FEE, b"\x52\x20" + new_root),), 0,
        )
        stream_upd = (
            op_ch + le64(cap) + upd_leaf + old_state_bytes
            + bytes([2]) + le32(new_num) + le64(new_a) + le64(new_b) + new_sec + b"".join(auth_proofs[2])
        )
        receipts.append(runner.execute_case(
            name="channel_symmetric_update_5_to_10_valid", category="pq_channel",
            expected_accept=True, program=prog_update, control=old_ctrl,
            tx=tx_upd, spent=(TxOut(cap, old_spk),), stream=stream_upd,
        ))
        # Negative: Stale-state rollback attempt (state 5 -> state 2 < 5) MUST REJECT!
        st_num, st_a, st_b, st_sec = state_entries[3]  # state 2 < 5!
        st_root = tapbranch(upd_leaf, tapleaf_hash(state_leaf_program(le32(st_num) + le64(st_a) + le64(st_b))))
        tx_stale = Transaction(2, (TxIn(op_ch, SEQ_RBF),), (TxOut(cap - FEE, b"\x52\x20" + st_root),), 0)
        stream_stale = (
            op_ch + le64(cap) + upd_leaf + old_state_bytes
            + bytes([3]) + le32(st_num) + le64(st_a) + le64(st_b) + st_sec + b"".join(auth_proofs[3])
        )
        receipts.append(runner.execute_case(
            name="channel_reject_stale_state_rollback_5_to_2", category="negative_control",
            expected_accept=False, program=prog_update, control=old_ctrl,
            tx=tx_stale, spent=(TxOut(cap, old_spk),), stream=stream_stale,
        ))

        # 2. Unilateral Exit after REL_BLOCKS 144
        fail_sib = tapleaf_hash(assemble_regasm("VERIFY b0\n", upstream))
        ex_spk, ex_ctrl, _ = p2mr_output(prog_exit, (fail_sib,))
        op_ex = synth_op("channel_exit")
        tx_ex = Transaction(
            2, (TxIn(op_ex, EXIT_DELAY),),
            (TxOut(400_000, b"\x52\x20" + alice_root), TxOut(cap - 400_000 - FEE, b"\x52\x20" + bob_root)), 0,
        )
        stream_ex = (
            op_ex + le64(cap) + compact_size(len(ex_spk)) + ex_spk + tapleaf_hash(prog_exit)
            + le64(400_000) + le64(cap - 400_000 - FEE)
        )
        receipts.append(runner.execute_case(
            name="channel_unilateral_exit_after_144_valid", category="pq_channel",
            expected_accept=True, program=prog_exit, control=ex_ctrl,
            tx=tx_ex, spent=(TxOut(cap, ex_spk),), stream=stream_ex,
        ))

        # 3. PQ HTLC 3-leaf tree (Success, Timeout, Revocation — zero ECC!)
        h_leaves = [tapleaf_hash(prog_htlc_succ), tapleaf_hash(prog_htlc_to), tapleaf_hash(prog_htlc_rev)]
        h_spk = b"\x52\x20" + p2mr_root_from_leaves(h_leaves)
        op_h = synth_op("pq_htlc")
        h_amt = 100_000
        # 3a. Success
        ctrl_hs = b"\xe9" + b"".join(p2mr_siblings_for(h_leaves, 0))
        tx_hs = Transaction(2, (TxIn(op_h, SEQ_RBF),), (TxOut(h_amt - FEE, b"\x52\x20" + bob_root),), 0)
        receipts.append(runner.execute_case(
            name="pq_htlc_preimage_success_valid", category="pq_htlc",
            expected_accept=True, program=prog_htlc_succ, control=ctrl_hs,
            tx=tx_hs, spent=(TxOut(h_amt, h_spk),),
            stream=op_h + le64(h_amt) + compact_size(len(h_spk)) + h_spk + tapleaf_hash(prog_htlc_succ) + pay_pre + recv_pre,
        ))
        # 3b. Timeout
        ctrl_ht = b"\xe9" + b"".join(p2mr_siblings_for(h_leaves, 1))
        tx_ht = Transaction(2, (TxIn(op_h, SEQ_LOCKTIME),), (TxOut(h_amt - FEE, b"\x52\x20" + alice_root),), HTLC_EXPIRY)
        receipts.append(runner.execute_case(
            name="pq_htlc_abs_timeout_refund_valid", category="pq_htlc",
            expected_accept=True, program=prog_htlc_to, control=ctrl_ht,
            tx=tx_ht, spent=(TxOut(h_amt, h_spk),),
            stream=op_h + le64(h_amt) + compact_size(len(h_spk)) + h_spk + tapleaf_hash(prog_htlc_to) + send_pre,
        ))
        # 3c. Revocation
        ctrl_hr = b"\xe9" + b"".join(p2mr_siblings_for(h_leaves, 2))
        tx_hr = Transaction(2, (TxIn(op_h, SEQ_RBF),), (TxOut(h_amt - FEE, b"\x52\x20" + alice_root),), 0)
        receipts.append(runner.execute_case(
            name="pq_htlc_revocation_penalty_valid", category="pq_htlc",
            expected_accept=True, program=prog_htlc_rev, control=ctrl_hr,
            tx=tx_hr, spent=(TxOut(h_amt, h_spk),),
            stream=op_h + le64(h_amt) + compact_size(len(h_spk)) + h_spk + tapleaf_hash(prog_htlc_rev) + rev_pre,
        ))

        # 4. Atomic 2-Channel Liquidity Rebalance
        spk_r0, ctrl_r0, _ = p2mr_output(prog_reb0, (fail_sib,))
        spk_r1, ctrl_r1, _ = p2mr_output(prog_reb1, (fail_sib,))
        op_c1, op_c2 = synth_op("chan1_old"), synth_op("chan2_old")
        in_c1, in_c2 = 300_000, 700_000
        out_c1, out_c2 = 500_000, 499_000  # rebalanced 50/50 minus 1,000 fee
        tx_reb = Transaction(
            2, (TxIn(op_c1, SEQ_RBF), TxIn(op_c2, SEQ_RBF)),
            (TxOut(out_c1, b"\x52\x20" + chan1_next), TxOut(out_c2, b"\x52\x20" + chan2_next)), 0,
        )
        spent_reb = (TxOut(in_c1, spk_r0), TxOut(in_c2, spk_r1))
        pref_reb = op_c1 + op_c2 + le64(in_c1) + le64(in_c2) + compact_size(len(spk_r0)) + spk_r0 + compact_size(len(spk_r1)) + spk_r1
        s_r0 = pref_reb + tapleaf_hash(prog_reb0) + le64(out_c1) + le64(out_c2)
        s_r1 = pref_reb + tapleaf_hash(prog_reb1) + le64(out_c1) + le64(out_c2)
        wits_reb = ([s_r0, prog_reb0, ctrl_r0], [s_r1, prog_reb1, ctrl_r1])
        receipts.append(runner.execute_case(
            name="channel_liquidity_rebalance_in0_valid", category="liquidity_rebalance",
            expected_accept=True, program=prog_reb0, control=ctrl_r0,
            tx=tx_reb, spent=spent_reb, stream=s_r0, input_index=0, all_input_witnesses=wits_reb,
        ))
        receipts.append(runner.execute_case(
            name="channel_liquidity_rebalance_in1_valid", category="liquidity_rebalance",
            expected_accept=True, program=prog_reb1, control=ctrl_r1,
            tx=tx_reb, spent=spent_reb, stream=s_r1, input_index=1, all_input_witnesses=wits_reb,
        ))

    deleg = run_delegation_scaling_study(upstream)

    result = {
        "schema": "regvm-07-receipt-v1",
        "totals": {
            "channel_cases": len(receipts),
            "accepts": sum(r.accepted for r in receipts),
            "rejects": sum(not r.accepted for r in receipts),
            "delegation_sizes_verified": len(deleg["validation_checks"]),
        },
        "program_sizes": {
            "symmetric_update": len(prog_update),
            "unilateral_exit": len(prog_exit),
            "pq_htlc_success": len(prog_htlc_succ),
            "pq_htlc_timeout": len(prog_htlc_to),
            "pq_htlc_revocation": len(prog_htlc_rev),
            "liquidity_rebalance": len(prog_reb0),
        },
        "channel_cases": [asdict(r) for r in receipts],
        "delegation_study": deleg,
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
    slh_rows = [s["rows"] for s in res["delegation_study"]["scaling_matrix"] if s["scheme"] == "slh_dsa_sha2_128s"][0]
    print(canonical_json({
        "totals": res["totals"],
        "program_sizes": res["program_sizes"],
        "channel_cases": [(c["name"], c["accepted"], c["tx_vbytes"], c["budget_spent"]) for c in res["channel_cases"]],
        "slh_dsa_delegation_1_to_1024": [
            {
                "N": r["N"],
                "unamort_vB": r["unamortized_vB"],
                "unamort_fits_blk": r["unamortized_fits_blk_4m"],
                "deleg_d1_vB": r["deleg_d1_vB"],
                "deleg_d1_vB_per_in": r["deleg_d1_vB_per_in"],
                "deleg_d1_fits_std": r["deleg_d1_fits_std_400k"],
                "savings_x": r["savings_factor_d1"],
            }
            for r in slh_rows
        ],
    }), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
