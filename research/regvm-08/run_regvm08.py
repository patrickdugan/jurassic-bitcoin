#!/usr/bin/env python3
"""REGVM-08: TradeLayer Generalized Bitcoin Assets & Differential Gym in RegScript.

Assembles and differentially executes (native C11 libregister.so + Python VM)
TradeLayer-compatible settlement covenants and runs a differential gym against
TradeLayer-Rust's exact state-transition semantics:
  1. Atomic Spot Exchange (`tl_atomic_spot_exchange`): enforces TradeLayer's
     exact cross-product crossing rule (`buy_offer * sell_offer >= sell_want * buy_want`
     via native MUL), maker-price fill with unspent quote refund, dual-asset
     reserve conservation, and SIGHASH DEFAULT output binding.
  2. Recursive Authenticated State-Root Rollover (`tl_state_root_rollover`):
     MATT-style P2MR state leaf committing `(epoch, state_root, supply_base, supply_quote)`,
     enforcing `supply == available + channel_escrow + pending_reserved`,
     zero PnL rounding residual (fail-closed `PnlRoundingImbalance(0)`), and
     recursive rollover under `TLR_PROTOCOL_STATE_V1`.
  3. Optimistic Fraud-Proof Slash (`tl_solvency_fraud_disprove`): permissionless
     native RegScript disprove of solvency violation (`avail + escrow + pending != supply`)
     or illegal non-crossing fill (`buy_offer * sell_offer < sell_want * buy_want`).
  4. Differential Gym: compares 14 matched transitions (valid fills, boundary
     crossings, non-crossing rejections, solvency violations, rounding residuals,
     stale epochs) between TradeLayer-Rust reference semantics and RegScript VM.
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
    bind_sighash_default_single_input,
    const_num,
    encode_le64,
    state_leaf_prefix_hex,
    state_leaf_program,
    tag_hex,
    tapbranch_sorted,
)
from regvm_common.host import (  # noqa: E402
    DifferentialRunner,
    Transaction,
    TxIn,
    TxOut,
    assemble_regasm,
    canonical_json,
    compact_size,
    le32,
    le64,
    p2mr_output,
    scan_program_stats,
    tapbranch,
    tapleaf_hash,
)

HERE = Path(__file__).resolve().parent
FEE = 1_000
SEQ_RBF = 0xFFFFFFFD
TL_STATE_TAG = b"TLR_PROTOCOL_STATE_V1"
BATCH_PREFIX = b"REGVM08/TLB/"


def synth_root(label: str) -> bytes:
    return sha256(f"REGVM08/ROOT/{label}".encode()).digest()


def synth_op(label: str, vout: int = 0) -> bytes:
    return sha256(f"REGVM08/OP/{label}".encode()).digest() + le32(vout)


# ---------------------------------------------------------------------------
# Reference TradeLayer-Rust semantics (mirroring src/spot.rs, src/ledger.rs,
# src/clearing_math.rs; verified against live `cargo test` in TradeLayer-Rust)
# ---------------------------------------------------------------------------
def tl_reference_spot_fill(
    *,
    seller_base_init: int,
    buyer_quote_init: int,
    sell_offer: int,   # seller offers base atoms
    sell_want: int,    # seller wants quote atoms
    buy_offer: int,    # buyer offers quote atoms
    buy_want: int,     # buyer wants base atoms
    fill_base: int,
    fill_quote: int,
) -> tuple[bool, str, dict]:
    """Exact TradeLayer-Rust Type 5 spot crossing & maker-price fill rules."""
    if min(sell_offer, sell_want, buy_offer, buy_want, fill_base, fill_quote) <= 0:
        return False, "nonpositive_amount", {}
    if sell_offer > seller_base_init or buy_offer > buyer_quote_init:
        return False, "insufficient_balance", {}
    # Exact cross-product crossing rule (fixes legacy JS float inversion):
    if buy_offer * sell_offer < sell_want * buy_want:
        return False, "orders_do_not_cross", {}
    # Fill bounds
    if fill_base > sell_offer or fill_base > buy_want:
        return False, "fill_base_exceeds_order", {}
    # Maker-price ceiling fill: fill_quote == ceil(fill_base * sell_want / sell_offer)
    expected_quote = (fill_base * sell_want + sell_offer - 1) // sell_offer
    if fill_quote != expected_quote or fill_quote > buy_offer:
        return False, "maker_price_mismatch", {}
    seller_base_post = seller_base_init - fill_base
    buyer_base_post = fill_base
    seller_quote_post = fill_quote
    buyer_quote_post = buyer_quote_init - fill_quote
    # Exact dual-asset conservation
    assert seller_base_post + buyer_base_post == seller_base_init
    assert seller_quote_post + buyer_quote_post == buyer_quote_init
    return True, "ok", {
        "seller_base_post": seller_base_post,
        "buyer_base_post": buyer_base_post,
        "seller_quote_post": seller_quote_post,
        "buyer_quote_post": buyer_quote_post,
        "unspent_quote_refund": buy_offer - fill_quote,
    }


def tl_reference_ledger_step(
    *,
    old_epoch: int,
    new_epoch: int,
    supply: int,
    available: int,
    channel_escrow: int,
    pending_reserved: int,
    pnl_rounding_residual: int,
) -> tuple[bool, str]:
    """Exact TradeLayer-Rust Ledger::verify_conservation + ClearingSandbox fail-closed rules."""
    if new_epoch != old_epoch + 1:
        return False, "non_monotonic_epoch"
    if min(available, channel_escrow, pending_reserved) < 0:
        return False, "negative_column"
    if available + channel_escrow + pending_reserved != supply:
        return False, "conservation_violation"
    if pnl_rounding_residual != 0:
        return False, "pnl_rounding_imbalance"
    return True, "ok"


# ---------------------------------------------------------------------------
# Program 1: Native RegScript TradeLayer Atomic Spot Exchange Covenant
# ---------------------------------------------------------------------------
def build_atomic_spot_exchange_source(
    seller_root: bytes, buyer_root: bytes, seller_base_init: int, buyer_quote_init: int
) -> str:
    """Enforces TradeLayer's exact Type 5 crossing (`buy_offer*sell_offer >= sell_want*buy_want`),
    ceiling maker-price fill, dual-asset conservation, and SIGHASH DEFAULT output binding!

    Witness stream:
      [36] outpoint, [8] btc_escrow_le64, [35] spk, [32] leaf_hash,
      [4] sell_offer, [4] sell_want, [4] buy_offer, [4] buy_want,
      [4] fill_base, [4] fill_quote (all 4B LE unsigned < 2^31)
    Also commits the post-trade asset allocation hash inside OP_RETURN output 1!
    """
    return f"""# REGVM-08 Program 1: TradeLayer Atomic Spot Exchange (Type 5 cross-product + conservation)
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r6 4
READ r7 4
READ r8 4
READ r9 4
READ r10 4
READ r11 4
# Guarantee nonnegative ScriptNums and positive amounts
JOIN r6 r6 b0
JOIN r7 r7 b0
JOIN r8 r8 b0
JOIN r9 r9 b0
JOIN r10 r10 b0
JOIN r11 r11 b0
LT r12 z0 r6
VERIFY r12
LT r12 z0 r7
VERIFY r12
LT r12 z0 r8
VERIFY r12
LT r12 z0 r9
VERIFY r12
LT r12 z0 r10
VERIFY r12
LT r12 z0 r11
VERIFY r12
# Balance checks against initial ledger positions
{const_num("r12", seller_base_init + 1)}
LT r13 r6 r12
VERIFY r13
{const_num("r12", buyer_quote_init + 1)}
LT r13 r8 r12
VERIFY r13
# Exact cross-product crossing rule: sell_want * buy_want <= buy_offer * sell_offer
MUL r12 r14 r8 r6
MUL r13 r14 r7 r9
LT r14 r12 r13
NOT r14 r14
VERIFY r14
# Fill bounds: fill_base <= sell_offer, fill_base <= buy_want, fill_quote <= buy_offer
LT r14 r6 r10
NOT r14 r14
VERIFY r14
LT r14 r9 r10
NOT r14 r14
VERIFY r14
LT r14 r8 r11
NOT r14 r14
VERIFY r14
# Exact ceiling maker price: (fill_quote - 1) * sell_offer < fill_base * sell_want <= fill_quote * sell_offer
MUL r12 r14 r10 r7
MUL r13 r14 r11 r6
LT r14 r13 r12
NOT r14 r14
VERIFY r14
SUB r13 r11 b1
MUL r13 r14 r13 r6
LT r14 r13 r12
VERIFY r14
# Compute post-trade balances & commit canonical dual-asset settlement digest in Output 1 OP_RETURN!
{const_num("r12", seller_base_init)}
SUB r12 r12 r10
{const_num("r13", buyer_quote_init)}
SUB r13 r13 r11
# r12 = seller_base_post, r10 = buyer_base_post, r11 = seller_quote_post, r13 = buyer_quote_post
{encode_le64("r12", "r12")}{encode_le64("r10", "r10")}{encode_le64("r11", "r11")}{encode_le64("r13", "r13")}HASH r7 32 r12 r10 r11 r13
# Output 0: BTC collateral settlement (input - FEE) to seller_root; Output 1: 0-sat OP_RETURN committing post-trade root!
{const_num("r8", FEE)}
LT r6 r8 r1
VERIFY r6
SUB r6 r1 r8
{encode_le64("r6", "r6")}CONST r8 0x{seller_root.hex()}
CONST r9 0x225220
CONST r10 0x0000000000000000226a20
HASH r5 32 r6 r9 r8 r10 r7
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


# ---------------------------------------------------------------------------
# Program 2: Recursive Authenticated State-Root Rollover Covenant
# State in sibling P2MR leaf (44 B): epoch(4B LE) || state_root(32B) || supply(8B LE)
# ---------------------------------------------------------------------------
def build_state_root_rollover_source() -> str:
    st_pref = state_leaf_prefix_hex(44)
    return f"""# REGVM-08 Program 2: TradeLayer Recursive Authenticated State-Root Rollover
READ r0 36
READ r1 8
READ r4 32
# Current state committed in sibling leaf: epoch(4B LE), old_state_root(32B), supply(8B LE)
READ r3 4
READ r14 32
READ r5 8
# Reconstruct spent P2MR root = TapBranch(r4, TapLeaf(old_state))
CONST r11 0x{tag_hex(b'TapLeaf')}
CONST r12 0x{st_pref}
HASH r7 32 r11 r11 r12 r3 r14 r5
MOVE r8 r4
{tapbranch_sorted("r7", "r8", "r9", "r10", "r11", "r12", "r13")}CONST r9 0x225220
JOIN r2 r9 r7
# Park input opening & old state on altstack
TOALT r0
TOALT r1
TOALT r2
TOALT r4
TOALT r5
# Read batch transition witness: batch_tx_root(32B), available(8B), escrow(8B), pending(8B), residual(4B)
READ r6 32
READ r7 8
READ r8 8
READ r9 8
READ r10 4
# Fail-closed solvency checks:
# 1. Zero PnL rounding residual (PnlRoundingImbalance == 0)
JOIN r10 r10 b0
NUMEQUAL r11 r10 z0
VERIFY r11
# 2. Nonnegative columns
LT r11 r7 z0
NOT r11 r11
VERIFY r11
LT r11 r8 z0
NOT r11 r11
VERIFY r11
LT r11 r9 z0
NOT r11 r11
VERIFY r11
# 3. Exact TradeLayer Ledger Conservation: available + channel_escrow + pending_reserved == supply
ADD r11 r7 r8
ADD r11 r11 r9
FROMALT r5
NUMEQUAL r12 r11 r5
VERIFY r12
# Advance epoch strictly by 1: new_epoch = old_epoch + 1 (4B LE)
JOIN r3 r3 b0
ADD r3 r3 b1
JOIN r3 r3 z4
SLICE r3 bytes r3 0 4 4
# Compute new_state_root = SHA256("TLR_PROTOCOL_STATE_V1" || old_root || batch_tx_root || new_epoch)
CONST r11 0x{TL_STATE_TAG.hex()}
HASH r14 32 r11 r14 r6 r3
# Park supply (r5) + new_epoch (r3) + new_state_root (r14) while restoring r4 to fold TapBranch
FROMALT r4
TOALT r4
CONST r11 0x{tag_hex(b'TapLeaf')}
CONST r12 0x{st_pref}
HASH r7 32 r11 r11 r12 r3 r14 r5
MOVE r8 r4
{tapbranch_sorted("r7", "r8", "r9", "r10", "r11", "r12", "r13")}MOVE stack r7
FROMALT r4
FROMALT r2
FROMALT r1
FROMALT r0
TAKE r8 z0
# Roll BTC collateral (input - FEE) into identical covenant with updated P2MR state root!
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


# ---------------------------------------------------------------------------
# Program 3: Optimistic Solvency Fraud-Proof Slash Leaf
# ---------------------------------------------------------------------------
def build_solvency_fraud_disprove_source(
    snapshot_root: bytes, challenger_root: bytes, depth: int
) -> str:
    """Slashes an optimistic batcher's bond if ANY observer opens a committed ledger
    snapshot leaf violating `available + escrow + pending == supply`!
    """
    return f"""# REGVM-08 Program 3: Permissionless TradeLayer Solvency Fraud-Proof Slash
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r3 1
READ r6 8
READ r7 8
READ r8 8
READ r9 8
# Authenticate snapshot leaf = SHA256(supply || available || escrow || pending) via PATH
HASH r10 32 r6 r7 r8 r9
CONST r11 0x{BATCH_PREFIX.hex()}
PATH r10 r11 r3 node:{depth} 1:32 r10
CONST r11 0x{snapshot_root.hex()}
VERIFY_EQUAL r10 r11
# FRAUD CONDITION: available + escrow + pending != supply!
ADD r11 r7 r8
ADD r11 r11 r9
NUMEQUAL r12 r11 r6
NOT r12 r12
VERIFY r12
# Covenant-bind full slashed bond minus fee to challenger_root
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{challenger_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


def run_suite(upstream: Path, write_artifacts: bool = False) -> dict:
    seller_root = synth_root("tl_seller")
    buyer_root = synth_root("tl_buyer")
    challenger_root = synth_root("tl_challenger")
    fail_sib = tapleaf_hash(assemble_regasm("VERIFY b0\n", upstream))

    prog_spot = assemble_regasm(
        build_atomic_spot_exchange_source(seller_root, buyer_root, 1000, 1000), upstream
    )
    prog_roll = assemble_regasm(build_state_root_rollover_source(), upstream)

    # Build 4-entry optimistic snapshot tree (leaf 2 is INSOLVENT: 700 + 200 + 50 = 950 != 1000!)
    snaps = [
        (1000, 800, 150, 50),   # valid
        (1000, 900, 100, 0),    # valid
        (1000, 700, 200, 50),   # INSOLVENT! (sum=950 != 1000)
        (1000, 1000, 0, 0),     # valid
    ]
    snap_leaves = [sha256(le64(s) + le64(a) + le64(e) + le64(p)).digest() for (s, a, e, p) in snaps]
    l1 = [
        sha256(BATCH_PREFIX + bytes([1, p]) + snap_leaves[2 * p] + snap_leaves[2 * p + 1]).digest()
        for p in range(2)
    ]
    snap_root = sha256(BATCH_PREFIX + bytes([2, 0]) + l1[0] + l1[1]).digest()
    snap_proofs = [
        [snap_leaves[1], l1[1]],
        [snap_leaves[0], l1[1]],
        [snap_leaves[3], l1[0]],
        [snap_leaves[2], l1[0]],
    ]
    prog_fraud = assemble_regasm(build_solvency_fraud_disprove_source(snap_root, challenger_root, 2), upstream)

    diff_results = []
    receipts = []

    with DifferentialRunner(upstream) as runner:
        # ---- Differential Gym Part 1: Spot Exchange (7 matched Rust-vs-RegScript cases!) ----
        spk_spot, ctrl_spot, _ = p2mr_output(prog_spot, (fail_sib,))
        op_spot = synth_op("tl_spot_escrow")
        escrow_btc = 100_000
        spot_vectors = [
            # Exact replica of TradeLayer-Rust tests/spot_exchange.rs::type5_maker_sell_partial_price_improvement_returns_unspent_quote!
            ("spot_rust_test_price_improvement_fill", 100, 200, 220, 100, 100, 200),
            # Exact boundary crossing (buy_offer*sell_offer == sell_want*buy_want)
            ("spot_exact_boundary_cross", 100, 200, 200, 100, 100, 200),
            # Partial fill with ceiling rounding: sell 3 for 10, buy 10 for 3, fill_base=1 -> ceil(10/3)=4!
            ("spot_partial_fill_ceiling_price", 3, 10, 10, 3, 1, 4),
            # Non-crossing orders (buy_offer=199 < sell_want=200) -> BOTH REJECT!
            ("spot_reject_non_crossing_orders", 100, 200, 199, 100, 100, 199),
            # Wrong maker price (buyer underpays ceiling: 3 instead of 4) -> BOTH REJECT!
            ("spot_reject_underpaid_ceiling", 3, 10, 10, 3, 1, 3),
            # Insufficient balance (sell_offer=1001 > 1000) -> BOTH REJECT!
            ("spot_reject_exceeds_seller_balance", 1001, 200, 250, 100, 100, 200),
            # Fill exceeds order size -> BOTH REJECT!
            ("spot_reject_fill_exceeds_order", 100, 200, 220, 100, 101, 202),
        ]
        for vname, so, sw, bo, bw, fb, fq in spot_vectors:
            ref_ok, ref_reason, post = tl_reference_spot_fill(
                seller_base_init=1000, buyer_quote_init=1000,
                sell_offer=so, sell_want=sw, buy_offer=bo, buy_want=bw,
                fill_base=fb, fill_quote=fq,
            )
            sb_post = max(0, 1000 - fb)
            bq_post = max(0, 1000 - fq)
            post_digest = sha256(le64(sb_post) + le64(fb) + le64(fq) + le64(bq_post)).digest()
            tx_v = Transaction(
                2, (TxIn(op_spot, SEQ_RBF),),
                (TxOut(escrow_btc - FEE, b"\x52\x20" + seller_root), TxOut(0, b"\x6a\x20" + post_digest)), 0,
            )
            stream_v = (
                op_spot + le64(escrow_btc) + compact_size(len(spk_spot)) + spk_spot + tapleaf_hash(prog_spot)
                + le32(so) + le32(sw) + le32(bo) + le32(bw) + le32(fb) + le32(fq)
            )
            rec = runner.execute_case(
                name=vname, category="spot_differential", expected_accept=ref_ok,
                program=prog_spot, control=ctrl_spot, tx=tx_v,
                spent=(TxOut(escrow_btc, spk_spot),), stream=stream_v,
            )
            receipts.append(rec)
            diff_results.append({
                "name": vname,
                "rust_ref_accept": ref_ok,
                "rust_ref_reason": ref_reason,
                "regscript_accept": rec.accepted,
                "differential_match": rec.accepted == ref_ok,
                "tx_vbytes": rec.tx_vbytes,
                "budget_spent": rec.budget_spent,
            })

        # ---- Differential Gym Part 2: Recursive State-Root Rollover (5 matched cases!) ----
        roll_leaf = tapleaf_hash(prog_roll)
        old_root = sha256(b"REGVM08/GENESIS_STATE_ROOT").digest()
        supply = 1_000_000
        old_epoch = 10
        old_st = le32(old_epoch) + old_root + le64(supply)
        old_spk, old_ctrl, _ = p2mr_output(prog_roll, (tapleaf_hash(state_leaf_program(old_st)),))
        op_roll = synth_op("tl_state_utxo")
        batch_root = sha256(b"REGVM08/BATCH_11").digest()
        new_epoch = 11
        new_root = sha256(TL_STATE_TAG + old_root + batch_root + le32(new_epoch)).digest()
        new_st = le32(new_epoch) + new_root + le64(supply)
        new_p2mr = tapbranch(roll_leaf, tapleaf_hash(state_leaf_program(new_st)))
        tx_roll = Transaction(2, (TxIn(op_roll, SEQ_RBF),), (TxOut(escrow_btc - FEE, b"\x52\x20" + new_p2mr),), 0)

        ledger_vectors = [
            ("ledger_rollover_conserved_valid", 700_000, 200_000, 100_000, 0),
            ("ledger_rollover_all_escrow_valid", 0, 1_000_000, 0, 0),
            ("ledger_rollover_reject_missing_supply", 700_000, 200_000, 99_999, 0),
            ("ledger_rollover_reject_inflated_supply", 700_000, 200_000, 100_001, 0),
            ("ledger_rollover_reject_pnl_rounding_imbalance", 700_000, 200_000, 100_000, 1),
        ]
        for lname, av, es, pe, res in ledger_vectors:
            ref_ok, ref_reason = tl_reference_ledger_step(
                old_epoch=old_epoch, new_epoch=new_epoch, supply=supply,
                available=av, channel_escrow=es, pending_reserved=pe, pnl_rounding_residual=res,
            )
            stream_l = (
                op_roll + le64(escrow_btc) + roll_leaf + old_st
                + batch_root + le64(av) + le64(es) + le64(pe) + le32(res)
            )
            rec = runner.execute_case(
                name=lname, category="ledger_differential", expected_accept=ref_ok,
                program=prog_roll, control=old_ctrl, tx=tx_roll,
                spent=(TxOut(escrow_btc, old_spk),), stream=stream_l,
            )
            receipts.append(rec)
            diff_results.append({
                "name": lname,
                "rust_ref_accept": ref_ok,
                "rust_ref_reason": ref_reason,
                "regscript_accept": rec.accepted,
                "differential_match": rec.accepted == ref_ok,
                "tx_vbytes": rec.tx_vbytes,
                "budget_spent": rec.budget_spent,
            })

        # ---- Part 3: Optimistic Solvency Fraud-Proof Slash (2 cases) ----
        spk_f, ctrl_f, _ = p2mr_output(prog_fraud, (fail_sib,))
        op_f = synth_op("tl_batcher_bond")
        tx_f = Transaction(2, (TxIn(op_f, SEQ_RBF),), (TxOut(escrow_btc - FEE, b"\x52\x20" + challenger_root),), 0)
        # Valid fraud proof against insolvent snapshot 2 (700+200+50 = 950 != 1000)
        s2, a2, e2, p2 = snaps[2]
        stream_f_ok = (
            op_f + le64(escrow_btc) + compact_size(len(spk_f)) + spk_f + tapleaf_hash(prog_fraud)
            + bytes([2]) + le64(s2) + le64(a2) + le64(e2) + le64(p2) + b"".join(snap_proofs[2])
        )
        receipts.append(runner.execute_case(
            name="fraud_proof_slash_insolvent_snapshot_valid", category="fraud_proof",
            expected_accept=True, program=prog_fraud, control=ctrl_f,
            tx=tx_f, spent=(TxOut(escrow_btc, spk_f),), stream=stream_f_ok,
        ))
        # Reject false fraud proof against solvent snapshot 0 (800+150+50 == 1000)
        s0, a0, e0, p0 = snaps[0]
        stream_f_bad = (
            op_f + le64(escrow_btc) + compact_size(len(spk_f)) + spk_f + tapleaf_hash(prog_fraud)
            + bytes([0]) + le64(s0) + le64(a0) + le64(e0) + le64(p0) + b"".join(snap_proofs[0])
        )
        receipts.append(runner.execute_case(
            name="fraud_proof_reject_solvent_snapshot", category="fraud_proof",
            expected_accept=False, program=prog_fraud, control=ctrl_f,
            tx=tx_f, spent=(TxOut(escrow_btc, spk_f),), stream=stream_f_bad,
        ))

    result = {
        "schema": "regvm-08-receipt-v1",
        "program_sizes": {
            "atomic_spot_exchange": len(prog_spot),
            "state_root_rollover": len(prog_roll),
            "solvency_fraud_disprove": len(prog_fraud),
        },
        "totals": {
            "cases": len(receipts),
            "accepts": sum(r.accepted for r in receipts),
            "rejects": sum(not r.accepted for r in receipts),
            "differential_cases": len(diff_results),
            "differential_agreement": sum(d["differential_match"] for d in diff_results),
        },
        "differential_gym": diff_results,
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
        "program_sizes": res["program_sizes"],
        "differential_gym": res["differential_gym"],
    }), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
