#!/usr/bin/env python3
"""JB-KLVM-01: Synthetic finite models for keyless proof-conditioned authorization.

Pure Python 3.12 standard library (CPU-only, exact Fraction / integer arithmetic,
no Bitcoin node required, no real funds).

Experiments:
  1. SODT (Signature-Oracle Decision Tree) obstruction audit covering output-blind,
     unconstrained public-key, unforgeable keyless, single-party key delegation,
     and TXCOMMIT-extended reference semantics, plus exhaustive small-tree checks.
  2. Binohash grinding audit separating:
       (a) Regime B1: fixed-transcript / equal-density symmetry (JB-PQVM-04 scope),
       (b) Regime B2: 2-round chosen-transcript vs. pinned-target asymmetry
           (proving grinding symmetry is NOT universal, and deriving the exact
           sighash-flag break-even threshold M > 2 * F^2 * c),
       (c) Bare-legacy consensus resource frontier (10,000 B / 201 ops) for both
           fixed-key SIGHASH_SINGLE pools and optimized 9-byte recovered-pubkey pools.
  3. WP3/WP4 6-class enforcement model evaluation across all 7 authorization properties.
  4. 72-stage state-linked verifier induction model contrasting bound (TXCOMMIT)
     versus unbound (proof-only) transitions.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import hashlib
import itertools
import json
import math
from pathlib import Path
from typing import Callable, Optional


# ============================================================================
# 1. SODT (Signature-Oracle Decision Tree) Model
# ============================================================================

@dataclass(frozen=True)
class SpendTx:
    prev: str
    meta: int
    out: str
    out_value: int


@dataclass(frozen=True)
class Halt:
    accept: bool


@dataclass(frozen=True)
class CheckSig:
    pk: str
    sig: str
    sc: str
    ht: str
    on_true: "ScriptTree"
    on_false: "ScriptTree"


ScriptTree = Halt | CheckSig


def toy_sighash(tx: SpendTx, sc: str, ht: str) -> str:
    """Deterministic finite sighash oracle modeling Bitcoin's hash-type families."""
    if ht == "SINGLE_OUT_OF_RANGE":
        return "0" * 63 + "1"
    if ht == "NONE_ACP":
        payload = f"NONE_ACP|{tx.prev}|{tx.meta}|{sc}"
    elif ht == "ALL":
        payload = f"ALL|{tx.prev}|{tx.meta}|{tx.out}|{tx.out_value}|{sc}"
    elif ht == "UNKNOWN_KEYTYPE_STOCK":
        return "IGNORED_UNDER_STOCK_BIP342"
    else:
        raise ValueError(f"unsupported hash type: {ht}")
    return hashlib.sha256(payload.encode("ascii")).hexdigest()[:16]


def toy_sign(pk: str, digest: str) -> str:
    return f"SIG({pk},{digest})"


def toy_verify(pk: str, digest: str, sig: str) -> bool:
    if pk == "UNKNOWN_TXCOMMIT_STOCK":
        # Stock BIP342 accepts any nonempty signature on an unknown key type.
        return len(sig) > 0
    return sig == toy_sign(pk, digest)


def eval_tree(
    tree: ScriptTree,
    sighash_fn: Callable[[str, str], str],
    verify_fn: Callable[[str, str, str], bool],
) -> bool:
    if isinstance(tree, Halt):
        return tree.accept
    d = sighash_fn(tree.sc, tree.ht)
    if verify_fn(tree.pk, d, tree.sig):
        return eval_tree(tree.on_true, sighash_fn, verify_fn)
    return eval_tree(tree.on_false, sighash_fn, verify_fn)


def retarget_tree(
    tree: ScriptTree,
    sighash_good: Callable[[str, str], str],
    sighash_bad: Callable[[str, str], str],
    verify_fn: Callable[[str, str, str], bool],
    sign_fn: Callable[[str, str], str],
    empty_sig: str = "",
) -> ScriptTree:
    if isinstance(tree, Halt):
        return tree
    passed = verify_fn(tree.pk, sighash_good(tree.sc, tree.ht), tree.sig)
    new_sig = sign_fn(tree.pk, sighash_bad(tree.sc, tree.ht)) if passed else empty_sig
    return CheckSig(
        pk=tree.pk,
        sig=new_sig,
        sc=tree.sc,
        ht=tree.ht,
        on_true=retarget_tree(tree.on_true, sighash_good, sighash_bad, verify_fn, sign_fn, empty_sig),
        on_false=retarget_tree(tree.on_false, sighash_good, sighash_bad, verify_fn, sign_fn, empty_sig),
    )


def enumerate_small_sodt_trees(max_depth: int = 2) -> list[ScriptTree]:
    """Exhaustively enumerate all Boolean-valued SODT shapes up to `max_depth`."""
    if max_depth == 0:
        return [Halt(False), Halt(True)]
    smaller = enumerate_small_sodt_trees(max_depth - 1)
    trees: list[ScriptTree] = [Halt(False), Halt(True)]
    for t in smaller:
        for f in smaller:
            for sig_state in ("valid", "empty"):
                trees.append(
                    CheckSig(
                        pk="PK_PUB",
                        sig=sig_state,
                        sc=f"SC_D{max_depth}",
                        ht="ALL",
                        on_true=t,
                        on_false=f,
                    )
                )
    return trees


def run_sodt_obstruction_audit() -> dict:
    tx_honest = SpendTx(prev="U0:0", meta=1, out="split(carol=1075,bob=550)", out_value=1625)
    tx_theft = SpendTx(prev="U0:0", meta=1, out="steal(mallory=1625)", out_value=1625)
    tx_carol_steal = SpendTx(prev="U0:0", meta=1, out="steal(carol=1625,bob=0)", out_value=1625)
    tx_shave = SpendTx(prev="U0:0", meta=1, out="split(carol=1074,bob=550)", out_value=1624)
    tx_replay = SpendTx(prev="U1:0", meta=1, out="split(carol=1075,bob=550)", out_value=1625)

    sh_honest = lambda sc, ht: toy_sighash(tx_honest, sc, ht)
    sh_theft = lambda sc, ht: toy_sighash(tx_theft, sc, ht)
    sh_carol_steal = lambda sc, ht: toy_sighash(tx_carol_steal, sc, ht)
    sh_shave = lambda sc, ht: toy_sighash(tx_shave, sc, ht)
    sh_replay = lambda sc, ht: toy_sighash(tx_replay, sc, ht)

    cases: list[dict] = []

    # Case 1: Output-blind hashlock (no CHECKSIG)
    t_hash = Halt(True)
    cases.append({
        "case": "output_blind_hashlock",
        "honest_accept": eval_tree(t_hash, sh_honest, toy_verify),
        "same_witness_theft_accept": eval_tree(t_hash, sh_theft, toy_verify),
        "obstruction": "SODT Theorem 6: zero-work same-witness theft",
    })

    # Case 2: JB-FAD03A SIGHASH_ACP|NONE (0x82)
    sig_none = toy_sign("PK_PUB", sh_honest("SC0", "NONE_ACP"))
    t_none = CheckSig("PK_PUB", sig_none, "SC0", "NONE_ACP", Halt(True), Halt(False))
    cases.append({
        "case": "output_blind_sighash_none_0x82",
        "honest_accept": eval_tree(t_none, sh_honest, toy_verify),
        "same_witness_theft_accept": eval_tree(t_none, sh_theft, toy_verify),
        "obstruction": "SODT Theorem 6: SIGHASH_NONE|ACP ignores tx.out (JB-FAD03A)",
    })

    # Case 3: JB-FAD01/05 SIGHASH_SINGLE constant-one collapse
    sig_c1 = toy_sign("PK_PUB", sh_honest("SC0", "SINGLE_OUT_OF_RANGE"))
    t_c1 = CheckSig("PK_PUB", sig_c1, "SC0", "SINGLE_OUT_OF_RANGE", Halt(True), Halt(False))
    cases.append({
        "case": "output_blind_single_constant_one",
        "honest_accept": eval_tree(t_c1, sh_honest, toy_verify),
        "same_witness_theft_accept": eval_tree(t_c1, sh_theft, toy_verify),
        "obstruction": "SODT Theorem 6: constant-one 0^63||1 ignores tx.out (Jurassic Fact 4 / R3)",
    })

    # Case 4: Stock BIP342 unknown key type (Spiral Signet C1/K3 on unmodified Core)
    t_unk = CheckSig(
        "UNKNOWN_TXCOMMIT_STOCK",
        sh_honest("SC0", "ALL"),
        "SC0",
        "UNKNOWN_KEYTYPE_STOCK",
        Halt(True),
        Halt(False),
    )
    cases.append({
        "case": "output_blind_unknown_keytype_stock",
        "honest_accept": eval_tree(t_unk, sh_honest, toy_verify),
        "same_witness_theft_accept": eval_tree(t_unk, sh_theft, toy_verify),
        "obstruction": "SODT Theorem 6: stock BIP342 accepts nonempty unknown-key sigs without digest check",
    })

    # Case 5: Adaptive unconstrained public-key tree (with OP_NOT / OP_IF branching)
    sig_all_a = toy_sign("PK_PUB_A", sh_honest("SC_A", "ALL"))
    t_adapt = CheckSig(
        "PK_PUB_A",
        sig_all_a,
        "SC_A",
        "ALL",
        # Second branch requires a FALSE check (modeling OP_CHECKSIG OP_NOT)
        CheckSig("PK_PUB_B", "", "SC_B", "ALL", Halt(False), Halt(True)),
        Halt(False),
    )
    t_adapt_retargeted = retarget_tree(t_adapt, sh_honest, sh_theft, toy_verify, toy_sign)
    cases.append({
        "case": "public_unconstrained_adaptive_branch",
        "honest_accept": eval_tree(t_adapt, sh_honest, toy_verify),
        "same_witness_theft_accept": eval_tree(t_adapt, sh_theft, toy_verify),
        "retargeted_theft_accept": eval_tree(t_adapt_retargeted, sh_theft, toy_verify),
        "obstruction": "SODT Theorem 7: deterministic O(m) retargeting breaks binding",
    })

    # Case 6: Unforgeable NUMS keyless check (no one holds signing oracle)
    t_nums = CheckSig("PK_NUMS", "ANY_GUESS", "SC0", "ALL", Halt(True), Halt(False))
    cases.append({
        "case": "unforgeable_nums_keyless",
        "honest_accept": eval_tree(t_nums, sh_honest, lambda pk, d, s: False),
        "theft_accept": eval_tree(t_nums, sh_theft, lambda pk, d, s: False),
        "obstruction": "SODT Theorem 8: unforgeable keyless gate breaks completeness",
    })

    # Case 7: Single-party key delegation (<oracle_gate> <pk_carol> CHECKSIG) on split payout
    sig_carol = toy_sign("PK_CAROL", sh_honest("SC0", "ALL"))
    t_carol = CheckSig("PK_CAROL", sig_carol, "SC0", "ALL", Halt(True), Halt(False))
    t_carol_defects = retarget_tree(t_carol, sh_honest, sh_carol_steal, toy_verify, toy_sign)
    cases.append({
        "case": "single_party_key_delegation_on_split",
        "honest_accept": eval_tree(t_carol, sh_honest, toy_verify),
        "third_party_mallory_same_witness_accept": eval_tree(t_carol, sh_theft, toy_verify),
        "carol_defects_stealing_bob_accept": eval_tree(t_carol_defects, sh_carol_steal, toy_verify),
        "obstruction": "SODT Theorem 8b: recipient key cannot enforce split payout or keyless change",
    })

    # Case 8: Reference soft-fork TXCOMMIT + sound proof verifier (non-SODT)
    def txcommit_verify(tx: SpendTx, claimed_out: str, claimed_val: int, witness_digest: str) -> bool:
        proof_ok = (claimed_out == "split(carol=1075,bob=550)" and claimed_val == 1625)
        actual_d = toy_sighash(tx, "LEAF_V0", "ALL")
        return proof_ok and (witness_digest == actual_d)

    honest_d = sh_honest("LEAF_V0", "ALL")
    cases.append({
        "case": "reference_softfork_txcommit_plus_proof",
        "honest_accept": txcommit_verify(tx_honest, tx_honest.out, tx_honest.out_value, honest_d),
        "theft_stale_witness_accept": txcommit_verify(tx_theft, tx_honest.out, tx_honest.out_value, honest_d),
        "theft_fresh_digest_accept": txcommit_verify(tx_theft, tx_theft.out, tx_theft.out_value, sh_theft("LEAF_V0", "ALL")),
        "shave_1sat_fresh_digest_accept": txcommit_verify(tx_shave, tx_shave.out, tx_shave.out_value, sh_shave("LEAF_V0", "ALL")),
        "outpoint_replay_stale_witness_accept": txcommit_verify(tx_replay, tx_honest.out, tx_honest.out_value, honest_d),
        "obstruction": "NONE (requires TXCOMMIT + OP_CAT + P2MR soft fork)",
    })

    # Exhaustive check of Theorem 7 across all depth<=2 SODT shapes
    def instantiate_tree(raw: ScriptTree) -> ScriptTree:
        if isinstance(raw, Halt):
            return raw
        sig = toy_sign(raw.pk, sh_honest(raw.sc, raw.ht)) if raw.sig == "valid" else ""
        return CheckSig(
            pk=raw.pk,
            sig=sig,
            sc=raw.sc,
            ht=raw.ht,
            on_true=instantiate_tree(raw.on_true),
            on_false=instantiate_tree(raw.on_false),
        )

    raw_trees = enumerate_small_sodt_trees(max_depth=2)
    exhaustive_checked = 0
    exhaustive_mismatches = 0
    for rt in raw_trees:
        inst = instantiate_tree(rt)
        ret = retarget_tree(inst, sh_honest, sh_theft, toy_verify, toy_sign)
        if eval_tree(ret, sh_theft, toy_verify) != eval_tree(inst, sh_honest, toy_verify):
            exhaustive_mismatches += 1
        exhaustive_checked += 1

    return {
        "cases": cases,
        "exhaustive_depth2_sodt_retarget_checked": exhaustive_checked,
        "exhaustive_depth2_sodt_retarget_mismatches": exhaustive_mismatches,
    }


# ============================================================================
# 2. Binohash Grinding Audit & Bare-Legacy Budget Frontier
# ============================================================================

def two_round_binohash_work(w_bits: int, f_flags: int) -> dict:
    """Exact rational expected work for 2-round chosen-transcript vs pinned-target Binohash.

    Per-round space M = 2^w_bits, passing count c = 1.
    - Honest chooses J1 then J2 independently: W_honest = 2 * M / c = 2 * 2^w_bits.
    - Attacker reusing sound proof pi is pinned to (J1, J2), with F uncheckable
      sighash flags per round: single-round hit prob p_att = min(1, F * c / M),
      two-round simultaneous hit prob p_att^2, expected work W_att = 1 / p_att^2.
    """
    if w_bits < 1 or f_flags < 1:
        raise ValueError("w_bits >= 1 and f_flags >= 1 required")
    M = 1 << w_bits
    c = 1
    w_honest = Fraction(2 * M, c)
    p_att_round = min(Fraction(1, 1), Fraction(f_flags * c, M))
    w_attacker = Fraction(1, 1) / (p_att_round * p_att_round)
    ratio = w_attacker / w_honest
    breaks_symmetry = (2 * f_flags * f_flags * c) < M
    return {
        "w_bits_per_round": w_bits,
        "f_sighash_flags": f_flags,
        "M": M,
        "w_honest_exact": str(w_honest),
        "w_attacker_exact": str(w_attacker),
        "w_honest_log2": round(math.log2(float(w_honest)), 3),
        "w_attacker_log2": round(math.log2(float(w_attacker)), 3),
        "attacker_to_honest_ratio_log2": round(math.log2(float(ratio)), 3),
        "breaks_symmetry_attacker_harder": breaks_symmetry,
        "threshold_2_F2_c": 2 * f_flags * f_flags * c,
    }


def exhaustive_finite_two_round_simulation(M: int = 64, f_flags: int = 2) -> dict:
    """Exhaustive finite-universe verification of Regime B2 (no Monte Carlo noise).

    Universe of (nonce_1, nonce_2) in {0..M-1} x {0..M-1}.
    Each round has exactly 1 accepting hash slot out of M for honest choice (J1 or J2),
    and `f_flags` effective accepting slots out of M for a pinned attacker testing F flags.
    """
    if not (1 <= f_flags <= M):
        raise ValueError("1 <= f_flags <= M required")
    honest_r1_hits = sum(1 for x in range(M) if x == 0)
    honest_r2_hits = sum(1 for y in range(M) if y == 0)
    # Exact independent geometric expectations: M / hits
    w_honest = Fraction(M, honest_r1_hits) + Fraction(M, honest_r2_hits)

    # Pinned attacker enumerates pairs (x, y) in M x M; hits iff x < f_flags and y < f_flags
    pinned_hits = sum(1 for x in range(M) for y in range(M) if x < f_flags and y < f_flags)
    w_attacker = Fraction(M * M, pinned_hits)
    ratio = w_attacker / w_honest
    return {
        "M": M,
        "f_flags": f_flags,
        "pinned_joint_hits": pinned_hits,
        "total_joint_pairs": M * M,
        "w_honest_exact": str(w_honest),
        "w_attacker_exact": str(w_attacker),
        "ratio_exact": str(ratio),
        "strict_asymmetry": w_attacker > w_honest,
    }


def legacy_binohash_budget_row(
    n: int,
    t: int,
    rounds: int,
    pool_mode: str,
    with_hors: bool = False,
) -> dict:
    """Exact bare-legacy scriptPubKey byte and counted-opcode model (MAX=10,000 B / 201 ops).

    Models BOTH:
      - `fixed_key_single`: 73-byte push per embedded SIGHASH_SINGLE constant-one signature
        (matches JB-FAD04/05 layouts),
      - `recovered_dummy_9b`: theoretical minimum 10-byte push per 9-byte DER(r=x_i, s=1)
        dummy signature with witness-supplied recovered pubkeys.

    Counted opcodes include Bitcoin Core's OP_CHECKMULTISIG key-count charge (`t + 1` keys).
    """
    if pool_mode not in ("fixed_key_single", "recovered_dummy_9b"):
        raise ValueError(f"unknown pool_mode: {pool_mode}")
    if not (1 <= t <= min(n, 19)):
        raise ValueError("1 <= t <= min(n, 19) required by MAX_PUBKEYS_PER_MULTISIG=20")

    # 4-mode ECDSA size pinning (matches jb_fad03_pinning / jb_fad05.pin_prefix):
    # 4 * (OP_SIZE <59> OP_LESSTHANOREQUAL OP_VERIFY <pk> OP_CHECKSIGVERIFY) = 16 ops
    pin_ops = 4 * 4
    pin_bytes = 4 * (1 + 2 + 1 + 1 + 34 + 1)  # 160 B

    sig_push_bytes = 73 if pool_mode == "fixed_key_single" else 10

    # Exact Core-counted per-round opcodes matching scripts/jb_fad05_params.py:
    # - Round head: ROLL, SIZE, LESSTHANOREQUAL, VERIFY, TOALTSTACK = 5 ops
    # - Canonical selection loop (i = 0..t-1):
    #     i = 0: PICK, DUP, WITHIN, VERIFY, ROLL, TOALTSTACK = 6 ops
    #     i > 0: PICK, DUP, PICK (d_{i-1} <= d_i), WITHIN, VERIFY, ROLL, TOALTSTACK = 7 ops
    #     Sum = 7*t - 1 ops
    # - HORS opening (when enabled): +6 ops per selection (PICK, ADD, ROLL, ROLL, HASH160, EQUALVERIFY)
    # - Witness-recovered pubkey positioning (recovered_dummy_9b): +t ops (ROLL each recovered pk above sigs)
    # - Tail: (t + 1) * FROMALTSTACK + CHECKMULTISIG (1 op + (t + 1) key charge) = 2*t + 3 ops
    # Total plain fixed-key round = 5 + (7*t - 1) + (2*t + 3) = 9*t + 7 ops
    # Matches JB-FAD05 measured: 120C8x1 plain = 16 + 79 = 95 ops; 10C5x2 HORS = 16 + 2 + 2*(52+30) = 182 ops!
    hors_ops = 6 * t if with_hors else 0
    recovered_pk_ops = t if pool_mode == "recovered_dummy_9b" else 0
    round_ops = (9 * t + 7) + hors_ops + recovered_pk_ops
    sep_ops = 2 * (rounds - 1)  # OP_VERIFY OP_CODESEPARATOR between rounds

    bytes_per_sel = 23 if with_hors else 12
    pool_bytes = n * sig_push_bytes + (n * 21 if with_hors else 0)
    pubkey_bytes = (t + 1) * 34 if pool_mode == "fixed_key_single" else 34 + 2 * t
    round_bytes = pool_bytes + t * bytes_per_sel + pubkey_bytes + 24

    total_ops = pin_ops + sep_ops + rounds * round_ops
    total_bytes = pin_bytes + sep_ops + rounds * round_bytes

    comb = math.comb(n, t)
    raw_bits = rounds * math.log2(comb)
    # Uncheckable sighash flags F=240 per round reduce effective second-preimage bits by rounds*log2(240)
    eff_bits_f240 = max(0.0, raw_bits - rounds * math.log2(240))

    fits_bytes = total_bytes <= 10_000
    fits_ops = total_ops <= 201
    return {
        "shape": f"{n}C{t}x{rounds}",
        "pool_mode": pool_mode,
        "with_hors": with_hors,
        "extractor_bytes": total_bytes,
        "extractor_ops": total_ops,
        "remaining_bytes": max(0, 10_000 - total_bytes),
        "remaining_ops": max(0, 201 - total_ops),
        "fits_bare_legacy_bytes": fits_bytes,
        "fits_bare_legacy_ops": fits_ops,
        "fits_bare_legacy": fits_bytes and fits_ops,
        "raw_subset_bits": round(raw_bits, 2),
        "effective_bits_after_F240": round(eff_bits_f240, 2),
    }


def run_binohash_audit() -> dict:
    # Regime B1: exact equal-count symmetry check across small finite spaces
    b1_checked = 0
    b1_violations = 0
    for M in range(1, 7):
        vecs = tuple(itertools.product((False, True), repeat=M))
        for a in vecs:
            ca = sum(a)
            for b in vecs:
                cb = sum(b)
                if ca == cb:
                    b1_checked += 1
                    ea = Fraction(M, ca) if ca else None
                    eb = Fraction(M, cb) if cb else None
                    if ea != eb:
                        b1_violations += 1

    # Regime B2: analytical curves for F=1 (hypothetical checked flags) vs F=240 (legacy consensus)
    b2_curve_f1 = [two_round_binohash_work(w, 1) for w in (2, 8, 16, 24, 32, 42)]
    b2_curve_f240 = [two_round_binohash_work(w, 240) for w in (8, 12, 16, 17, 20, 24, 32, 42, 48)]
    b2_exhaustive = [
        exhaustive_finite_two_round_simulation(M=64, f_flags=1),
        exhaustive_finite_two_round_simulation(M=64, f_flags=2),
        exhaustive_finite_two_round_simulation(M=64, f_flags=4),
        exhaustive_finite_two_round_simulation(M=64, f_flags=8),  # 2*64 = 128 > 64 -> reverses!
    ]

    # Bare-legacy budget frontier
    budget_rows = [
        legacy_binohash_budget_row(10, 5, 2, "fixed_key_single", with_hors=False),
        legacy_binohash_budget_row(10, 5, 2, "fixed_key_single", with_hors=True),
        legacy_binohash_budget_row(48, 5, 2, "fixed_key_single", with_hors=True),
        legacy_binohash_budget_row(120, 8, 1, "fixed_key_single", with_hors=False),
        legacy_binohash_budget_row(120, 8, 1, "fixed_key_single", with_hors=True),
        legacy_binohash_budget_row(120, 8, 2, "fixed_key_single", with_hors=False),
        legacy_binohash_budget_row(10, 5, 2, "recovered_dummy_9b", with_hors=False),
        legacy_binohash_budget_row(48, 5, 2, "recovered_dummy_9b", with_hors=False),
        legacy_binohash_budget_row(120, 8, 2, "recovered_dummy_9b", with_hors=False),
        legacy_binohash_budget_row(256, 8, 2, "recovered_dummy_9b", with_hors=False),
        legacy_binohash_budget_row(256, 9, 2, "recovered_dummy_9b", with_hors=False),
    ]

    return {
        "regime_b1_equal_density_pairs_checked": b1_checked,
        "regime_b1_equal_density_violations": b1_violations,
        "regime_b2_breakeven_F240_bits": round(math.log2(2 * 240 * 240), 3),
        "regime_b2_curve_F1": b2_curve_f1,
        "regime_b2_curve_F240": b2_curve_f240,
        "regime_b2_exhaustive_M64": b2_exhaustive,
        "legacy_bare_budget_frontier": budget_rows,
        "spiral_circle_stark_reference_bytes": 3_104_345,
        "legacy_max_bytes": 10_000,
        "legacy_max_ops": 201,
    }


# ============================================================================
# 3. WP3/WP4 6-Class Enforcement Model Matrix Audit
# ============================================================================

def evaluate_enforcement_models() -> list[dict]:
    """Evaluate finite toy instances of all 6 WP4 enforcement classes against all 7 WP3 properties."""
    # Common finite contract:
    #   old_state = S0, valid choices = {(S1, carol, 1075, bob, 550), (S2, alice, 1075, bob, 550)}
    #   disallowed = (S_bad, mallory, 1625, bob, 0)
    models = [
        {
            "enforcement_class": "stock_consensus_keyless_single_round_binohash",
            "representative": "JB-PQVM-04 keyless_binohash_symmetry.py (unmodified Core 31.1)",
            "completeness": True,
            "soundness_tx_binding": False,  # Mallory passes with identical work
            "post_funding_output_selection": True,
            "value_conservation_exact_payout": False,  # 1-sat shave passes
            "replay_resistance": False,  # public witness reusable with fresh grind
            "state_continuity": False,
            "no_discretionary_setup_auth": True,
            "requires_soft_fork": False,
            "blocking_failure": "Grinding symmetry (W_attacker == W_honest); no output-binding predicate.",
        },
        {
            "enforcement_class": "miner_local_inclusion_policy",
            "representative": "Minority opt-in miner enforcing local TXCOMMIT/referee filter (h_optin <= h_stock)",
            "completeness": True,
            "soundness_tx_binding": False,  # Remaining stock miners accept theft block (Signet C1)
            "post_funding_output_selection": True,
            "value_conservation_exact_payout": False,
            "replay_resistance": False,
            "state_continuity": False,
            "no_discretionary_setup_auth": True,
            "requires_soft_fork": False,
            "blocking_failure": "Theorem 15b: minority miner policy cannot reject stock-consensus-valid thefts.",
        },
        {
            "enforcement_class": "external_proof_verification",
            "representative": "JB-FAD04/05 Python referee; UTXORef testnet4 route & cadence referees",
            "completeness": True,
            "soundness_tx_binding": False,  # Referee rejects CE1/CE2, but Bitcoin Core accepts on-chain
            "post_funding_output_selection": True,
            "value_conservation_exact_payout": False,
            "replay_resistance": False,
            "state_continuity": False,
            "no_discretionary_setup_auth": False,  # JB-FAD05 uses HORS key K (CE1)
            "requires_soft_fork": False,
            "blocking_failure": "Theorem 2: off-chain proof validity does not constrain on-chain spending.",
        },
        {
            "enforcement_class": "optimistic_dispute_enforcement",
            "representative": "BitVM / JB-PQVM-03/04 presigned CSV(delta) dispute graph",
            "completeness": True,
            "soundness_tx_binding": True,  # Conditional on presigned graph + honest challenger in delta
            "post_funding_output_selection": False,  # Outputs/graph fixed by presigning before funding
            "value_conservation_exact_payout": True,  # Presigned tx amounts
            "replay_resistance": True,  # Presigned to specific funding outpoint
            "state_continuity": False,  # Finite pre-enumerated graph, not dynamic post-funding state
            "no_discretionary_setup_auth": False,  # Requires setup-key deletion / 1-of-N honest setup
            "requires_soft_fork": False,
            "blocking_failure": "Depends on presigned custody graph, setup-secret deletion, and challenger liveness.",
        },
        {
            "enforcement_class": "secret_dependent_authorization",
            "representative": "Spiral Arm A adaptor DLC; JB-FAD05 HORS key K; Jurassic Prim 4; single-party CHECKSIG",
            "completeness": True,
            "soundness_tx_binding": False,  # Fails against compromised key holder / unilateral defection
            "post_funding_output_selection": False,  # Arm A pre-signs CETs; Prim 4 needs interactive signers
            "value_conservation_exact_payout": False,  # Compromised key holder can redirect/shave
            "replay_resistance": True,
            "state_continuity": False,
            "no_discretionary_setup_auth": False,
            "requires_soft_fork": False,
            "blocking_failure": "Theorem 7 / 8b: secret-key holder possesses unilateral discretionary bypass.",
        },
        {
            "enforcement_class": "proposed_consensus_extension",
            "representative": "Spiral Signet Arm B/C, SHZ-K1/K2, 72-stage Circle-STARK (TXCOMMIT + OP_CAT + P2MR [+ CSFS])",
            "completeness": True,
            "soundness_tx_binding": True,  # Conditional on SHA256 binding, verifier soundness, >50% soft fork
            "post_funding_output_selection": True,
            "value_conservation_exact_payout": True,
            "replay_resistance": True,
            "state_continuity": True,  # Demonstrated over 72 linked transitions
            "no_discretionary_setup_auth": True,  # Zero reserve setup keys
            "requires_soft_fork": True,
            "blocking_failure": "Requires soft-fork activation (>50% enforcing hashrate + upgraded nodes); stock nodes fork on C1.",
        },
    ]
    return models


# ============================================================================
# 4. State-Linked Multi-Stage Chain Model (72-Stage Circle-STARK Profile)
# ============================================================================

def run_state_linked_chain_audit(stages: int = 72, start_value: int = 10_000_000, fee: int = 10_000) -> dict:
    """Finite deterministic model of Spiral's 72-stage state-linked verifier."""
    def step_fn(stage_idx: int, old_state: str) -> str:
        return hashlib.sha256(f"STAGE:{stage_idx}|OLD:{old_state}".encode("ascii")).hexdigest()[:16]

    def root_spk(stage_idx: int, state: str) -> str:
        return hashlib.sha256(f"P2MR|L{stage_idx}|D({state})".encode("ascii")).hexdigest()[:16]

    # Build honest chain
    states = ["0" * 16]
    values = [start_value]
    for i in range(stages):
        states.append(step_fn(i, states[-1]))
        values.append(values[-1] - fee)

    def check_stage_bound(
        stage_idx: int,
        actual_old_spk: str,
        actual_old_val: int,
        actual_new_spk: str,
        actual_new_val: int,
        witness_old_state: str,
    ) -> bool:
        # 1. Authenticate old state via sha_scriptpubkeys (TXCOMMIT)
        if root_spk(stage_idx, witness_old_state) != actual_old_spk:
            return False
        # 2. Compute new state via verifier stage
        computed_new = step_fn(stage_idx, witness_old_state)
        # 3. Authenticate successor output & value via sha_outputs (TXCOMMIT)
        if root_spk(stage_idx + 1, computed_new) != actual_new_spk:
            return False
        if actual_new_val + fee != actual_old_val:
            return False
        return True

    def check_stage_unbound(
        stage_idx: int,
        actual_old_spk: str,
        actual_old_val: int,
        actual_new_spk: str,
        actual_new_val: int,
        witness_old_state: str,
        witness_claimed_new: str,
    ) -> bool:
        # Verifier checks local proof validity ONLY (no sha_scriptpubkeys / sha_outputs binding)
        return step_fn(stage_idx, witness_old_state) == witness_claimed_new

    honest_all_bound = all(
        check_stage_bound(
            i,
            root_spk(i, states[i]),
            values[i],
            root_spk(i + 1, states[i + 1]),
            values[i + 1],
            states[i],
        )
        for i in range(stages)
    )

    # Adversarial controls at stage 35
    mid = stages // 2
    fake_old = "deadbeef00000000"
    fake_new = step_fn(mid, fake_old)
    ctrl_wrong_old_bound = check_stage_bound(
        mid,
        root_spk(mid, states[mid]),
        values[mid],
        root_spk(mid + 1, fake_new),
        values[mid + 1],
        fake_old,
    )
    ctrl_wrong_old_unbound = check_stage_unbound(
        mid,
        root_spk(mid, states[mid]),
        values[mid],
        root_spk(mid + 1, fake_new),
        values[mid + 1],
        fake_old,
        fake_new,
    )
    ctrl_wrong_succ_bound = check_stage_bound(
        mid,
        root_spk(mid, states[mid]),
        values[mid],
        "mallory_p2tr_spk",
        values[mid + 1],
        states[mid],
    )
    ctrl_wrong_succ_unbound = check_stage_unbound(
        mid,
        root_spk(mid, states[mid]),
        values[mid],
        "mallory_p2tr_spk",
        values[mid + 1],
        states[mid],
        states[mid + 1],
    )
    ctrl_shave_1sat_bound = check_stage_bound(
        mid,
        root_spk(mid, states[mid]),
        values[mid],
        root_spk(mid + 1, states[mid + 1]),
        values[mid + 1] - 1,
        states[mid],
    )

    return {
        "stages": stages,
        "start_value_sats": start_value,
        "fee_per_stage_sats": fee,
        "terminal_value_sats": values[-1],
        "cumulative_fee_conservation_exact": values[-1] + stages * fee == start_value,
        "honest_72_stage_bound_accept": honest_all_bound,
        "controls": {
            "wrong_old_state_bound_rejects": not ctrl_wrong_old_bound,
            "wrong_old_state_unbound_accepts": ctrl_wrong_old_unbound,
            "wrong_successor_bound_rejects": not ctrl_wrong_succ_bound,
            "wrong_successor_unbound_accepts": ctrl_wrong_succ_unbound,
            "shave_1sat_bound_rejects": not ctrl_shave_1sat_bound,
        },
    }


def build_report() -> dict:
    return {
        "schema": "jb-klvm-01-finite-models-v1",
        "scope": "synthetic finite noncryptographic models; real funds and production deployment out of scope",
        "sodt_obstruction_audit": run_sodt_obstruction_audit(),
        "binohash_audit": run_binohash_audit(),
        "enforcement_matrix_audit": evaluate_enforcement_models(),
        "state_linked_chain_audit": run_state_linked_chain_audit(),
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run JB-KLVM-01 synthetic finite models.")
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON output path.")
    args = parser.parse_args()

    rep = build_report()
    rendered = json.dumps(rep, indent=2, sort_keys=False) + "\n"
    if args.output is not None:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
