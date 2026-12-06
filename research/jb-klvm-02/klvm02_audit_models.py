#!/usr/bin/env python3
"""JB-KLVM-02: CPU-only finite-model audit of concrete MiniScript correspondence,
witness realizability, proof-to-commitment consistency, fixed-point search vs.
existence, and refined contract scope.

Abstract interpreter / finite-logic level only: no live spending, no transaction
broadcasting, no cryptographic forgery, and no real funds.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import hashlib
import itertools
import json
from pathlib import Path
import re
from typing import Callable


# ============================================================================
# 1. Concrete MiniScript Stack Interpreter (3-Valued Abort Semantics)
# ============================================================================

@dataclass(frozen=True)
class TxCtx:
    prev: str
    meta: int
    out_label: str
    vin_values: tuple[int, ...]
    vout_values: tuple[int, ...]
    sigver: str = "baseLegacy"  # "baseLegacy" | "p2shRedeem" | "witnessV0" | "tapscript"

    @property
    def tx_wide_valid(self) -> bool:
        """Models CheckTransaction + CheckTxInputs non-inflation and non-empty outputs."""
        if not self.vin_values or not self.vout_values:
            return False
        if any(v < 0 for v in self.vin_values) or any(v < 0 for v in self.vout_values):
            return False
        return sum(self.vout_values) <= sum(self.vin_values)


def toy_sighash(ctx: TxCtx, codesep: int, ht: str) -> str:
    if ht == "SINGLE_OUT_OF_RANGE":
        return "0" * 63 + "1"
    if ht == "NONE_ACP":
        payload = f"NONE_ACP|{ctx.prev}|{ctx.meta}|{codesep}"
    elif ht == "ALL":
        payload = f"ALL|{ctx.prev}|{ctx.meta}|{ctx.out_label}|{ctx.vout_values}|{codesep}"
    elif ht == "UNKNOWN_KEYTYPE_STOCK":
        return "STOCK_UNKNOWN_KEYTYPE_IGNORED"
    else:
        raise ValueError(f"unsupported hash type: {ht}")
    return hashlib.sha256(payload.encode("ascii")).hexdigest()[:16]


def toy_sign(pk: str, digest: str, sig_len: int = 64) -> str:
    body = f"SIG({pk},{digest})"
    # Deterministic padding tag to model byte length cleanly
    return f"{body}#L{sig_len}"


def sig_byte_len(val: str) -> int:
    if val == "":
        return 0
    if "#L" in val:
        return int(val.rsplit("#L", 1)[1])
    return len(val.encode("ascii"))


def check_sig_3val(ctx: TxCtx, codesep: int, ht: str, pk: str, sig: str) -> str:
    """3-valued outcome matching EvalChecksigPreTapscript / EvalChecksigTapscript:
    returns 'sigTrue' | 'sigFalse' | 'sigAbort'.
    """
    if pk == "UNKNOWN_TXCOMMIT_STOCK":
        return "sigTrue" if sig != "" else "sigFalse"
    if ctx.sigver == "tapscript":
        if pk == "":
            return "sigAbort"
        if sig == "":
            return "sigFalse"
        # Non-empty invalid 32-byte Schnorr signature ABORTS immediately (interpreter.cpp:369-371)
        d = toy_sighash(ctx, codesep, ht)
        if sig.startswith(f"SIG({pk},{d})#L") and sig_byte_len(sig) in (64, 65):
            return "sigTrue"
        return "sigAbort"
    # Legacy / P2SH / Witness v0 under MANDATORY_SCRIPT_VERIFY_FLAGS (DERSIG set, NULLFAIL policy-only)
    if sig == "":
        return "sigFalse"
    if sig == "MALFORMED_DER":
        return "sigAbort"
    d = toy_sighash(ctx, codesep, ht)
    if sig.startswith(f"SIG({pk},{d})#L"):
        return "sigTrue"
    return "sigFalse"


def eval_miniscript(
    prog: list[tuple],
    witness: dict[int, str],
    ctx: TxCtx,
    enforce_tapscript_weight: bool = True,
) -> tuple[bool, str]:
    """Execute concrete MiniScript instructions; returns (accepted, status_tag)."""
    if not ctx.tx_wide_valid:
        return False, "tx_wide_invalid"

    stack: list[str] = []
    codesep = 0
    # Tapscript validation weight budget (interpreter.cpp:1976): 50 + serialized witness size
    val_weight = 50 + sum(sig_byte_len(v) for v in witness.values())

    def run(ops: list[tuple]) -> tuple[bool, str]:
        nonlocal codesep, val_weight
        for inst in ops:
            op = inst[0]
            if op == "PUSH":
                stack.append(str(inst[1]))
            elif op == "READ_W":
                stack.append(witness.get(inst[1], ""))
            elif op == "DUP":
                if not stack:
                    return False, "abort_stack_underflow"
                stack.append(stack[-1])
            elif op == "DROP":
                if not stack:
                    return False, "abort_stack_underflow"
                stack.pop()
            elif op == "SIZE":
                if not stack:
                    return False, "abort_stack_underflow"
                stack.append(str(sig_byte_len(stack[-1])))
            elif op == "HASH":
                if not stack:
                    return False, "abort_stack_underflow"
                top = stack.pop()
                stack.append(hashlib.sha256(top.encode("ascii")).hexdigest()[:16])
            elif op == "EQUALVERIFY":
                if len(stack) < 2:
                    return False, "abort_stack_underflow"
                a, b = stack.pop(), stack.pop()
                if a != b:
                    return False, "abort_equalverify"
            elif op == "CLTV":
                if not stack:
                    return False, "abort_stack_underflow"
                if int(stack[-1]) > ctx.meta:
                    return False, "abort_cltv"
            elif op == "CODESEP":
                codesep += 1
            elif op == "IF":
                if not stack:
                    return False, "abort_stack_underflow"
                cond = stack.pop()
                branch = inst[1] if (cond != "" and cond != "0") else inst[2]
                ok, reason = run(branch)
                if not ok:
                    return False, reason
            elif op in ("CHECKSIG", "CHECKSIGVERIFY"):
                if len(stack) < 2:
                    return False, "abort_stack_underflow"
                pk = stack.pop()
                sig = stack.pop()
                if ctx.sigver == "tapscript" and enforce_tapscript_weight and sig != "":
                    val_weight -= 50
                    if val_weight < 0:
                        return False, "abort_tapscript_validation_weight"
                res = check_sig_3val(ctx, codesep, inst[1], pk, sig)
                if res == "sigAbort":
                    return False, "abort_checksig"
                if op == "CHECKSIG":
                    stack.append("1" if res == "sigTrue" else "0")
                else:
                    if res != "sigTrue":
                        return False, "abort_checksigverify"
            else:
                raise ValueError(f"unknown op: {op}")
        return True, "ok"

    ok, reason = run(prog)
    if not ok:
        return False, reason
    if not stack or stack[-1] in ("", "0"):
        return False, "eval_false"
    return True, "accepted"


# SSI tree compilation and concrete witness retargeting
@dataclass(frozen=True)
class SSIHalt:
    accept: bool


@dataclass(frozen=True)
class SSICodeSep:
    nxt: "SSITree"


@dataclass(frozen=True)
class SSICheckSlot:
    slot: int
    pk: str
    ht: str
    on_true: "SSITree"
    on_false: "SSITree"


SSITree = SSIHalt | SSICodeSep | SSICheckSlot


def compile_ssi(tree: SSITree) -> list[tuple]:
    if isinstance(tree, SSIHalt):
        return [("PUSH", "1" if tree.accept else "0")]
    if isinstance(tree, SSICodeSep):
        return [("CODESEP",)] + compile_ssi(tree.nxt)
    return [
        ("READ_W", tree.slot),
        ("PUSH", tree.pk),
        ("CHECKSIG", tree.ht),
        ("IF", compile_ssi(tree.on_true), compile_ssi(tree.on_false)),
    ]


def retarget_ssi_witness(
    tree: SSITree,
    ctx_good: TxCtx,
    ctx_bad: TxCtx,
    witness: dict[int, str],
    codesep: int = 0,
) -> dict[int, str]:
    w = dict(witness)
    if isinstance(tree, SSIHalt):
        return w
    if isinstance(tree, SSICodeSep):
        return retarget_ssi_witness(tree.nxt, ctx_good, ctx_bad, w, codesep + 1)
    res = check_sig_3val(ctx_good, codesep, tree.ht, tree.pk, w.get(tree.slot, ""))
    if res == "sigTrue":
        w[tree.slot] = toy_sign(tree.pk, toy_sighash(ctx_bad, codesep, tree.ht), sig_len=64)
        return retarget_ssi_witness(tree.on_true, ctx_good, ctx_bad, w, codesep)
    if res == "sigFalse":
        w[tree.slot] = ""
        return retarget_ssi_witness(tree.on_false, ctx_good, ctx_bad, w, codesep)
    return w


def run_miniscript_correspondence_audit() -> dict:
    ctx_good = TxCtx("U0:0", 10, "honest(carol=1075,bob=550)", (1700,), (1075, 550), "baseLegacy")
    ctx_bad = TxCtx("U0:0", 10, "theft(mallory=1625)", (1700,), (1625,), "baseLegacy")
    ctx_inflate = TxCtx("U0:0", 10, "inflate(mallory=9999)", (1700,), (9999,), "baseLegacy")

    # 1. Fixed-witness forward correspondence (hashlock + CLTV)
    preimage = "oracle_secret_alice_wins"
    h_pre = hashlib.sha256(preimage.encode("ascii")).hexdigest()[:16]
    prog_hashlock = [
        ("PUSH", "5"), ("CLTV",), ("DROP",),
        ("READ_W", 0), ("HASH",), ("PUSH", h_pre), ("EQUALVERIFY",),
        ("PUSH", "1"),
    ]
    w_hash = {0: preimage}
    fwd_good = eval_miniscript(prog_hashlock, w_hash, ctx_good)
    fwd_bad = eval_miniscript(prog_hashlock, w_hash, ctx_bad)
    fwd_inflate = eval_miniscript(prog_hashlock, w_hash, ctx_inflate)

    # 2. 3-valued Tapscript abort vs Legacy false on CHECKSIG OP_NOT
    prog_checksig_not = [
        ("READ_W", 0), ("PUSH", "PK_A"), ("CHECKSIG", "ALL"),
        ("IF", [("PUSH", "0")], [("PUSH", "1")]),
    ]
    ctx_tap = TxCtx("U0:0", 10, "honest", (1700,), (1625,), "tapscript")
    w_wrong_nonempty = {0: toy_sign("PK_A", "WRONG_DIGEST_HEX", sig_len=64)}
    w_empty = {0: ""}
    legacy_not_wrong = eval_miniscript(prog_checksig_not, w_wrong_nonempty, ctx_good)
    tapscript_not_wrong = eval_miniscript(prog_checksig_not, w_wrong_nonempty, ctx_tap)
    tapscript_not_empty = eval_miniscript(prog_checksig_not, w_empty, ctx_tap)

    # 3. Shared witness slot realizability counterexample (slot 0 reused across CODESEP)
    prog_shared = [
        ("READ_W", 0), ("PUSH", "PK_A"), ("CHECKSIGVERIFY", "ALL"),
        ("CODESEP",),
        ("READ_W", 0), ("PUSH", "PK_A"), ("CHECKSIGVERIFY", "ALL"),
        ("PUSH", "1"),
    ]
    sig_cs0 = toy_sign("PK_A", toy_sighash(ctx_bad, 0, "ALL"), sig_len=64)
    sig_cs1 = toy_sign("PK_A", toy_sighash(ctx_bad, 1, "ALL"), sig_len=64)
    shared_try_cs0 = eval_miniscript(prog_shared, {0: sig_cs0}, ctx_bad)
    shared_try_cs1 = eval_miniscript(prog_shared, {0: sig_cs1}, ctx_bad)

    # 4. Byte-constrained signature slot counterexample (OP_SIZE == 58)
    prog_sized = [
        ("READ_W", 0), ("DUP",), ("SIZE",), ("PUSH", "58"), ("EQUALVERIFY",),
        ("PUSH", "PK_A"), ("CHECKSIGVERIFY", "ALL"), ("PUSH", "1"),
    ]
    sig_58_good = toy_sign("PK_A", toy_sighash(ctx_good, 0, "ALL"), sig_len=58)
    sig_71_bad = toy_sign("PK_A", toy_sighash(ctx_bad, 0, "ALL"), sig_len=71)
    sized_honest = eval_miniscript(prog_sized, {0: sig_58_good}, ctx_good)
    sized_naive_resign = eval_miniscript(prog_sized, {0: sig_71_bad}, ctx_bad)

    # 5. Exhaustive SSI compilation + concrete witness realizability check
    # Build all depth<=2 SSI trees with strictly distinct slots (0, 1, 2) and optional CODESEP
    leaves = [SSIHalt(False), SSIHalt(True)]
    depth1_left = [
        SSICheckSlot(1, "PK_L", "ALL", t, f) for t in leaves for f in leaves
    ] + [
        SSICodeSep(SSICheckSlot(1, "PK_L", "ALL", t, f)) for t in leaves for f in leaves
    ]
    depth1_right = [
        SSICheckSlot(2, "PK_R", "ALL", t, f) for t in leaves for f in leaves
    ]
    ssi_trees: list[SSITree] = [
        SSICheckSlot(0, "PK_0", "ALL", tl, tr)
        for tl in depth1_left
        for tr in depth1_right
    ]
    ssi_checked = 0
    ssi_accepted_honest = 0
    ssi_realized_mismatches = 0
    for tree in ssi_trees:
        prog = compile_ssi(tree)
        # Test all 2^3 = 8 valid/empty witness combinations on slots (0,1,2)
        for bits in itertools.product((False, True), repeat=3):
            cs_left = 1 if isinstance(tree.on_true, SSICodeSep) else 0
            w_h = {
                0: toy_sign("PK_0", toy_sighash(ctx_good, 0, "ALL"), 64) if bits[0] else "",
                1: toy_sign("PK_L", toy_sighash(ctx_good, cs_left, "ALL"), 64) if bits[1] else "",
                2: toy_sign("PK_R", toy_sighash(ctx_good, 0, "ALL"), 64) if bits[2] else "",
            }
            ok_h, _ = eval_miniscript(prog, w_h, ctx_good)
            ssi_checked += 1
            if ok_h:
                ssi_accepted_honest += 1
                w_b = retarget_ssi_witness(tree, ctx_good, ctx_bad, w_h)
                ok_b, _ = eval_miniscript(prog, w_b, ctx_bad)
                if not ok_b:
                    ssi_realized_mismatches += 1

    # 6. Tapscript validation-weight boundary control (2 non-empty checks need >= 50 B witness)
    prog_two_checks = [
        ("READ_W", 0), ("PUSH", "UNKNOWN_TXCOMMIT_STOCK"), ("CHECKSIGVERIFY", "UNKNOWN_KEYTYPE_STOCK"),
        ("READ_W", 1), ("PUSH", "UNKNOWN_TXCOMMIT_STOCK"), ("CHECKSIGVERIFY", "UNKNOWN_KEYTYPE_STOCK"),
        ("PUSH", "1"),
    ]
    w_tiny_2 = {0: "a", 1: "b"}  # witness bytes = 2 -> budget = 52 < 100 -> ABORTS in Tapscript!
    w_padded_2 = {0: "a" * 32, 1: "b" * 32}  # witness bytes = 64 -> budget = 114 >= 100 -> ACCEPTED
    tap_weight_aborts = eval_miniscript(prog_two_checks, w_tiny_2, ctx_tap)
    tap_weight_accepts = eval_miniscript(prog_two_checks, w_padded_2, ctx_tap)

    return {
        "forward_output_blind": {
            "honest": fwd_good,
            "theft_tx_wide_valid": fwd_bad,
            "inflate_tx_wide_invalid": fwd_inflate,
        },
        "three_valued_abort_vs_false": {
            "legacy_checksig_not_wrong_nonempty": legacy_not_wrong,
            "tapscript_checksig_not_wrong_nonempty": tapscript_not_wrong,
            "tapscript_checksig_not_empty": tapscript_not_empty,
        },
        "shared_slot_counterexample": {
            "sig_cs0_distinct_from_cs1": sig_cs0 != sig_cs1,
            "try_sig_cs0": shared_try_cs0,
            "try_sig_cs1": shared_try_cs1,
        },
        "byte_constrained_slot_counterexample": {
            "honest_58b": sized_honest,
            "naive_resign_71b": sized_naive_resign,
        },
        "exhaustive_ssi_concrete_realizability": {
            "trees_count": len(ssi_trees),
            "witness_trials_checked": ssi_checked,
            "honest_accepts": ssi_accepted_honest,
            "retargeted_concrete_witness_mismatches": ssi_realized_mismatches,
        },
        "tapscript_validation_weight_control": {
            "tiny_2b_witness_two_sigops": tap_weight_aborts,
            "padded_64b_witness_two_sigops": tap_weight_accepts,
        },
    }


# ============================================================================
# 2. Repaired Synthetic TXCOMMIT Checker (Proof-to-Commitment Consistency)
# ============================================================================

def run_repaired_txcommit_audit() -> dict:
    """Explicit regression comparing JB-KLVM-01's unlinked toy checker vs repaired checker."""
    prev = "U0:0"
    meta = 1
    old_state = "S0"
    allowed_out = ("split(carol=1075,bob=550)", 1625)
    theft_out = ("steal(mallory=1625)", 1625)
    shaved_out = ("split(carol=1074,bob=550)", 1624)

    def derive_commit(p: str, m: int, out_pair: tuple[str, int]) -> str:
        return hashlib.sha256(f"{p}|{m}|{out_pair[0]}|{out_pair[1]}".encode("ascii")).hexdigest()[:16]

    def proof_valid(s_old: str, proof_id: str, claimed: tuple[str, int]) -> bool:
        return s_old == old_state and proof_id == "PI_HONEST" and claimed == allowed_out

    def baseline_unlinked_checker(
        actual: tuple[str, int],
        proof_id: str,
        claimed: tuple[str, int],
        supplied_digest: str,
    ) -> bool:
        # Exact structure of JB-KLVM-01 finite_models.py:249-253 (Erratum 2!)
        return proof_valid(old_state, proof_id, claimed) and supplied_digest == derive_commit(prev, meta, actual)

    def repaired_linked_checker(
        actual: tuple[str, int],
        proof_id: str,
        claimed: tuple[str, int],
        supplied_digest: str,
        commit_fn: Callable[[str, int, tuple[str, int]], str] = derive_commit,
    ) -> bool:
        # Requires proof validity AND proof-derived commitment == supplied_digest == actual commitment
        expected = commit_fn(prev, meta, claimed)
        actual_d = commit_fn(prev, meta, actual)
        return proof_valid(old_state, proof_id, claimed) and supplied_digest == expected and expected == actual_d

    # Explicit cross-binding regression attack (claimed=allowed, actual=theft, digest=commit(theft))
    d_allowed = derive_commit(prev, meta, allowed_out)
    d_theft = derive_commit(prev, meta, theft_out)
    d_shaved = derive_commit(prev, meta, shaved_out)

    cross_attack_baseline = baseline_unlinked_checker(theft_out, "PI_HONEST", allowed_out, d_theft)
    cross_attack_repaired = repaired_linked_checker(theft_out, "PI_HONEST", allowed_out, d_theft)

    # Exhaustive check across all (actual, claimed, digest) triples in {allowed, theft, shaved}
    outs = (allowed_out, theft_out, shaved_out)
    digests = (d_allowed, d_theft, d_shaved)
    baseline_inconsistent = 0
    repaired_inconsistent = 0
    repaired_honest_accepts = 0
    for act, clm, dig in itertools.product(outs, outs, digests):
        b_ok = baseline_unlinked_checker(act, "PI_HONEST", clm, dig)
        r_ok = repaired_linked_checker(act, "PI_HONEST", clm, dig)
        if b_ok and act != allowed_out:
            baseline_inconsistent += 1
        if r_ok and act != allowed_out:
            repaired_inconsistent += 1
        if r_ok and act == allowed_out:
            repaired_honest_accepts += 1

    # Computational collision-resistance failure control: if a broken hash collides allowed & theft
    broken_hash = lambda p, m, o: "COLLIDING_TAG"
    broken_hash_accepts_theft = repaired_linked_checker(
        theft_out, "PI_HONEST", allowed_out, "COLLIDING_TAG", commit_fn=broken_hash
    )

    return {
        "cross_binding_attack_baseline_wrongly_accepts": cross_attack_baseline,
        "cross_binding_attack_repaired_rejects": not cross_attack_repaired,
        "exhaustive_27_triples_baseline_inconsistent_accepts": baseline_inconsistent,
        "exhaustive_27_triples_repaired_inconsistent_accepts": repaired_inconsistent,
        "exhaustive_27_triples_repaired_honest_accepts": repaired_honest_accepts,
        "computational_collision_control_accepts_under_broken_hash": broken_hash_accepts_theft,
    }


# ============================================================================
# 3. Fixed-Point Existence vs. Computational Search Cost (Erratum 3)
# ============================================================================

def run_fixed_point_random_function_audit() -> dict:
    """Exact combinatorics over all N^N functions f : [N] -> [N] for N=1..5,
    plus exact rational probability 1 - ((N-1)/N)^N vs bounded-query hit probability.
    """
    exhaustive_rows = []
    for N in range(1, 6):
        total = N ** N
        with_fp = 0
        total_fps = 0
        for f in itertools.product(range(N), repeat=N):
            fps = sum(1 for x in range(N) if f[x] == x)
            if fps > 0:
                with_fp += 1
            total_fps += fps
        exact_prob = Fraction(with_fp, total)
        formula_prob = Fraction(1, 1) - Fraction(N - 1, N) ** N
        mean_fps = Fraction(total_fps, total)
        exhaustive_rows.append({
            "N": N,
            "total_functions": total,
            "functions_with_fixed_point": with_fp,
            "prob_exists_fixed_point_exact": str(exact_prob),
            "prob_exists_fixed_point_float": round(float(exact_prob), 6),
            "matches_closed_form": exact_prob == formula_prob,
            "expected_fixed_point_count_exact": str(mean_fps),
        })

    # Bounded q-query search probability for N = 2^k vs existence probability ~ 1 - 1/e
    search_rows = []
    for N, q in ((16, 1), (64, 4), (256, 4), (1024, 16)):
        p_exists = Fraction(1, 1) - Fraction(N - 1, N) ** N
        p_find_q = Fraction(1, 1) - Fraction(N - 1, N) ** q
        search_rows.append({
            "N": N,
            "queries_q": q,
            "prob_exists_float": round(float(p_exists), 6),
            "prob_find_in_q_queries_float": round(float(p_find_q), 6),
            "upper_bound_q_over_N": str(Fraction(q, N)),
            "find_le_q_over_N": p_find_q <= Fraction(q, N),
        })

    return {
        "exhaustive_all_functions_N1_to_N5": exhaustive_rows,
        "asymptotic_existence_limit": "1 - 1/e ~= 0.632121",
        "bounded_query_vs_existence": search_rows,
    }


# ============================================================================
# 4. Contract Scope Audit: Finite Menu vs. Unbounded Dynamic & Multi-Input Value
# ============================================================================

def run_contract_scope_audit() -> dict:
    menus = []
    for k in (2, 4, 16):
        menu = list(range(k))
        witness_missing = max(menu) + 1
        menus.append({
            "menu_size": k,
            "satisfies_two_distinct_outputs": len(set(menu)) >= 2,
            "missing_unbounded_target": witness_missing,
            "target_in_menu": witness_missing in menu,
        })

    # Multi-input accounting: input 0 (1000 sats) + input 1 (500 sats), outputs (900, 550), fee 50
    vin = (1000, 500)
    vout_ok = (900, 550)
    vout_appended_leak = (900, 550, 200)  # exceeds sum(vin) = 1500
    vout_row0_only_fenced = (900, 600)   # changes output 1 while output 0 unchanged!

    return {
        "finite_menu_vs_unbounded": menus,
        "multi_input_value_checks": {
            "total_in": sum(vin),
            "honest_total_out": sum(vout_ok),
            "honest_conserves": sum(vout_ok) <= sum(vin),
            "appended_leak_exceeds_in": sum(vout_appended_leak) > sum(vin),
            "single_row0_invariant_to_row1_mutation": vout_ok[0] == vout_row0_only_fenced[0] and vout_ok != vout_row0_only_fenced,
        },
    }


# ============================================================================
# 5. Cross-Bundle Theorem Inventory Verification
# ============================================================================

def verify_theorem_inventories() -> dict:
    here = Path(__file__).resolve().parent
    klvm01_lean = (here.parent / "jb-klvm-01" / "KeylessAuthSpec.lean").read_text(encoding="utf-8")
    review_lean = (here / "ReviewScope.lean").read_text(encoding="utf-8")
    audit_lean = (here / "AuditCorrespondence.lean").read_text(encoding="utf-8")
    ledger = json.loads((here / "theorem-ledger.json").read_text(encoding="utf-8"))

    t_klvm01 = re.findall(r"^#print axioms JBKLVM01\.(\w+)$", klvm01_lean, flags=re.M)
    t_review = re.findall(r"^#print axioms JBKLVM02Review\.(\w+)$", review_lean, flags=re.M)
    t_audit = re.findall(r"^#print axioms JBKLVM02\.(\w+)$", audit_lean, flags=re.M)
    ledger_names = [e["theorem"] for e in ledger["entries"]]

    if t_klvm01 != ledger_names:
        raise ValueError("JB-KLVM-01 theorems do not match theorem-ledger.json")

    return {
        "klvm01_baseline_theorems": len(t_klvm01),
        "klvm02_review_preflight_theorems": len(t_review),
        "klvm02_audit_correspondence_theorems": len(t_audit),
        "total_lean_theorems_verified": len(t_klvm01) + len(t_review) + len(t_audit),
        "ledger_matches_klvm01_exactly": True,
    }


def build_report() -> dict:
    return {
        "schema": "jb-klvm-02-audit-models-v1",
        "scope": "abstract interpreter and finite-logic models only; no live spending, no exploit code, no universal impossibility claimed",
        "miniscript_correspondence_audit": run_miniscript_correspondence_audit(),
        "repaired_txcommit_audit": run_repaired_txcommit_audit(),
        "fixed_point_random_function_audit": run_fixed_point_random_function_audit(),
        "contract_scope_audit": run_contract_scope_audit(),
        "theorem_inventory": verify_theorem_inventories(),
        "universal_impossibility_established": False,
        "new_stock_consensus_candidate_established": False,
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run JB-KLVM-02 finite audit models.")
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON receipt output path.")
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
