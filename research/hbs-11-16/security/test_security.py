#!/usr/bin/env python3
"""Verification suite for HBS-12 security bounds, domain separation, SUF-CMA, and report consistency.

Tests (14 total, 0 skipped):
  1. Combinatorial capacity exactness vs scd-receipt.json.
  2. Combinatorial & failure-tail exactness vs frontier.json.
  3. Exact 293 B reachable-cardinality trade-off and 2-byte vs 3-byte counter tail bounds.
  4. Monotonicity and mathematical invariants of Game 1, Game 2, and NIST MAXDEPTH.
  5. Exact QROM squared-amplitude cross terms, modular L_max^2 scaling, MAXDEPTH c1 term,
     FORS multi-user convexity, deterministic vs hedged stateless ITSR, and XOF 128b thresholds.
  6. Security target classification across revised parameter tiers.
  7. Live domain-separation audit against real shrincs.py (ADRS types, HMAC pads,
     H_msg_sl vs H_msg_sf lengths, cross-root binding).
  8. Cross-profile same-seed chain-secret & chain-node collision catastrophe control.
  9. restricted.py unsalted sk_prf / PRF_msg_sl pad-sharing control & stateful-only length overlap.
 10. SUF-CMA counter-malleability on synthetic grinding fixture vs direct-rank rejection.
 11. Leaf-reuse forgery catastrophe control (forging a brand-new message without sk_seed).
 12. Exact deterministic byte-for-byte replay of security-receipt.json.
 13. Automated verification that every table cell in security_report.md matches security-receipt.json.
 14. Exact verification of key narrative figures, obstacle values, and receipt hash in security_report.md.

All fixtures are synthetic and public. Passing these tests verifies mathematical formulas,
exact report-to-receipt correspondence, and negative controls; finite tests NEVER grant
cryptographic security qualification.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import os
import re
import sys
import types
import unittest
from decimal import Decimal
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
SHRINCS_PATH = (
    Path(os.environ.get("HBS_REF", str(REPO_ROOT.parent / "hbs-deps" / "shrincs")))
    / "impl"
    / "shrincs.py"
)
SCD_RECEIPT_PATH = HERE.parent / "scd-receipt.json"
FRONTIER_JSON_PATH = REPO_ROOT / "research" / "hbs-05-10" / "results" / "frontier.json"
REPORT_PATH = HERE / "security_report.md"
RECEIPT_PATH = HERE / "security-receipt.json"

sys.path.insert(0, str(HERE))
import security_bounds as sb


def load_shrincs_module(name: str = "hbs12_audit_shrincs"):
    """Load upstream shrincs.py read-only without writing bytecode."""
    assert SHRINCS_PATH.exists(), f"Missing shrincs.py at {SHRINCS_PATH}"
    spec = importlib.util.spec_from_file_location(name, str(SHRINCS_PATH))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def suffix_table(radices: tuple[int, ...], total: int) -> list[list[int]]:
    rows = [[1]]
    for r in reversed(radices):
        prev = rows[-1]
        row = []
        v = 0
        for k in range(min(total + 1, len(prev) + r - 1)):
            if k < len(prev):
                v += prev[k]
            if 0 <= k - r < len(prev):
                v -= prev[k - r]
            row.append(v)
        rows.append(row)
    return rows


def unrank_word(radices: tuple[int, ...], total: int, idx: int) -> tuple[int, ...]:
    rows = suffix_table(radices, total)
    if not isinstance(idx, int) or not (0 <= idx < rows[-1][total]):
        raise ValueError("rank out of range")
    out = []
    rem = total
    for j, r in enumerate(radices):
        nxt_row = rows[-2 - j]
        for d in range(r):
            w = nxt_row[rem - d] if 0 <= rem - d < len(nxt_row) else 0
            if idx < w:
                out.append(d)
                rem -= d
                break
            idx -= w
    return tuple(out)


def rank_word(radices: tuple[int, ...], total: int, word: tuple[int, ...]) -> int:
    rows = suffix_table(radices, total)
    assert len(word) == len(radices) and sum(word) == total
    idx = 0
    rem = total
    for j, (d, r) in enumerate(zip(word, radices)):
        assert 0 <= d < r
        nxt_row = rows[-2 - j]
        for x in range(d):
            if 0 <= rem - x < len(nxt_row):
                idx += nxt_row[rem - x]
        rem -= d
    return idx


def load_direct_module(n: int, sign: int, verify: int):
    """Build an in-memory direct-rank module matching research/hbs-05-10/joint/direct.py."""
    src = SHRINCS_PATH.read_text(encoding="utf-8")
    caps = sb.balanced_caps(n, sign + verify)
    rad = tuple(c + 1 for c in caps)
    a = src.index("WOTS_C_CHAIN_COUNT            = ceildiv(")
    z = src.index("\n)", src.index("WOTS_C_CONSTANT_SUM           = ceildiv(", a)) + 2
    patched = (
        src[:a]
        + f"WOTS_C_CHAIN_COUNT = {n}\nWOTS_C_CHAINS_SIZE = {16 * n}\nWOTS_C_CONSTANT_SUM = {sign}\nRAD = {rad}"
        + src[z:]
    )
    old = ", 2**WOTS_C_CHAIN_BITS - 1, pk_seed"
    assert patched.count(old) == 2
    patched = patched.replace(old, ", RAD[i]-1, pk_seed").replace(
        "assert start <= stop < 2**WOTS_C_CHAIN_BITS",
        "assert start <= stop < max(RAD)",
    )
    mod = types.ModuleType(f"hbs12_direct_{n}")
    sys.modules[mod.__name__] = mod
    exec(compile(patched, f"<hbs12_direct_{n}>", "exec"), mod.__dict__)

    def decode(seed, msg, h, i, c):
        if c != 0:
            return None
        label = int.from_bytes(mod.H_grind(seed, mod.WotsCGrind(h, i), msg, 0), "big")
        word = unrank_word(rad, verify, label)
        assert rank_word(rad, verify, word) == label
        return [r - 1 - x for r, x in zip(rad, word)]

    mod.wots_c_map_digest = decode
    return mod, rad


class TestCombinatorialAndAvailability(unittest.TestCase):
    def test_matches_scd_receipt(self):
        scd = json.loads(SCD_RECEIPT_PATH.read_text(encoding="utf-8"))
        for row in scd["minimum_sign"]:
            n, v, target = row["n"], row["verify"], int(row["target"])
            s = sb.min_sign_for_target(n, v, target)
            self.assertEqual(s, row["min_sign"])
            cap = sb.joint_capacity(n, s, v)
            self.assertEqual(str(cap), row["attained"])
            dp_cap = sb.scd_coefficient(sb.balanced_caps(n, s + v), min(s, v))
            self.assertEqual(dp_cap, cap)
            self.assertEqual(str(sb.joint_capacity(n, s - 1, v)), row["previous"])

    def test_matches_frontier_json(self):
        fr = json.loads(FRONTIER_JSON_PATH.read_text(encoding="utf-8"))
        for row in fr["padded"]:
            b = row["width"]
            got = sb.padded_codebook(b, 128)
            self.assertEqual(got["chains"], row["chains"])
            self.assertEqual(got["sign"], row["sign"])
            self.assertEqual(got["verify"], row["verify"])
            self.assertEqual(got["count"], row["count"])
            c_bytes = row["counter"]
            scaled = sb.failure_upper_scaled_int(got["count"], 1 << 128, 8 * c_bytes, 256)
            self.assertEqual(scaled, row["failureUpperOver2pow256"])

        row_404 = next(
            r for r in fr["enumerative"] if r["mapping"] == "threshold" and r["chains"] == 20
        )
        self.assertEqual(sb.uniform_coeff(20, 92, 835), row_404["count"])

    def test_293B_tradeoff_and_counter_failure(self):
        p293 = sb.padded_codebook(10, 128)
        self.assertEqual(p293["chains"], 13)
        self.assertEqual(p293["count"], 125892664217542390325166556325003264)
        fail_2b = sb.failure_prob_exact_upper(p293["count"], 1 << 128, 16)
        self.assertFalse(fail_2b["lifetime_2pow40_ok_2pow_neg128"])
        self.assertLess(fail_2b["single_sig_fail_neg_log2"], 36.0)
        self.assertGreater(fail_2b["single_sig_fail_neg_log2"], 34.0)
        fail_3b = sb.failure_prob_exact_upper(p293["count"], 1 << 128, 24)
        self.assertTrue(fail_3b["lifetime_2pow40_ok_2pow_neg128"])
        self.assertEqual(fail_3b["single_sig_fail_neg_log2"], 8956.447)  # ROUND_FLOOR exact
        fail_direct = sb.failure_prob_exact_upper(1 << 128, 1 << 128, 0)
        self.assertEqual(fail_direct["single_sig_fail_upper"], "0")
        self.assertEqual(fail_direct["scaled_2pow256_upper"], 0)


class TestSecurityBoundsMonotonicity(unittest.TestCase):
    def test_monotonicity_across_parameters_and_budgets(self):
        profs = sb.build_existing_profiles()
        p402 = next(p for p in profs if p.name == "402B_direct_20chain")
        p338 = next(p for p in profs if p.name == "338B_direct_16chain")
        regimes = sb.build_exposure_regimes()
        s16, s256, wf, gmu, gmu_sl = regimes

        cl_budgets = [1 << e for e in (64, 80, 96, 112, 128)]
        prev_adv = Decimal(0)
        for q in cl_budgets:
            r = sb.evaluate_classical_rom(p402, gmu, q, hybrid_stateless=False)
            adv = Decimal(r["adv_modular_mu2"])
            self.assertGreaterEqual(adv, prev_adv)
            self.assertGreaterEqual(Decimal(r["adv_modular_strict"]), Decimal(r["adv_tight_strict"]))
            self.assertGreaterEqual(Decimal(r["adv_modular_mu2"]), Decimal(r["adv_tight_mu2"]))
            prev_adv = adv

        qr_budgets = [1 << e for e in (40, 48, 56, 64, 80, 96)]
        prev_q = Decimal(0)
        for q in qr_budgets:
            r = sb.evaluate_qrom(p402, gmu, q, hybrid_stateless=False)
            adv = Decimal(r["adv_modular_mu2"])
            self.assertGreaterEqual(adv, prev_q)
            self.assertGreaterEqual(Decimal(r["adv_modular_strict"]), Decimal(r["adv_tight_strict"]))
            r_cl = sb.evaluate_classical_rom(p402, gmu, q, hybrid_stateless=False)
            self.assertGreaterEqual(Decimal(r["adv_tight_mu2"]), Decimal(r_cl["adv_tight_mu2"]))
            prev_q = adv

        r_s16 = sb.evaluate_classical_rom(p402, s16, 1 << 64)
        r_wf = sb.evaluate_classical_rom(p402, wf, 1 << 64)
        r_gmu = sb.evaluate_classical_rom(p402, gmu, 1 << 64)
        self.assertLessEqual(Decimal(r_s16["adv_tight_strict"]), Decimal(r_wf["adv_tight_strict"]))
        self.assertLessEqual(Decimal(r_wf["adv_tight_strict"]), Decimal(r_gmu["adv_tight_strict"]))

        r_sf = sb.evaluate_qrom(p402, gmu_sl, 1 << 48, hybrid_stateless=False)
        r_hy = sb.evaluate_qrom(p402, gmu_sl, 1 << 48, hybrid_stateless=True)
        self.assertGreaterEqual(Decimal(r_hy["adv_tight_mu2"]), Decimal(r_sf["adv_tight_mu2"]))

        r402_m = sb.evaluate_qrom(p402, s16, 1 << 48)
        r338_m = sb.evaluate_qrom(p338, s16, 1 << 48)
        self.assertGreater(Decimal(r338_m["adv_modular_strict"]), Decimal(r402_m["adv_modular_strict"]))

        md40 = sb.evaluate_nist_maxdepth(p402, gmu, 40)
        md64 = sb.evaluate_nist_maxdepth(p402, gmu, 64)
        md96 = sb.evaluate_nist_maxdepth(p402, gmu, 96)
        self.assertGreater(
            md40["physical_sha256_d12_g18"]["tight_adaptive"]["break_gates_log2"],
            md64["physical_sha256_d12_g18"]["tight_adaptive"]["break_gates_log2"],
        )
        self.assertGreater(
            md64["physical_sha256_d12_g18"]["tight_adaptive"]["break_gates_log2"],
            md96["physical_sha256_d12_g18"]["tight_adaptive"]["break_gates_log2"],
        )

    def test_qrom_amplitude_maxdepth_c1_and_fors_invariants(self):
        """Verify [C1], [C2], [C3], [C4], [M5], [M7] mathematical invariants directly."""
        profs = sb.build_existing_profiles()
        p402 = next(p for p in profs if p.name == "402B_direct_20chain")
        p338 = next(p for p in profs if p.name == "338B_direct_16chain")
        p293 = next(p for p in profs if p.name == "293B_padded_10bit_13chain")
        p596 = next(p for p in profs if p.name == "596B_padded_4bit_32chain_ref")
        gmu = sb.build_exposure_regimes()[3]
        gmu_sl = sb.build_exposure_regimes()[4]

        # [C1] Exact squared-amplitude bound lies strictly between naive un-crossed sum
        # and Cauchy-Schwarz linearized bound (no factor-of-2 or cross terms dropped!)
        r40 = sb.evaluate_qrom(p402, gmu, 1 << 40, hybrid_stateless=False)
        adv_exact = Decimal(r40["adv_tight_mu2"])
        adv_cs_lin = Decimal(r40["adv_tight_mu2_cs_linearized"])
        t = r40["terms"]
        p4_mu2 = Decimal(2) * (
            Decimal(t["f_dm_spr_pre_p4_mu1"])
            + Decimal(t["t_sf_dm_spr_p4_mu1"])
            + Decimal(t["h_merkle_dm_spr_p4_mu1"])
            + Decimal(t["h_msg_sf_tcr_p4_mu1"])
            + Decimal(t["h_grind_rank_hit_p4_raw_mu1"])
        )
        naive_sum = p4_mu2 + Decimal(2) * (
            Decimal(t["delta_prf_sq_mu1"]) + Decimal(t["delta_r_sf_sq_mu1"]) + Decimal(t["delta_chain_tight_sq_mu1"])
        )
        self.assertGreater(adv_exact, naive_sum)
        self.assertLessEqual(adv_exact, adv_cs_lin)

        # [C2] Modular QROM scales quadratically in (L_max - 1)^2
        r402_48 = sb.evaluate_qrom(p402, gmu, 1 << 48)
        r338_48 = sb.evaluate_qrom(p338, gmu, 1 << 48)
        r293_48 = sb.evaluate_qrom(p293, gmu, 1 << 48)
        ratio_338_402 = Decimal(r338_48["terms"]["delta_chain_mod_lmax2_sq_mu1"]) / Decimal(
            r402_48["terms"]["delta_chain_mod_lmax2_sq_mu1"]
        )
        expected_ratio = Decimal((397 - 1) ** 2) / Decimal((114 - 1) ** 2)
        self.assertAlmostEqual(float(ratio_338_402), float(expected_ratio), places=5)
        self.assertLess(r293_48["effective_bits"]["modular_mu2"]["lambda_bit_mw"], 52.6)
        self.assertLess(r338_48["effective_bits"]["modular_mu2"]["lambda_bit_mw"], 54.0)
        self.assertLess(r402_48["effective_bits"]["modular_mu2"]["lambda_bit_mw"], 55.7)

        # [C3] + [M5] MAXDEPTH=2^40 includes unattenuated linear beta*sqrt(q_tot) term
        md40 = sb.evaluate_nist_maxdepth(p402, gmu, 40)
        md64 = sb.evaluate_nist_maxdepth(p402, gmu, 64)
        md96 = sb.evaluate_nist_maxdepth(p402, gmu, 96)
        # Tight adaptive at MD=2^40 drops to ~100.9 gates (NOT old 111.2!)
        self.assertAlmostEqual(md40["physical_sha256_d12_g18"]["tight_adaptive"]["break_gates_log2"], 100.908, places=2)
        # Pure single-target SHA-256 attack floor matches 118.0 / 94.0 / 82.0 exactly
        self.assertAlmostEqual(md40["physical_sha256_d12_g18"]["pure_sha256_attack_floor"]["break_gates_log2"], 118.0, places=3)
        self.assertAlmostEqual(md64["physical_sha256_d12_g18"]["pure_sha256_attack_floor"]["break_gates_log2"], 94.0, places=3)
        self.assertAlmostEqual(md96["physical_sha256_d12_g18"]["pure_sha256_attack_floor"]["break_gates_log2"], 82.0, places=3)
        # 596B short-chain (L_max=15) up-front modular beats lazy suffix reprogramming at MD=2^40
        md40_596 = sb.evaluate_nist_maxdepth(p596, gmu, 40)
        self.assertGreater(
            md40_596["physical_sha256_d12_g18"]["modular_lmax2"]["break_gates_log2"],
            md40_596["physical_sha256_d12_g18"]["tight_adaptive"]["break_gates_log2"],
        )

        # [C4] FORS convexity: eps_FORS_1(q) / q is strictly non-decreasing on q in [1, 2^40]
        qs = [1, 16, 256, 1 << 10, 1 << 20, 1 << 30, 1 << 40]
        ratios = [sb.fors_per_query_hit_upper(q) / Decimal(q) for q in qs]
        for a, b in zip(ratios, ratios[1:]):
            self.assertLessEqual(a, b)
        # Classical t_sl_fors includes +1 verifier query
        cl_h = sb.evaluate_classical_rom(p402, gmu_sl, 1 << 64, hybrid_stateless=True)
        eps_mu = Decimal(cl_h["terms"]["stateless_fors_mu_max_per_query"])
        expected_sl_fors = Decimal((1 << 64) + 1) * eps_mu
        self.assertAlmostEqual(
            float(Decimal(cl_h["terms"]["stateless_fors_term"]) / expected_sl_fors), 1.0, places=5
        )
        # Hedged stateless repeat-message ITSR obstacle becomes vacuous in QROM at q_h=2^48, Q_sl=2^40
        qr_h = sb.evaluate_qrom(p402, gmu_sl, 1 << 48, hybrid_stateless=True)
        self.assertEqual(Decimal(qr_h["reduction_obstacles"]["hedged_stateless_itsr_repeat_msg_sq"]), Decimal(1))

        # [M7] Exact XOF 128-bit unbounded-depth QROM threshold
        xof = sb.compute_strict_128b_qrom_threshold()
        self.assertEqual(xof["min_node_bytes_tight_strict_128"], 33)
        self.assertEqual(xof["min_node_bytes_tight_mu2_128"], 33)
        self.assertEqual(xof["min_node_bytes_modular_strict_128"], 35)
        self.assertEqual(xof["min_node_bytes_modular_mu2_128"], 35)

    def test_security_targets_classification(self):
        revised = sb.build_revised_candidates()
        t0 = [r for r in revised if r["tier"] == "tier0_16B_seed16_L128_baseline"]
        self.assertTrue(all(not r["meets_128b_cl_mu_strict"] for r in t0))
        self.assertTrue(all(not r["meets_96b_qrom_mu_strict"] for r in t0))
        t2 = [r for r in revised if r["tier"] == "tier2_20B_seed24_L160_cl128_mu"]
        self.assertTrue(all(r["meets_128b_cl_mu_strict"] for r in t2))
        self.assertTrue(all(not r["meets_96b_qrom_mu_strict"] for r in t2))
        t5 = [r for r in revised if r["tier"] == "tier5_32B_seed32_L256_qrom125_mu"]
        self.assertTrue(all(r["meets_96b_qrom_mu_strict"] for r in t5))
        self.assertTrue(all(not r["meets_128b_qrom_mu_strict"] for r in t5))
        self.assertTrue(all(r["qrom_global_mu_bits"]["tight_strict"] >= 124.8 for r in t5))
        # [M3] Verify wire_bytes_h10 == wire_bytes_h8 + 2*node_bytes + 1 for every revised candidate
        for r in revised:
            self.assertEqual(r["wire_bytes_h10"], r["wire_bytes_h8"] + 2 * r["node_bytes"] + 1)


class TestLiveShrincsAuditAndControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = load_shrincs_module("hbs12_live_shrincs")

    def test_adrs_and_hash_domain_separation_live(self):
        s = self.s
        sl_types = {
            s.SL_WOTS_TW_HASH,
            s.SL_WOTS_TW_PK,
            s.SL_XMSS_TREE,
            s.SL_FORS_TREE,
            s.SL_FORS_ROOTS,
            s.SL_WOTS_TW_PRF,
            s.SL_FORS_PRF,
        }
        sf_types = {
            s.SF_WOTS_C_HASH,
            s.SF_WOTS_C_PK,
            s.SF_FXMSS_TREE,
            s.SF_WOTS_C_PRF,
            s.SF_WOTS_C_GRIND,
        }
        self.assertEqual(len(sl_types), 7)
        self.assertEqual(len(sf_types), 5)
        self.assertEqual(sl_types & sf_types, set())

        seed = hashlib.shake_256(b"HBS12 SYNTHETIC DOMAIN AUDIT SEED v1").digest(48)
        sk, pk = s.shrincs_keygen(seed, bytes([s.FXMSS_SHAPE_BALANCED, 4]))
        pk_seed, sl_root, sf_root = pk[:16], pk[16:32], pk[32:48]
        ctx = b"HBS12/audit/context"
        msg = b"HBS12 synthetic message payload"

        captured_sf: list[bytes] = []
        captured_sl: list[bytes] = []
        orig_sha256 = s.sha256

        def record_into(bucket):
            def wrapped(m):
                bucket.append(bytes(m))
                return orig_sha256(m)
            return wrapped

        try:
            s.sha256 = record_into(captured_sf)
            sig_sf = s.shrincs_sign(msg, ctx, sk, 0, None)
            self.assertFalse(isinstance(sig_sf, s.Err))
            self.assertTrue(s.shrincs_verify(msg, sig_sf, ctx, pk))

            s.sha256 = record_into(captured_sl)
            sig_sl = s.shrincs_sign(msg, ctx, sk, None, None)
            self.assertFalse(isinstance(sig_sl, s.Err))
            self.assertTrue(s.shrincs_verify(msg, sig_sl, ctx, pk))
        finally:
            s.sha256 = orig_sha256

        self.assertLess(sig_sf[0], s.FXMSS_HEIGHT)
        self.assertEqual(sig_sl[0], s.FXMSS_HEIGHT)
        self.assertEqual(len(sig_sl), s.SHRINCS_SL_SIGNATURE_SIZE)
        self.assertEqual(len(sig_sf), 596)
        self.assertEqual(set(captured_sf) & set(captured_sl), set())

        sf_block0_pads = {m[16:64] for m in captured_sf if len(m) >= 64}
        sl_block0_pads = {m[16:64] for m in captured_sl if len(m) >= 64}
        self.assertIn(bytes([0xC9]) * 48, sf_block0_pads)
        self.assertIn(bytes([0xA3]) * 48, sf_block0_pads)
        self.assertIn(bytes([0x36]) * 48, sl_block0_pads)
        self.assertIn(bytes([0x5C]) * 48, sl_block0_pads)
        self.assertIn(bytes([0x00]) * 48, sf_block0_pads)
        self.assertIn(bytes([0x00]) * 48, sl_block0_pads)

        sf_tweak_types = {m[73] for m in captured_sf if m[:64] == pk_seed + bytes(48)}
        sl_tweak_types = {m[73] for m in captured_sl if m[:64] == pk_seed + bytes(48)}
        self.assertTrue(sf_tweak_types <= sf_types and len(sf_tweak_types) == 5)
        self.assertTrue(sl_tweak_types <= sl_types and len(sl_tweak_types) == 7)
        self.assertEqual(sf_tweak_types & sl_tweak_types, set())

        sf_r = sig_sf[1:17]
        sl_r = sig_sl[1:17]
        sf_hmsg_calls = [m for m in captured_sf if m[:32] == sf_r + pk_seed]
        sl_hmsg_calls = [m for m in captured_sl if m[:32] == sl_r + pk_seed]
        self.assertIn(73, {len(m) for m in sf_hmsg_calls})
        self.assertTrue(all(len(m) == 73 or len(m) >= 75 for m in sf_hmsg_calls))
        self.assertIn(68, {len(m) for m in sl_hmsg_calls})

        edge_inner_len = len(sl_r + pk_seed + sl_root + bytes([0, 0]) + sf_root + b"ab")
        self.assertEqual(edge_inner_len, 68)

        bad_pk_sl = pk_seed + bytes([sl_root[0] ^ 1]) + sl_root[1:] + sf_root
        bad_pk_sf = pk_seed + sl_root + bytes([sf_root[0] ^ 1]) + sf_root[1:]
        self.assertFalse(s.shrincs_verify(msg, sig_sf, ctx, bad_pk_sl))
        self.assertFalse(s.shrincs_verify(msg, sig_sl, ctx, bad_pk_sf))

    def test_cross_profile_same_seed_overlap_catastrophe(self):
        s_ref = self.s
        s_d20, _ = load_direct_module(20, 1063, 1200)
        s_d16, _ = load_direct_module(16, 3152, 3200)

        shared_seed = hashlib.shake_256(b"HBS12 UNSAFE SHARED SEED CONTROL").digest(48)
        struct = bytes([s_ref.FXMSS_SHAPE_BALANCED, 4])
        _, pk_ref = s_ref.shrincs_keygen(shared_seed, struct)
        _, pk_20 = s_d20.shrincs_keygen(shared_seed, struct)
        _, pk_16 = s_d16.shrincs_keygen(shared_seed, struct)

        self.assertEqual(len({pk_ref[32:], pk_20[32:], pk_16[32:]}), 3)
        self.assertEqual(pk_ref[16:32], pk_20[16:32])
        self.assertEqual(pk_ref[16:32], pk_16[16:32])

        sk_seed, pk_seed = shared_seed[:16], shared_seed[32:48]
        for j in range(16):
            st_ref = s_ref.PRF(pk_seed, sk_seed, s_ref.WotsCPrf(251, 0, 1, 4, j))
            st_20 = s_d20.PRF(pk_seed, sk_seed, s_d20.WotsCPrf(251, 0, 1, 4, j))
            st_16 = s_d16.PRF(pk_seed, sk_seed, s_d16.WotsCPrf(251, 0, 1, 4, j))
            self.assertEqual(st_ref, st_20)
            self.assertEqual(st_ref, st_16)
            n_ref = s_ref.wots_c_chain_iter(st_ref, 0, 7, pk_seed, 251, 0, j)
            n_20 = s_d20.wots_c_chain_iter(st_20, 0, 7, pk_seed, 251, 0, j)
            n_16 = s_d16.wots_c_chain_iter(st_16, 0, 7, pk_seed, 251, 0, j)
            self.assertEqual(n_ref, n_20)
            self.assertEqual(n_ref, n_16)

        seed_a = hashlib.shake_256(b"HBS12/KDF/v1\0" + b"ref4").digest(48)
        seed_b = hashlib.shake_256(b"HBS12/KDF/v1\0" + b"direct20").digest(48)
        self.assertNotEqual(
            s_ref.PRF(seed_a[32:48], seed_a[:16], s_ref.WotsCPrf(251, 0, 1, 4, 0)),
            s_d20.PRF(seed_b[32:48], seed_b[:16], s_d20.WotsCPrf(251, 0, 1, 4, 0)),
        )

    def test_restricted_unsalted_prf_and_stateful_only_length_overlap(self):
        """Verify [M2] restricted.py:22 unsalted pad-sharing hazard & [M3] stateful-only length overlap."""
        s = self.s
        sk_prf = hashlib.sha256(b"HBS12 SYNTHETIC SK_PRF").digest()[:16]
        # restricted.py:22 uses hmac.digest(sk_prf, b"HBS08 leaf prf" + bytes([i]), "sha256")[:16]
        restricted_leaf0 = hmac.digest(sk_prf, b"HBS08 leaf prf" + bytes([0]), "sha256")[:16]
        # Identical to shrincs.hmac_sha256(sk_prf, ...) which pads sk_prf with 0x00^48 (same pad as PRF_msg_sl!)
        self.assertEqual(restricted_leaf0, s.hmac_sha256(sk_prf, b"HBS08 leaf prf" + bytes([0]))[:16])
        # Unsalted: completely independent of pk_seed / profile / tree_structure
        self.assertEqual(len(b"HBS08 leaf prf" + bytes([0])), 15)
        with self.assertRaises(ValueError):
            bytes([256])

        # [M3] Stateful-only H_msg_sf inner vs outer length check when sl_root is omitted:
        # inner_min = n_R + n_seed + n_B + 9 + 2 (ctx=b"", msg=b"", no sl_root)
        # outer     = n_R + n_seed + 32 + 9
        tier_dims = [
            ("T0", 16, 16, 16, 59, 73),
            ("T1", 16, 24, 16, 67, 81),
            ("T2", 20, 24, 20, 75, 85),
            ("T3", 24, 24, 24, 83, 89),
            ("T4", 24, 32, 24, 91, 97),
            ("T5", 32, 32, 32, 107, 105),
        ]
        for label, n_r, n_seed, n_b, exp_in, exp_out in tier_dims:
            inner_min = n_r + n_seed + n_b + 9 + 2
            outer_len = n_r + n_seed + 32 + 9
            self.assertEqual((inner_min, outer_len), (exp_in, exp_out), label)
            if label == "T5":
                self.assertGreater(inner_min, outer_len)
            else:
                self.assertLess(inner_min, outer_len)

    def test_suf_cma_grinding_counter_malleability_vs_direct_rank(self):
        s = self.s
        seed = hashlib.shake_256(b"HBS12 SUF-CMA GRINDING FIXTURE").digest(48)
        sk, pk = s.shrincs_keygen(seed, bytes([s.FXMSS_SHAPE_BALANCED, 4]))
        sk_seed, pk_seed, sl_root, sf_root = sk[:16], pk[:16], pk[16:32], pk[32:48]
        ctx = b"HBS12/suf-cma/grinding"
        msg = b"HBS12 synthetic message for SUF-CMA counter test"

        sig_1 = s.shrincs_sign(msg, ctx, sk, 0, None)
        self.assertFalse(isinstance(sig_1, s.Err))
        self.assertTrue(s.shrincs_verify(msg, sig_1, ctx, pk))

        leaf_height = sig_1[0]
        r_1 = sig_1[1:17]
        leaf_index = sig_1[17]
        c_min = int.from_bytes(sig_1[18:20], "big")
        auth_path = sig_1[20 + s.WOTS_C_CHAINS_SIZE :]
        bound = bytes([0, len(ctx)]) + ctx + sl_root + msg
        md = s.H_msg_sf(r_1, pk_seed, sf_root, leaf_height, leaf_index, bound)

        for c in range(c_min):
            self.assertIsNone(s.wots_c_map_digest(pk_seed, md, leaf_height, leaf_index, c))

        valid_counters = []
        c_2 = None
        idx_2 = None
        for c in range(c_min, 1 << 16):
            idx = s.wots_c_map_digest(pk_seed, md, leaf_height, leaf_index, c)
            if idx is not None:
                valid_counters.append(c)
                if c > c_min and c_2 is None:
                    c_2, idx_2 = c, idx

        self.assertIsNotNone(c_2)
        self.assertGreater(len(valid_counters), 800)
        self.assertLess(len(valid_counters), 1200)

        chains_2 = b"".join(
            s.wots_c_chain_iter(
                s.PRF(pk_seed, sk_seed, s.WotsCPrf(leaf_height, leaf_index, s.FXMSS_SHAPE_BALANCED, 4, j)),
                0,
                idx_2[j],
                pk_seed,
                leaf_height,
                leaf_index,
                j,
            )
            for j in range(s.WOTS_C_CHAIN_COUNT)
        )
        sig_2 = bytes([leaf_height]) + r_1 + bytes([leaf_index]) + c_2.to_bytes(2, "big") + chains_2 + auth_path
        self.assertNotEqual(sig_2, sig_1)
        self.assertTrue(s.shrincs_verify(msg, sig_2, ctx, pk))

        naive_swap = sig_1[:18] + c_2.to_bytes(2, "big") + sig_1[20:]
        self.assertFalse(s.shrincs_verify(msg, naive_swap, ctx, pk))

        for n, sign_s, verify_v, expected_wire in ((20, 1063, 1200, 402), (16, 3152, 3200, 338)):
            sd, rad = load_direct_module(n, sign_s, verify_v)
            d_seed = hashlib.shake_256(f"HBS12 DIRECT {n}".encode()).digest(48)
            d_sk, d_pk = sd.shrincs_keygen(d_seed, bytes([sd.FXMSS_SHAPE_BALANCED, 4]))
            d_ctx = hashlib.sha256(f"HBS12/direct/{n}".encode()).digest() + d_pk
            d_sig = sd.shrincs_sign(msg, d_ctx, d_sk, 0, None)
            self.assertFalse(isinstance(d_sig, sd.Err))
            self.assertEqual(d_sig[18:20], b"\x00\x00")
            wire = d_sig[:18] + d_sig[20:]
            self.assertEqual(len(wire), expected_wire)

            def verify_direct(m, w):
                return len(w) == 82 + 16 * n and sd.shrincs_verify(
                    m, w[:18] + bytes(2) + w[18:], d_ctx, d_pk
                )

            self.assertTrue(verify_direct(msg, wire))
            self.assertFalse(verify_direct(msg, d_sig))
            d_bound = bytes([0, len(d_ctx)]) + d_ctx + d_pk[16:32] + msg
            d_md = sd.H_msg_sf(d_sig[1:17], d_pk[:16], d_pk[32:48], d_sig[0], d_sig[17], d_bound)
            for bad_c in (1, 2, 7, 255, 65535):
                self.assertIsNone(sd.wots_c_map_digest(d_pk[:16], d_md, d_sig[0], d_sig[17], bad_c))
            sl_sig = sd.shrincs_sign(msg, d_ctx, d_sk, None, None)
            self.assertFalse(verify_direct(msg, sl_sig))
            for flip_pos in (1, 18, len(wire) - 1):
                mut = wire[:flip_pos] + bytes([wire[flip_pos] ^ 1]) + wire[flip_pos + 1 :]
                self.assertFalse(verify_direct(msg, mut))
            for lbl in (0, 1, (1 << 127) - 1, 1 << 127, (1 << 128) - 1):
                w_lbl = unrank_word(rad, verify_v, lbl)
                self.assertEqual(rank_word(rad, verify_v, w_lbl), lbl)

    def test_leaf_reuse_forgery_catastrophe(self):
        s = self.s
        seed = hashlib.shake_256(b"HBS12 LEAF REUSE CATASTROPHE FIXTURE").digest(48)
        sk, pk = s.shrincs_keygen(seed, bytes([s.FXMSS_SHAPE_BALANCED, 4]))
        pk_seed, sl_root, sf_root = pk[:16], pk[16:32], pk[32:48]
        ctx = b"HBS12/leaf-reuse/demo"

        best_idx = [16] * s.WOTS_C_CHAIN_COUNT
        best_val = [b""] * s.WOTS_C_CHAIN_COUNT
        auth_path = b""
        leaf_height = s.FXMSS_HEIGHT - 4
        signed_msgs = set()

        for k in range(32):
            m = f"victim message {k}".encode()
            signed_msgs.add(m)
            sig = s.shrincs_sign(m, ctx, sk, 0, None)
            self.assertFalse(isinstance(sig, s.Err))
            r_k = sig[1:17]
            c_k = int.from_bytes(sig[18:20], "big")
            bound = bytes([0, len(ctx)]) + ctx + sl_root + m
            md = s.H_msg_sf(r_k, pk_seed, sf_root, leaf_height, 0, bound)
            idxs = s.wots_c_map_digest(pk_seed, md, leaf_height, 0, c_k)
            assert idxs is not None
            for j in range(s.WOTS_C_CHAIN_COUNT):
                if idxs[j] < best_idx[j]:
                    best_idx[j] = idxs[j]
                    best_val[j] = sig[20 + 16 * j : 20 + 16 * (j + 1)]
            auth_path = sig[20 + s.WOTS_C_CHAINS_SIZE :]

        forged_msg = b"FORGED UNSIGNED MESSAGE BY EXTERNAL ATTACKER"
        self.assertNotIn(forged_msg, signed_msgs)
        bound_f = bytes([0, len(ctx)]) + ctx + sl_root + forged_msg
        forged_sig = None
        for r_try in range(256):
            r_f = hashlib.sha256(b"attacker-r" + r_try.to_bytes(4, "big")).digest()[:16]
            md_f = s.H_msg_sf(r_f, pk_seed, sf_root, leaf_height, 0, bound_f)
            grind = s.wots_c_grind_to_constant_sum(pk_seed, md_f, leaf_height, 0)
            if isinstance(grind, s.Err):
                continue
            c_f, idxs_f = grind
            if all(idxs_f[j] >= best_idx[j] for j in range(s.WOTS_C_CHAIN_COUNT)):
                forged_chains = b"".join(
                    s.wots_c_chain_iter(best_val[j], best_idx[j], idxs_f[j], pk_seed, leaf_height, 0, j)
                    for j in range(s.WOTS_C_CHAIN_COUNT)
                )
                forged_sig = (
                    bytes([leaf_height]) + r_f + bytes([0]) + c_f.to_bytes(2, "big") + forged_chains + auth_path
                )
                break

        self.assertIsNotNone(forged_sig, "leaf-reuse forgery should succeed quickly")
        self.assertTrue(s.shrincs_verify(forged_msg, forged_sig, ctx, pk))


class TestReceiptAndReportConsistency(unittest.TestCase):
    def test_security_receipt_exact_replay(self):
        self.assertTrue(RECEIPT_PATH.exists())
        expected_bytes = RECEIPT_PATH.read_bytes()
        recomputed = (json.dumps(sb.build_receipt(), indent=2, sort_keys=True) + "\n").encode("utf-8")
        self.assertEqual(expected_bytes, recomputed)

    def test_report_tables_match_receipt_exactly(self):
        """Mechanically parse Tables 6.1, 6.2, and 7 in security_report.md and assert exact
        rounding match against security-receipt.json (preventing [T1]-[T8] transcription drift).
        """
        receipt = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
        report = REPORT_PATH.read_text(encoding="utf-8")

        def clean(cell: str) -> str:
            return cell.replace("**", "").replace("`", "").replace("\\*", "").replace("*", "").strip()

        def split_md_row(line: str) -> list[str]:
            # Protect escaped \| inside Markdown cells before splitting on unescaped |
            tok = line.strip().strip("|").replace(r"\|", "<<<PIPE>>>")
            return [c.replace("<<<PIPE>>>", "|").strip() for c in tok.split("|")]

        # --- Verify Table 6.1 ---
        prof_label_map = {
            "402 B direct-20": "402B_direct_20chain",
            "338 B direct-16": "338B_direct_16chain",
            "404 B threshold": "404B_threshold_20chain",
            "293 B 10-bit pad": "293B_padded_10bit_13chain",
            "596 B 4-bit ref": "596B_padded_4bit_32chain_ref",
        }
        sec61 = report.split("### 6.1")[1].split("### 6.2")[0]
        checked_61 = 0
        for line in sec61.splitlines():
            if not line.startswith("| **"):
                continue
            cols = split_md_row(line)
            pname = next(v for k, v in prof_label_map.items() if k in cols[0])
            rname = re.search(r"`([a-z0-9_]+)`", cols[1]).group(1)
            prof_row = next(p for p in receipt["existing_profiles"] if p["name"] == pname)
            rg = prof_row["regimes"][rname]
            cl = rg["classical_stateful_only"]["effective_bits"]
            clh = rg["classical_hybrid"]["effective_bits"]
            qr = rg["qrom_stateful_only"]["effective_bits"]
            qrh = rg["qrom_hybrid"]["effective_bits"]

            self.assertEqual(
                clean(cols[2]),
                f"{cl['tight_strict']['lambda_bit_mw']:.2f} / {cl['modular_strict']['lambda_bit_mw']:.2f}",
                f"Table 6.1 CL ts/ms mismatch for {pname} {rname}",
            )
            self.assertEqual(
                clean(cols[3]),
                f"{cl['tight_mu2']['lambda_bit_mw']:.2f} / {cl['modular_mu2']['lambda_bit_mw']:.2f}",
                f"Table 6.1 CL tm2/mm2 mismatch for {pname} {rname}",
            )
            cl_hyb_val = f"{clh['modular_mu2']['lambda_bit_mw']:.2f}"
            self.assertTrue(
                clean(cols[4]).startswith(cl_hyb_val),
                f"Table 6.1 CL hyb mismatch for {pname} {rname}: {cols[4]} vs {cl_hyb_val}",
            )
            self.assertEqual(
                clean(cols[5]),
                f"{qr['tight_strict']['lambda_bit_mw']:.2f} / {qr['modular_strict']['lambda_bit_mw']:.2f}",
                f"Table 6.1 QR ts/ms mismatch for {pname} {rname}",
            )
            self.assertEqual(
                clean(cols[6]),
                f"{qr['tight_mu2']['lambda_bit_mw']:.2f} / {qr['modular_mu2']['lambda_bit_mw']:.2f}",
                f"Table 6.1 QR tm2/mm2 mismatch for {pname} {rname}",
            )
            qr_hyb_tm2 = f"{qrh['tight_mu2']['lambda_bit_mw']:.2f}"
            qr_hyb_mm2 = f"{qrh['modular_mu2']['lambda_bit_mw']:.2f}"
            c7_parts = [x.strip() for x in clean(cols[7]).split("/")]
            self.assertTrue(c7_parts[0].startswith(qr_hyb_tm2), f"Table 6.1 QR hyb tm2 {pname} {rname}")
            self.assertTrue(c7_parts[1].startswith(qr_hyb_mm2), f"Table 6.1 QR hyb mm2 {pname} {rname}")
            checked_61 += 1
        self.assertEqual(checked_61, 12)

        # --- Verify Table 6.2 ---
        sec62 = report.split("### 6.2")[1].split("### 6.3")[0]
        checked_62 = 0
        for line in sec62.splitlines():
            if not line.startswith("| **"):
                continue
            cols = split_md_row(line)
            pname = next(v for k, v in prof_label_map.items() if k in cols[0])
            prof_row = next(p for p in receipt["existing_profiles"] if p["name"] == pname)
            rg = prof_row["regimes"]["global_multi_user"]
            exp_cl = " | ".join(
                f"{b['tight_strict_neg_log2']:.1f}/{b['modular_mu2_neg_log2']:.1f}"
                for b in rg["classical_stateful_only"]["by_budget"]
            )
            exp_qr = " | ".join(
                f"{b['tight_strict_neg_log2']:.1f}/{b['modular_mu2_neg_log2']:.1f}"
                for b in rg["qrom_stateful_only"]["by_budget"]
            )
            exp_md = " | ".join(
                f"{m['physical_sha256_d12_g18']['tight_adaptive']['break_gates_log2']:.1f}/{m['physical_sha256_d12_g18']['modular_lmax2']['break_gates_log2']:.1f}"
                for m in rg["nist_maxdepth"]
            )
            self.assertEqual(clean(cols[1]), exp_cl, f"Table 6.2 CL mismatch for {pname}")
            self.assertEqual(clean(cols[2]), exp_qr, f"Table 6.2 QR mismatch for {pname}")
            self.assertEqual(clean(cols[3]), exp_md, f"Table 6.2 MD mismatch for {pname}")
            checked_62 += 1
        self.assertEqual(checked_62, 5)

        # --- Verify Table 7 ---
        tier_prefix_map = {
            "T0:": "tier0_16B_seed16_L128_baseline",
            "T1:": "tier1_16B_seed24_L128_seedfix",
            "T2:": "tier2_20B_seed24_L160_cl128_mu",
            "T3:": "tier3_24B_seed24_L192_qrom93_mu",
            "T4:": "tier4_24B_seed32_L192_qrom93_seed32",
            "T5:": "tier5_32B_seed32_L256_qrom125_mu",
        }
        sec7 = report.split("## 7.")[1].split("## 8.")[0]
        checked_7 = 0
        for line in sec7.splitlines():
            if not line.startswith("| **T"):
                continue
            cols = split_md_row(line)
            tier_id = next(v for k, v in tier_prefix_map.items() if k in cols[0])
            n_val = int(clean(cols[1]))
            rec = next(
                r for r in receipt["revised_parameter_candidates"] if r["tier"] == tier_id and r["n"] == n_val
            )
            self.assertEqual(int(clean(cols[2]).replace(",", "")), rec["sign_links"])
            self.assertEqual(int(clean(cols[3]).replace(",", "")), rec["verify_links"])
            self.assertEqual(int(clean(cols[4]).replace(",", "")), rec["l_max"])
            w4_match = re.match(r"([0-9,]+)", clean(cols[5]))
            self.assertEqual(int(w4_match.group(1).replace(",", "")), rec["wire_bytes_h4"])
            w8_str, w10_str = [x.strip().replace(",", "") for x in clean(cols[6]).split("/")]
            self.assertEqual(int(w8_str), rec["wire_bytes_h8"])
            self.assertEqual(int(w10_str), rec["wire_bytes_h10"])
            cl = rec["classical_global_mu_bits"]
            qr = rec["qrom_global_mu_bits"]
            self.assertEqual(
                clean(cols[7]),
                f"{cl['modular_strict']:.1f} / {cl['modular_mu2']:.1f}",
                f"Table 7 CL mismatch for {tier_id} n={n_val}",
            )
            self.assertEqual(
                clean(cols[8]),
                f"{qr['tight_strict']:.1f} / {qr['modular_strict']:.1f}",
                f"Table 7 QROM mismatch for {tier_id} n={n_val}",
            )
            exp_md = f"{rec['maxdepth_40_phys_gates_log2_tight']:.1f} / {rec['maxdepth_64_phys_gates_log2_tight']:.1f} ({rec['maxdepth_64_phys_gates_log2_attack']:.1f})"
            self.assertEqual(clean(cols[9]), exp_md, f"Table 7 MD mismatch for {tier_id} n={n_val}")
            checked_7 += 1
        self.assertEqual(checked_7, 15)

    def test_report_narrative_hashes_and_key_figures(self):
        """Verify receipt SHA-256, G5 obstacle values, and XOF 128b thresholds in security_report.md."""
        receipt_bytes = RECEIPT_PATH.read_bytes()
        receipt_sha = hashlib.sha256(receipt_bytes).hexdigest()
        receipt = json.loads(receipt_bytes.decode("utf-8"))
        report = REPORT_PATH.read_text(encoding="utf-8")

        self.assertIn(receipt_sha, report)
        # Verify [T2] exact G5 PRF distinguishing vs one-sided squared amplitude numbers
        p402_gmu_48 = receipt["existing_profiles"][0]["regimes"]["global_multi_user"]["qrom_stateful_only"]["by_budget"][1]
        self.assertEqual(p402_gmu_48["reduction_obstacles"]["naive_prf_distinguishing_o2h"], "3.051758e-5")
        self.assertEqual(p402_gmu_48["terms"]["delta_prf_sq_mu1"], "9.313226e-10")
        self.assertIn("3.05 \\times 10^{-5}", report)
        self.assertIn("9.31 \\times 10^{-10}", report)
        # Verify [M7] XOF threshold figures
        xof = receipt["strict_128b_qrom_xof_threshold"]["rows"]
        self.assertIn(f"{xof[1]['qrom_tight_strict']:.2f}", report)  # 128.84
        self.assertIn(f"{xof[2]['qrom_modular_strict']:.2f}", report)  # 127.94
        self.assertIn(f"{xof[3]['qrom_modular_strict']:.2f}", report)  # 131.74


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    receipt_hash = hashlib.sha256(RECEIPT_PATH.read_bytes()).hexdigest()
    print(f"ALL {result.testsRun} SECURITY TESTS PASSED | security-receipt.json sha256={receipt_hash}")
