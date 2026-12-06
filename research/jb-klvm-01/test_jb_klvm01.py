#!/usr/bin/env python3
"""Unit test suite for JB-KLVM-01 synthetic finite models."""
from __future__ import annotations

from fractions import Fraction
import unittest

import finite_models as fm


class JbKlvm01FiniteModelTests(unittest.TestCase):
    def test_sodt_obstruction_cases_and_exhaustive_retarget(self) -> None:
        res = fm.run_sodt_obstruction_audit()
        by_name = {c["case"]: c for c in res["cases"]}

        # Output-blind cases accept exact same witness on theft output
        for name in (
            "output_blind_hashlock",
            "output_blind_sighash_none_0x82",
            "output_blind_single_constant_one",
            "output_blind_unknown_keytype_stock",
        ):
            self.assertTrue(by_name[name]["honest_accept"], name)
            self.assertTrue(by_name[name]["same_witness_theft_accept"], name)

        # Unconstrained public-key adaptive tree rejects stale witness but accepts retargeted
        adapt = by_name["public_unconstrained_adaptive_branch"]
        self.assertTrue(adapt["honest_accept"])
        self.assertFalse(adapt["same_witness_theft_accept"])
        self.assertTrue(adapt["retargeted_theft_accept"])

        # Unforgeable NUMS keyless check fails completeness
        nums = by_name["unforgeable_nums_keyless"]
        self.assertFalse(nums["honest_accept"])
        self.assertFalse(nums["theft_accept"])

        # Single-party key delegation stops Mallory but allows Carol to steal Bob's share
        carol = by_name["single_party_key_delegation_on_split"]
        self.assertTrue(carol["honest_accept"])
        self.assertFalse(carol["third_party_mallory_same_witness_accept"])
        self.assertTrue(carol["carol_defects_stealing_bob_accept"])

        # Soft-fork TXCOMMIT + sound proof verifier passes honest and blocks all attacks
        ref = by_name["reference_softfork_txcommit_plus_proof"]
        self.assertTrue(ref["honest_accept"])
        self.assertFalse(ref["theft_stale_witness_accept"])
        self.assertFalse(ref["theft_fresh_digest_accept"])
        self.assertFalse(ref["shave_1sat_fresh_digest_accept"])
        self.assertFalse(ref["outpoint_replay_stale_witness_accept"])

        # Exhaustive depth<=2 SODT retargeting matches Theorem 7 with 0 mismatches
        self.assertGreater(res["exhaustive_depth2_sodt_retarget_checked"], 100)
        self.assertEqual(res["exhaustive_depth2_sodt_retarget_mismatches"], 0)

    def test_binohash_regime_b1_and_b2_threshold(self) -> None:
        res = fm.run_binohash_audit()
        self.assertEqual(res["regime_b1_equal_density_violations"], 0)
        self.assertGreater(res["regime_b1_equal_density_pairs_checked"], 500)

        # Exact threshold for F=240: 2 * 240^2 = 115,200 -> 2^16 = 65,536 fails, 2^17 = 131,072 succeeds
        f240 = {r["w_bits_per_round"]: r for r in res["regime_b2_curve_F240"]}
        self.assertFalse(f240[8]["breaks_symmetry_attacker_harder"])
        self.assertFalse(f240[16]["breaks_symmetry_attacker_harder"])
        self.assertTrue(f240[17]["breaks_symmetry_attacker_harder"])
        self.assertTrue(f240[42]["breaks_symmetry_attacker_harder"])
        self.assertGreater(f240[42]["attacker_to_honest_ratio_log2"], 25.0)

        # Exhaustive finite universe M=64 confirms Theorem 11 & Theorem 12
        ex = {r["f_flags"]: r for r in res["regime_b2_exhaustive_M64"]}
        self.assertEqual(ex[1]["ratio_exact"], "32")
        self.assertTrue(ex[1]["strict_asymmetry"])
        self.assertEqual(ex[2]["ratio_exact"], "8")
        self.assertTrue(ex[2]["strict_asymmetry"])
        self.assertEqual(ex[4]["ratio_exact"], "2")
        self.assertTrue(ex[4]["strict_asymmetry"])
        # F=8 -> 2 * 8^2 = 128 > 64 -> reverses to ratio 1/2
        self.assertEqual(ex[8]["ratio_exact"], "1/2")
        self.assertFalse(ex[8]["strict_asymmetry"])

    def test_legacy_bare_budget_frontier(self) -> None:
        res = fm.run_binohash_audit()
        rows = {(r["shape"], r["pool_mode"], r["with_hors"]): r for r in res["legacy_bare_budget_frontier"]}

        # Exact match to JB-FAD05 measured op counts: 10C5x2 HORS = 182, 120C8x1 plain = 95
        r_fad05 = rows[("10C5x2", "fixed_key_single", True)]
        self.assertEqual(r_fad05["extractor_ops"], 182)
        r_120x1 = rows[("120C8x1", "fixed_key_single", False)]
        self.assertEqual(r_120x1["extractor_ops"], 95)

        # Fixed-key 120C8 x 2 exceeds 10,000 B (and uses 176 ops)
        r_120x2 = rows[("120C8x2", "fixed_key_single", False)]
        self.assertFalse(r_120x2["fits_bare_legacy_bytes"])
        self.assertEqual(r_120x2["extractor_ops"], 176)
        self.assertGreater(r_120x2["extractor_bytes"], 10_000)

        # Fixed-key 120C8 x 1 + HORS exceeds 10,000 B
        r_120h = rows[("120C8x1", "fixed_key_single", True)]
        self.assertFalse(r_120h["fits_bare_legacy_bytes"])

        # Optimized 9-byte recovered dummy 120C8 x 2 fits bytes but uses 192/201 ops (only 9 ops left!)
        r_opt = rows[("120C8x2", "recovered_dummy_9b", False)]
        self.assertTrue(r_opt["fits_bare_legacy"])
        self.assertEqual(r_opt["extractor_ops"], 192)
        self.assertEqual(r_opt["remaining_ops"], 9)

        # 256C9 x 2 overflows 201 ops (212 ops) even with 9-byte dummies
        r_opt9 = rows[("256C9x2", "recovered_dummy_9b", False)]
        self.assertFalse(r_opt9["fits_bare_legacy_ops"])
        self.assertEqual(r_opt9["extractor_ops"], 212)

    def test_enforcement_matrix_six_classes(self) -> None:
        models = fm.evaluate_enforcement_models()
        self.assertEqual(len(models), 6)
        by_cls = {m["enforcement_class"]: m for m in models}
        wp3_keys = (
            "completeness",
            "soundness_tx_binding",
            "post_funding_output_selection",
            "value_conservation_exact_payout",
            "replay_resistance",
            "state_continuity",
            "no_discretionary_setup_auth",
        )
        # Only the proposed consensus extension satisfies all 7 WP3 properties simultaneously
        full_satisfiers = [
            m["enforcement_class"] for m in models if all(m[k] for k in wp3_keys)
        ]
        self.assertEqual(full_satisfiers, ["proposed_consensus_extension"])
        self.assertTrue(by_cls["proposed_consensus_extension"]["requires_soft_fork"])

    def test_state_linked_72_stage_induction(self) -> None:
        res = fm.run_state_linked_chain_audit(stages=72, start_value=10_000_000, fee=10_000)
        self.assertEqual(res["terminal_value_sats"], 9_280_000)
        self.assertTrue(res["cumulative_fee_conservation_exact"])
        self.assertTrue(res["honest_72_stage_bound_accept"])
        c = res["controls"]
        self.assertTrue(c["wrong_old_state_bound_rejects"])
        self.assertTrue(c["wrong_old_state_unbound_accepts"])
        self.assertTrue(c["wrong_successor_bound_rejects"])
        self.assertTrue(c["wrong_successor_unbound_accepts"])
        self.assertTrue(c["shave_1sat_bound_rejects"])

    def test_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            fm.two_round_binohash_work(0, 1)
        with self.assertRaises(ValueError):
            fm.two_round_binohash_work(8, 0)
        with self.assertRaises(ValueError):
            fm.exhaustive_finite_two_round_simulation(M=16, f_flags=17)
        with self.assertRaises(ValueError):
            fm.legacy_binohash_budget_row(10, 20, 1, "fixed_key_single")


if __name__ == "__main__":
    unittest.main()
