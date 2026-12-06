#!/usr/bin/env python3
"""Regression and verification unit tests for JB-KLVM-02 finite audit models."""
from __future__ import annotations

import unittest

import klvm02_audit_models as am


class JbKlvm02AuditTests(unittest.TestCase):
    def test_concrete_miniscript_correspondence_and_realizability(self) -> None:
        r = am.run_miniscript_correspondence_audit()

        # Forward output-blind transfer requires tx-wide validity
        fwd = r["forward_output_blind"]
        self.assertEqual(fwd["honest"], (True, "accepted"))
        self.assertEqual(fwd["theft_tx_wide_valid"], (True, "accepted"))
        self.assertEqual(fwd["inflate_tx_wide_invalid"], (False, "tx_wide_invalid"))

        # 3-valued Tapscript abort diverges from 2-valued legacy false under CHECKSIG OP_NOT
        tv = r["three_valued_abort_vs_false"]
        self.assertEqual(tv["legacy_checksig_not_wrong_nonempty"], (True, "accepted"))
        self.assertEqual(tv["tapscript_checksig_not_wrong_nonempty"], (False, "abort_checksig"))
        self.assertEqual(tv["tapscript_checksig_not_empty"], (True, "accepted"))

        # Shared witness slot fails concrete realization across CODESEP
        sh = r["shared_slot_counterexample"]
        self.assertTrue(sh["sig_cs0_distinct_from_cs1"])
        self.assertEqual(sh["try_sig_cs0"], (False, "abort_checksigverify"))
        self.assertEqual(sh["try_sig_cs1"], (False, "abort_checksigverify"))

        # Byte-constrained signature slot blocks naive 71-byte retarget
        bc = r["byte_constrained_slot_counterexample"]
        self.assertEqual(bc["honest_58b"], (True, "accepted"))
        self.assertEqual(bc["naive_resign_71b"], (False, "abort_equalverify"))

        # Exhaustive SSI concrete realizability: 0 mismatches on compiled MiniScript bytecode
        ssi = r["exhaustive_ssi_concrete_realizability"]
        self.assertEqual(ssi["trees_count"], 32)
        self.assertEqual(ssi["witness_trials_checked"], 256)
        self.assertGreater(ssi["honest_accepts"], 50)
        self.assertEqual(ssi["retargeted_concrete_witness_mismatches"], 0)

        # Tapscript validation weight budget aborts undersized 2B witness for 2 sigops
        tw = r["tapscript_validation_weight_control"]
        self.assertEqual(tw["tiny_2b_witness_two_sigops"], (False, "abort_tapscript_validation_weight"))
        self.assertEqual(tw["padded_64b_witness_two_sigops"], (True, "accepted"))

    def test_repaired_txcommit_proof_to_commitment_consistency(self) -> None:
        r = am.run_repaired_txcommit_audit()
        # Baseline defect reproduced explicitly (Erratum 2)
        self.assertTrue(r["cross_binding_attack_baseline_wrongly_accepts"])
        self.assertGreater(r["exhaustive_27_triples_baseline_inconsistent_accepts"], 0)
        # Repaired checker blocks cross-binding and achieves 0 inconsistent accepts
        self.assertTrue(r["cross_binding_attack_repaired_rejects"])
        self.assertEqual(r["exhaustive_27_triples_repaired_inconsistent_accepts"], 0)
        self.assertEqual(r["exhaustive_27_triples_repaired_honest_accepts"], 1)
        # Computational collision control demonstrates why binding is computational
        self.assertTrue(r["computational_collision_control_accepts_under_broken_hash"])

    def test_fixed_point_existence_vs_bounded_query_search(self) -> None:
        r = am.run_fixed_point_random_function_audit()
        for row in r["exhaustive_all_functions_N1_to_N5"]:
            self.assertTrue(row["matches_closed_form"])
            self.assertEqual(row["expected_fixed_point_count_exact"], "1")
        for row in r["bounded_query_vs_existence"]:
            self.assertTrue(row["find_le_q_over_N"])
            self.assertGreater(row["prob_exists_float"], 0.6)

    def test_contract_scope_finite_menu_and_multi_input_accounting(self) -> None:
        r = am.run_contract_scope_audit()
        for m in r["finite_menu_vs_unbounded"]:
            self.assertTrue(m["satisfies_two_distinct_outputs"])
            self.assertFalse(m["target_in_menu"])
        mi = r["multi_input_value_checks"]
        self.assertTrue(mi["honest_conserves"])
        self.assertTrue(mi["appended_leak_exceeds_in"])
        self.assertTrue(mi["single_row0_invariant_to_row1_mutation"])

    def test_theorem_inventories_and_honesty_flags(self) -> None:
        rep = am.build_report()
        inv = rep["theorem_inventory"]
        self.assertEqual(inv["klvm01_baseline_theorems"], 21)
        self.assertEqual(inv["klvm02_review_preflight_theorems"], 4)
        self.assertEqual(inv["klvm02_audit_correspondence_theorems"], 15)
        self.assertEqual(inv["total_lean_theorems_verified"], 40)
        self.assertTrue(inv["ledger_matches_klvm01_exactly"])
        self.assertFalse(rep["universal_impossibility_established"])
        self.assertFalse(rep["new_stock_consensus_candidate_established"])


if __name__ == "__main__":
    unittest.main()
