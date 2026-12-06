import unittest
from review_preflight import local_vs_global, proof_linkage, fixed_point_audit, source_ledger, report


class ScopeTests(unittest.TestCase):
    def test_independent_query_satisfaction_is_not_witness_realization(self):
        r = local_vs_global()
        self.assertEqual(r["cases"], 16)
        self.assertEqual(r["local_feasible"], 9)
        self.assertEqual(r["global_feasible"], 7)
        self.assertEqual(r["local_without_global"], 2)

    def test_linked_application_relation(self):
        r = proof_linkage()
        self.assertEqual(r["cases"], 8)
        self.assertEqual(r["independent_accepts"], 2)
        self.assertEqual(r["linked_accepts"], 1)
        self.assertEqual(r["independent_inconsistent_accepts"], 1)
        self.assertEqual(r["linked_inconsistent_accepts"], 0)

    def test_circular_dependency_is_not_a_no_fixed_point_proof(self):
        r = fixed_point_audit()
        self.assertEqual(r["cases"], 4)
        self.assertEqual(r["nonconstant_with_fixed_point"], 1)
        self.assertEqual(r["nonconstant_without_fixed_point"], 1)

    def test_all_baseline_theorems_have_review_entries(self):
        self.assertEqual(source_ledger()["audited_theorems"], 21)

    def test_receipt_cannot_claim_native_or_universal_result(self):
        r = report()
        self.assertFalse(r["universal_impossibility_established"])
        self.assertFalse(r["new_stock_consensus_candidate_established"])


if __name__ == "__main__":
    unittest.main()
