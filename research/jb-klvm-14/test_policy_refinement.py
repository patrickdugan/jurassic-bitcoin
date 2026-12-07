import unittest
from policy_refinement import report,exact_policy,safe_view


class PolicyRefinementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=report()

    def test_quotient(self):
        r=self.r["quotient"]
        self.assertEqual(r["view_policy_pairs"],1296)
        self.assertEqual(r["test_comparisons"],10368)
        self.assertGreater(r["exact_view_policy_pairs"],0)
        self.assertLess(r["exact_view_policy_pairs"],1296)
        self.assertEqual(r["mismatches"],0)

    def test_full_view_not_needed_for_invariant_policy(self):
        self.assertTrue(exact_policy((0,0,1),(True,True,False)))
        self.assertFalse(exact_policy((0,0,1),(True,False,False)))
        self.assertFalse(safe_view((0,0,1),(True,False,False),0))

    def test_unreachable_view_is_vacuous(self):
        self.assertTrue(safe_view((0,0),(False,True),1))

    def test_context_and_composition(self):
        r=self.r["composition"]
        self.assertGreater(r["accepted"],0)
        self.assertEqual(r["mismatches"],0)
        self.assertTrue(all(self.r["controls"].values()))

    def test_scope(self):
        for k in ("published_cryptographic_reduction_reproduced",
                  "stock_consensus_correspondence_proved",
                  "new_stock_consensus_candidate_established",
                  "post_quantum_security_established"):
            self.assertFalse(self.r[k])


if __name__=="__main__":
    unittest.main()
