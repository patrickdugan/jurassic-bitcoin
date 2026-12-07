import unittest
from fractions import Fraction as F
from sequential_simulation import report,probability_law,step_bound,bernoulli,tv


class SequentialSimulationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=report()

    def test_exhaustive_adaptive_laws(self):
        r=self.r["exhaustive"]
        self.assertEqual(r["adaptive_laws"],27)
        self.assertEqual(r["law_pairs"],729)
        self.assertEqual(r["transition_checks"],1458)
        self.assertEqual(r["terminal_test_checks"],11664)
        self.assertGreater(r["weighted_bound_strictly_tighter_steps"],0)
        self.assertEqual(r["mismatches"],0)

    def test_product_bound_is_sharp(self):
        r=self.r["sharp_example"]
        self.assertEqual(r["actual_tv"],"175/256")
        self.assertEqual(r["actual_tv"],r["product_upper_bound"])

    def test_shared_prefix_not_independence(self):
        a={(0,):F(3,4),(1,):F(1,4)}
        b={(0,):F(1,4),(1,):F(3,4)}
        aa,bb,r=step_bound(a,b,lambda h:bernoulli(F(h[0])),
                               lambda h:bernoulli(F(h[0])))
        self.assertEqual(tv(aa,bb),F(1,2))
        self.assertEqual(r["worst_local_tv"],0)
        self.assertEqual(r["weighted_loss"],0)

    def test_complete_accessible_view(self):
        self.assertEqual(self.r["marginal_control"]["full_history_tv"],"1/2")
        self.assertEqual(self.r["public_context_control"]["joint_context_view_tv"],"1")
        self.assertEqual(self.r["public_context_control"]["projected_tv"],"0")
        self.assertEqual(self.r["terminal_control"]["complete_terminal_view_tv"],"1")

    def test_common_simulator(self):
        self.assertEqual(self.r["common_simulator_audit"]["law_triples"],125)
        self.assertEqual(self.r["common_simulator_audit"]["mismatches"],0)

    def test_reject_invalid_distribution(self):
        for row in ({0:F(1,2)},{0:F(-1),1:F(2)},{}):
            with self.assertRaises(ValueError):
                probability_law(row)

    def test_scope(self):
        for k in ("actual_script_correspondence_mechanized",
                  "actual_cryptographic_kernel_bound_established",
                  "computational_security_proved","stock_consensus_candidate_established"):
            self.assertFalse(self.r[k])


if __name__=="__main__":
    unittest.main()
