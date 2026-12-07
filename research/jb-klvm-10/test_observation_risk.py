import unittest
from observation_risk import report,tv_numerator,project,coupling,accept_mass


class ObservationRiskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=report()

    def test_exact_statistical_audit(self):
        r=self.r["distribution_audit"]
        self.assertEqual(r["distributions"],35)
        self.assertEqual(r["pairs"],1225)
        self.assertEqual(r["bounded_test_checks"],19600)
        self.assertEqual(r["projection_checks"],19600)
        self.assertEqual(r["couplings_checked"],1225)
        self.assertEqual(r["mismatches"],0)

    def test_equal_support_does_not_fix_mass(self):
        self.assertEqual(tv_numerator((3,1),(1,3)),2)
        self.assertEqual(tv_numerator((2,2),(2,2)),0)

    def test_coarse_view_can_hide_distinctions(self):
        a,b=(4,0),(0,4)
        self.assertEqual(tv_numerator(a,b),4)
        self.assertEqual(tv_numerator(project(a,(0,0)),project(b,(0,0))),0)

    def test_conditional_bounds(self):
        r=self.r["conditional_audit"]
        self.assertEqual(r["history_distributions"],330)
        self.assertGreater(r["conditional_hazard_qualified"],0)
        self.assertGreater(r["additive_increment_qualified"],0)
        self.assertEqual(r["mismatches"],0)
        self.assertEqual([x["any_event_probability"] for x in r["equal_marginal_examples"]],
                         ["1/2","7/8","1"])

    def test_public_conditioning(self):
        r=self.r["public_conditioning"]
        self.assertEqual(r["fixed_test_max_average"],"1/4")
        self.assertEqual(r["mean_contextwise_max"],"1")

    def test_scope(self):
        for k in ("actual_script_correspondence_mechanized",
                  "actual_cryptographic_distribution_established",
                  "computational_security_proved","stock_consensus_candidate_established"):
            self.assertFalse(self.r[k])


if __name__=="__main__":
    unittest.main()
