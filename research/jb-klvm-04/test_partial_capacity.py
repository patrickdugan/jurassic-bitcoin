import unittest
from partial_capacity import report, partial_conflict
from rectangle_audit import chromatic_number


class PartialCapacityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=report()

    def test_partial_domains_exhaustive(self):
        rows=self.r["partial_domains"]
        self.assertEqual(sum(x["partial_relations"] for x in rows),19767)
        self.assertEqual(sum(x["completions_checked"] for x in rows),262404)
        self.assertTrue(all(x["mismatches"]==0 for x in rows))

    def test_eligibility_is_essential(self):
        # Both diagonal cells are required; outside-domain cells are free.
        self.assertEqual(chromatic_number(partial_conflict(2,0b1001,0)),1)
        self.assertEqual(chromatic_number(partial_conflict(2,0b1001,0b0010)),2)
        with self.assertRaises(ValueError):
            partial_conflict(2,1,1)

    def test_partial_error_count(self):
        p=self.r["partial_error"]
        self.assertEqual(p["budget_cases"],192)
        self.assertEqual(p["mismatches"],0)
        self.assertEqual(p["complete_grid_budget_2"],2)

    def test_forward_representation(self):
        rows=self.r["local_trees"]
        self.assertEqual([x["trees"] for x in rows],[2,34,9250])
        self.assertEqual(sum(x["pair_checks"] for x in rows),37144)
        self.assertTrue(all(x["mismatches"]==0 for x in rows))

    def test_tangent(self):
        self.assertEqual(self.r["tangent"]["bucket_cases"],861)

    def test_scope(self):
        for key in ("actual_script_correspondence_proved",
                    "actual_script_capacity_bound_proved",
                    "computational_security_proved",
                    "stock_consensus_candidate_established"):
            self.assertFalse(self.r[key])


if __name__=="__main__":
    unittest.main()
