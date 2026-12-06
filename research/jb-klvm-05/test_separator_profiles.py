import unittest
from separator_profiles import (
    report, merge_profiles, normalized, union_mask, assignment_count,
    separator_join, local_projection
)


class SeparatorProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.receipt=report()

    def test_private_assignments_join_exactly(self):
        r=self.receipt["separator_join"]
        self.assertEqual(r["local_tables_per_side"],256)
        self.assertEqual(r["paired_tables"],65536)
        self.assertEqual(r["mismatches"],0)

    def test_shared_consistency_is_necessary(self):
        left={(0,0,0)}
        right={(1,1,0)}
        self.assertEqual(separator_join(left,right),set())
        self.assertEqual(local_projection(left,right),set())

    def test_profile_equivalence_exhaustive(self):
        r=self.receipt["support_profiles"]
        self.assertEqual(r["cases"],4096)
        self.assertEqual(r["union_mismatches"],0)
        self.assertGreater(r["normalized_less_than_raw"],0)

    def test_merge_and_subsumption(self):
        rows=[(1,1),(2,1),(3,3)]
        self.assertEqual(merge_profiles(rows),[(3,1),(3,3)])
        self.assertEqual(normalized(rows),[(3,3)])
        self.assertEqual(union_mask(2,rows),union_mask(2,normalized(rows)))

    def test_reused_slots(self):
        r=self.receipt["shared_slot_projection"]
        self.assertEqual(r["read_traces"],364)
        self.assertEqual(r["five_repeated_reads_capacity"],2)
        self.assertEqual(r["three_distinct_reads_capacity"],8)
        self.assertEqual(assignment_count({0:3,1:5},[0,1,0]),15)
        self.assertEqual(assignment_count({},[]),1)
        with self.assertRaises(ValueError):
            assignment_count({},[0])

    def test_scope(self):
        for k in ("actual_script_correspondence_proved","actual_script_capacity_bound_proved",
                  "computational_security_proved","stock_consensus_candidate_established"):
            self.assertFalse(self.receipt[k])


if __name__=="__main__":
    unittest.main()
