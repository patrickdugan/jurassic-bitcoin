import unittest
from external_premises import release_audit,persistence_audit,stopped_audit,linked_audit,report

class ExternalPremisesTests(unittest.TestCase):
    def test_binary_release(self):
        self.assertEqual(release_audit(),{"policy_relations":512,"exact_binary_release_relations":8})
    def test_persistence(self):
        self.assertEqual(persistence_audit(),{"scope_triples":512,"safe_triples":125})
    def test_stopped_bound(self):
        r=stopped_audit()
        self.assertEqual(r["laws"],35)
        self.assertGreater(r["equal_outside_pairs"],35)
        self.assertGreater(r["sharp_tv_pairs"],0)
        self.assertEqual(r["mismatches"],0)
    def test_linked(self):
        self.assertEqual(linked_audit()["accepted_linked_cases"],12)
    def test_scope(self):
        r=report()
        for key in ("external_theorems_replayed","stock_consensus_candidate_established","actual_pq_security_established"):
            self.assertFalse(r[key])

if __name__=="__main__":
    unittest.main()
