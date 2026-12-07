import unittest
from resource_audit import report,raw_words,decode,traces,ceil_log2


class ResourceAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=report()

    def test_tree_enumeration(self):
        r=self.r["tree_audit"]
        self.assertEqual(r["trees"],606)
        self.assertEqual(r["response_sequences_checked"],8954)
        self.assertEqual(r["mismatches"],0)

    def test_early_termination_and_full_query_reconstruction(self):
        t=("ask",7,("halt",True),("ask",9,("halt",True),("halt",False)))
        self.assertEqual(decode(t,(False,)),((7,False),))
        self.assertEqual(decode(t,(True,False)),((7,True),(9,False)))
        self.assertIsNone(decode(t,(False,True)))
        self.assertIsNone(decode(t,(True,True)))
        self.assertEqual(len(traces(t)),2)

    def test_variable_length_count(self):
        self.assertEqual(raw_words(256,0),1)
        self.assertEqual(raw_words(256,1),257)
        self.assertEqual(ceil_log2(raw_words(256,10000)),80001)
        self.assertEqual(self.r["byte_count_audit"]["enumeration_cases"],18)

    def test_resource_envelope_is_nondecisive(self):
        rows=self.r["resource_envelope"]["profiles"]
        self.assertEqual([x["ceil_log2_capacity_upper_bound"] for x in rows],[80202,80403])
        self.assertTrue(all(not x["bound_excludes_256_bit_diagonal"] for x in rows))

    def test_invalid_counts(self):
        for args in ((1,0),(256,-1)):
            with self.assertRaises(ValueError):
                raw_words(*args)

    def test_scope(self):
        self.assertFalse(self.r["actual_script_correspondence_mechanized"])
        self.assertFalse(self.r["computational_security_proved"])
        self.assertFalse(self.r["stock_consensus_candidate_established"])


if __name__=="__main__":
    unittest.main()
