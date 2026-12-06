import unittest
from collections import Counter
from bounded_transcript import (
    WORDS,EVENTS,event_weight,bounded_traces,count_by_cost,length_histogram,
    record,replay,consistent,programs,tables,load,node,HALT,report
)


class TranscriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=report()

    def test_counting(self):
        r=self.r["counting"]
        self.assertEqual(r["small_budget_cases"],45)
        self.assertEqual(r["mismatches"],0)
        self.assertEqual(count_by_cost(Counter({2:1}),4,8),5)
        self.assertEqual(count_by_cost(Counter({2:1}),4,1),1)

    def test_length_is_information(self):
        self.assertEqual(len(WORDS),3)
        self.assertEqual(length_histogram(2,1,1),{2:1,3:4,4:4})
        self.assertEqual(len(tuple(bounded_traces(EVENTS,1,4))),10)
        self.assertEqual(len(tuple(bounded_traces(EVENTS,2,4))),11)

    def test_abort_and_empty_response(self):
        prog=load("p",node("ask",node("drop",("const",b"\x01",HALT))))
        p=w=o=b""
        self.assertIsNone(record(prog,p,w,o,tables()[0],8,8,3))
        tr=record(prog,p,w,o,tables()[1],8,8,3)
        self.assertEqual(tr,((b"",b""),))
        self.assertTrue(replay(prog,p,w,tr,8,8,3))
        self.assertFalse(consistent(tables()[0],o,tr))

    def test_exact_query_and_charge(self):
        p=w=o=b"\x01"
        prog=load("p",node("ask",HALT))
        table=tables()[2]
        tr=record(prog,p,w,o,table,3,4,1)
        self.assertEqual(tr,((b"\x01",b"\x01"),))
        self.assertFalse(replay(prog,p,w,((b"",b"\x01"),),3,4,1))
        self.assertFalse(replay(prog,p,w,tr,2,4,1))
        self.assertFalse(replay(prog,p,w,tr,3,3,1))
        self.assertFalse(replay(prog,p,w,tr+tr,8,8,1))

    def test_stack_limits_are_not_event_bytes(self):
        prog=load("w",node("dup",HALT))
        p=o=b""
        w=b"\x01"
        self.assertIsNone(record(prog,p,w,o,tables()[1],3,8,1))
        self.assertEqual(record(prog,p,w,o,tables()[1],3,0,3),())

    def test_all_finite_runs(self):
        r=self.r["transducer"]
        self.assertEqual(r["run_replay_cases"],37422)
        self.assertEqual(r["existential_rectangle_checks"],1386)
        self.assertEqual(r["accepted"]+r["rejected"],37422)
        self.assertGreater(r["accepted"],0)
        self.assertGreater(r["rejected"],0)
        self.assertEqual(r["mismatches"],0)

    def test_scope(self):
        for k in ("actual_script_correspondence_proved","actual_script_capacity_bound_proved",
                  "computational_security_proved","stock_consensus_candidate_established"):
            self.assertFalse(self.r[k])


if __name__=="__main__":
    unittest.main()
