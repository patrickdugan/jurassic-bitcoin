import itertools
import unittest
from fractions import Fraction
from assumption_audit import acceptance_counts, expected_trials, bounded_trials, coverage_bounds, quota_check

class AssumptionTests(unittest.TestCase):
    def test_equal_counts_equal_work(self):
        for n in range(1,8):
            vectors = tuple(itertools.product((False,True),repeat=n))
            for a in vectors:
                for b in vectors:
                    c,total=acceptance_counts((a,b))
                    if c[0]==c[1]:
                        self.assertEqual(expected_trials(c[0],total),expected_trials(c[1],total))
                        for budget in (0,1,3,7):
                            self.assertEqual(bounded_trials(c[0],total,budget),
                                             bounded_trials(c[1],total,budget))

    def test_publicness_alone_does_not_imply_uniformity(self):
        counts,n=acceptance_counts(((True,True),(False,False)))
        self.assertEqual(expected_trials(counts[0],n),Fraction(1))
        self.assertIsNone(expected_trials(counts[1],n))
        self.assertEqual(bounded_trials(counts[1],n,10),10)

    def test_bounded_expectation(self):
        self.assertEqual(bounded_trials(1,2,3),Fraction(7,4))
        self.assertEqual(bounded_trials(0,2,3),3)
        self.assertEqual(bounded_trials(2,2,3),1)

    def test_coverage_is_exact(self):
        cases=0
        for group_count in (1,2,3):
            for sizes in itertools.product(range(1,4),repeat=group_count):
                for h in range(sum(sizes)+1):
                    possibilities=[xs for xs in itertools.product(*(range(s+1) for s in sizes)) if sum(xs)==h]
                    actual=tuple(min(x[i] for x in possibilities) for i in range(group_count))
                    predicted=coverage_bounds(sizes,h)
                    self.assertEqual(predicted["minimum_each"],actual)
                    self.assertEqual(predicted["every_group_required"],all(minimum>0 for minimum in actual))
                    cases+=1
        self.assertGreater(cases,200)

    def test_quotas_require_explicit_enforcement(self):
        self.assertFalse(coverage_bounds((18,18,18),8)["every_group_required"])
        self.assertTrue(quota_check((18,18,18),(1,1,1),8)["all_groups_mandatory"])
        self.assertFalse(quota_check((18,18,18),(3,3,3),8)["feasible"])
        self.assertFalse(quota_check((18,18,18),(1,0,1),8)["all_groups_mandatory"])

    def test_invalid_inputs(self):
        for args in (((),0),((0,1),1),((1,2),4),((1,2),-1)):
            with self.assertRaises(ValueError): coverage_bounds(*args)
        with self.assertRaises(ValueError): quota_check((2,3),(3,1),3)
        with self.assertRaises(ValueError): acceptance_counts(((True,),()))
        with self.assertRaises(ValueError): expected_trials(3,2)

if __name__=="__main__":
    unittest.main()
