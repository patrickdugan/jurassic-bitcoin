import unittest
from dependency_separator import (
    P,O,X,Y,deps,semantic_deps,best_placement,best_separator,
    report,exact_relation,factored_relation
)


class DependencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=report()

    def test_branch_dependency(self):
        e=("branch",("read",P),("read",X),("read",Y))
        self.assertEqual(deps(e),{P,X,Y})
        self.assertEqual(semantic_deps(e),{P,X,Y})
        e=("branch",("read",P),("read",X),("read",X))
        self.assertEqual(deps(e),{P,X})
        self.assertEqual(semantic_deps(e),{X})

    def test_expression_audit(self):
        r=self.r["expression_audit"]
        self.assertEqual(r["expressions"],264)
        self.assertEqual(r["environment_checks"],4224)
        self.assertGreater(r["strict_syntactic_overapproximations"],0)
        self.assertEqual(r["mismatches"],0)

    def test_neutral_factor_and_weighted_cut(self):
        f=({P,X},{X,Y},{Y,O})
        self.assertEqual(best_placement(f,{X:3,Y:1})[2],(Y,))
        self.assertEqual(best_separator(f,{X:3,Y:1}),(1,1,(Y,)))
        self.assertEqual(best_placement(f,{X:1,Y:3})[2],(X,))
        self.assertEqual(best_separator(f,{X:1,Y:3}),(1,1,(X,)))
        self.assertIsNone(best_separator(({P,O,X},),{X:1,Y:1}))

    def test_all_support_families(self):
        r=self.r["structural_audit"]
        self.assertEqual(r["support_families"],32768)
        self.assertEqual(r["structurally_separable"],2048)
        self.assertEqual(r["joint_factor_families"],30720)
        self.assertEqual(r["additional_weighted_checks"],4096)

    def test_tables(self):
        r=self.r["factorized_table_audit"]
        self.assertEqual(r["table_triples"],4096)
        self.assertEqual(r["shared_boolean_slots"],1)
        self.assertEqual(r["mismatches"],0)

    def test_joint_factor_requires_separate_analysis(self):
        f=({P,O},)
        self.assertIsNone(best_placement(f,{X:1,Y:1}))
        self.assertIsNone(best_separator(f,{X:1,Y:1}))
        # Conservative rejection is not an expressiveness obstruction:
        # the syntactically joint branch below has no semantic dependence on O.
        e=("branch",("read",O),("read",P),("read",P))
        self.assertEqual(deps(e),{P,O})
        self.assertEqual(semantic_deps(e),{P})

    def test_scope(self):
        for k in ("actual_script_correspondence_proved","actual_script_capacity_bound_proved",
                  "computational_security_proved","stock_consensus_candidate_established"):
            self.assertFalse(self.r[k])


if __name__=="__main__":
    unittest.main()
