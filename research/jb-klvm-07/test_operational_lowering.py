import unittest
from operational_lowering import (
    P,O,X,Y,ALL,TRUE,FALSE,HALT,ABORT,run,lower,paths,path_holds,
    evaluate,report,existential_relation,best_placement,deps
)


class OperationalLoweringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=report()

    def test_underflow(self):
        for p in (HALT,("dup",HALT),("swap",HALT),("guard",HALT),("both",HALT)):
            for env in ALL:
                self.assertFalse(run(p,env))
                self.assertFalse(evaluate(lower(p),env))

    def test_abort_is_not_false_value(self):
        # Negating a normal false result can succeed; an abort cannot.
        aborted=("push",False,("observe",(None,None,None,None),("neg",HALT)))
        normal=("push",False,("observe",(False,False,False,False),("neg",HALT)))
        for env in ALL:
            self.assertFalse(run(aborted,env))
            self.assertFalse(evaluate(lower(aborted),env))
            self.assertTrue(run(normal,env))
            self.assertTrue(evaluate(lower(normal),env))

    def test_discarding_result_preserves_abort(self):
        p=("read",X,("observe",(None,None,None,None),("drop",("push",True,HALT))))
        for env in ALL:
            self.assertFalse(run(p,env))
            self.assertFalse(evaluate(lower(p),env))

    def test_branch_and_reuse(self):
        p=("read",X,("dup",("guard",("branch",("read",P,HALT),ABORT))))
        for env in ALL:
            self.assertEqual(run(p,env),env[X] and env[P])
            self.assertEqual(evaluate(lower(p),env),env[X] and env[P])
            self.assertEqual(any(path_holds(s,env) for s in paths(lower(p))),env[X] and env[P])

    def test_eligibility_and_joint_guard(self):
        p=("read",P,("read",O,("both",HALT)))
        cases=paths(("both",FALSE,lower(p)))
        self.assertFalse(any(path_holds(s,env) for s in cases for env in ALL))
        self.assertIsNone(best_placement([deps(("branch",("read",P),("read",O),FALSE))],{X:1,Y:1}))

    def test_exhaustive_finite_models(self):
        r=self.r
        self.assertEqual(r["fixture_programs"],1660)
        self.assertEqual(r["environment_checks"],26560)
        self.assertEqual(r["lowering_mismatches"],0)
        self.assertEqual(r["factorization_mismatches"],0)
        self.assertEqual(r["separated_paths"]+r["joint_paths"],r["paths_total"])
        self.assertEqual(r["structurally_certified_programs"]+r["programs_with_unclassified_joint_paths"],1660)
        self.assertGreater(r["structurally_certified_programs"],0)
        self.assertGreater(r["programs_with_unclassified_joint_paths"],0)

    def test_scope(self):
        for key in ("actual_script_correspondence_proved","actual_script_capacity_bound_proved",
                    "computational_security_proved","stock_consensus_candidate_established"):
            self.assertFalse(self.r[key])


if __name__=="__main__":
    unittest.main()
