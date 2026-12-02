import hashlib
import itertools
import json
import unittest
from fractions import Fraction

from gym import HERE, DesignEnv, campaign, evaluate, pareto, sample, spaces
from scenarios import economics, visibility

ROW = dict(stages=3, table=6, select=2, menu=2)


class ResearchGym(unittest.TestCase):
    def test_finite_subset_spaces(self):
        self.assertEqual(spaces(ROW, 4), [4,15,6])
        with self.assertRaises(ValueError):
            spaces(dict(ROW, select=4), 4)

    def test_exhaustive_joint(self):
        for visible in [(), (1,), (0,1,2)]:
            p = evaluate(ROW, domain=4, outsourced=visible)["joint"]
            accepted = sum(all(label < (2 if i in visible else 1) for i, label in enumerate(labels))
                           for labels in itertools.product(range(4), repeat=3))
            self.assertEqual(p, Fraction(accepted, 64))

    def test_correlated_negative_control(self):
        support = [(0,0), (1,1)]
        self.assertEqual(Fraction(sum(x*y for x,y in support),2), Fraction(1,2))
        self.assertNotEqual(Fraction(1,2), Fraction(1,2)**2)

    def test_exhaustion_and_restart(self):
        r = dict(stages=2, table=1, select=1, menu=1)
        # First stage: two draws at p=1/2. Second: one draw. Success=3/8.
        self.assertEqual(evaluate(r, domain=2)["honest"], 6)
        self.assertEqual(evaluate(r, domain=2)["pass_per_attempt"], Fraction(3,8))
        all_pass = evaluate(dict(r, menu=2), domain=2)
        self.assertEqual(all_pass["honest"], 2)

    def test_exposure_saturates(self):
        base = evaluate(ROW, domain=4)["joint"]
        more = evaluate(ROW, domain=4, extra=2, outsourced=[0,1,2])["joint"]
        self.assertLess(base, more)
        self.assertLessEqual(more, 1)
        with self.assertRaises(ValueError):
            evaluate(ROW, outsourced=[3])

    def test_pareto_tradeoffs(self):
        def row(work, size):
            return dict(opcodes=4, script_bytes=size, honest=work, joint=Fraction(1,16))
        a,b,c = row(10,10),row(11,9),row(11,11)
        self.assertEqual(pareto([a,b,c]), [a,b])

    def test_action_constraints(self):
        env = DesignEnv([dict(ROW, opcodes=202, script_bytes=100, stack_items=10)])
        self.assertEqual(env.step(0)[1], 0)
        with self.assertRaises(ValueError):
            env.step(-1)

    def test_receipts(self):
        recorded = json.loads((HERE/"frontier.json").read_text())
        self.assertEqual(json.loads(json.dumps(campaign(), default=str)), recorded)
        r = recorded["fastest"]
        mc = sample(r)
        self.assertLess(abs(mc["mean"]-float(Fraction(r["honest"]))), 4*mc["standard_error"])
        self.assertEqual(len(recorded["frontier"]), 42)

    def test_visibility(self):
        one, full = visibility((1,1,1)), visibility((12,16,16))
        self.assertAlmostEqual(one["ideal_grover_bits"], 64.054, places=3)
        self.assertAlmostEqual(full["ideal_grover_bits"], 58.261, places=3)
        self.assertGreater(one["expected_pins"], full["expected_pins"])

    def test_fee_gate(self):
        closed = economics(.1, 2, 4, 5, 10**8, .05, .01)
        self.assertIsNone(closed["expected_final_hours"])
        self.assertEqual(closed["p_first_by_deadline"], 0)
        open_ = economics(.1, 2, 4, 2, 10**8, .05, 0)
        self.assertAlmostEqual(open_["expected_final_hours"], 1/.6)

    def test_spend_identity_and_qpu_totals(self):
        raw = bytes.fromhex((HERE/"fixtures/v1-spend.hex").read_text().strip())
        self.assertEqual(len(raw), 1508)
        self.assertEqual(hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex(),
                         "0b2b0ea10d58adf4e35e6010ad345d53ff0c40b75ef0c9b5d6082223b1611757")
        qpu = json.loads((HERE/"qpu_receipt.json").read_text())
        self.assertTrue(all(sum(count.values()) == 512 for count in qpu["counts"].values()))
        self.assertLessEqual(qpu["quantum_seconds"], qpu["max_execution_seconds"])
