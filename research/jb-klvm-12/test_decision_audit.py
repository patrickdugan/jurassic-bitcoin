import copy
import json
import unittest
from decision_audit import LEDGER, validate, report, verify_bytes, git_blob


class DecisionAuditTests(unittest.TestCase):
    def setUp(self):
        self.d=json.loads(LEDGER.read_text())

    def test_complete_ledger(self):
        self.assertTrue(validate(self.d))
        r=report(self.d)
        self.assertEqual(r["lane_count"],4)
        self.assertEqual(r["source_pins"],8)
        self.assertEqual(r["gate_classifications"],36)
        self.assertEqual(r["prior_hosted_ci_runs_inspected"],5)

    def test_unproven_simulation_not_promoted(self):
        self.d["lanes"][0]["gates"]["justified_history_kernels_or_simulator"]="supported_for_scope"
        with self.assertRaises(ValueError):
            validate(self.d)

    def test_negative_fixture_evidence_retained(self):
        self.d["lanes"][0]["gates"]["actual_output_binding"]="fixture_only"
        with self.assertRaises(ValueError):
            validate(self.d)

    def test_universal_impossibility_not_inferred(self):
        self.d["decision"]["stock_universal_impossibility"]="PROVED"
        with self.assertRaises(ValueError):
            validate(self.d)

    def test_missing_gate_rejected(self):
        del self.d["lanes"][2]["gates"]["proof_provenance"]
        with self.assertRaises(ValueError):
            validate(self.d)

    def test_pinned_source_verification(self):
        data=b"abstract evidence fixture\n"
        s={"id":"toy","blob":git_blob(data),"anchors":["evidence fixture"]}
        self.assertEqual(verify_bytes(s,data)["anchors_checked"],1)
        with self.assertRaises(ValueError):
            verify_bytes(s,data+b"x")
        s["anchors"]=["missing"]
        with self.assertRaises(ValueError):
            verify_bytes(s,data)

    def test_scope(self):
        r=report(self.d)
        self.assertFalse(r["source_bytes_reverified"])
        self.assertFalse(r["new_cryptographic_proof"])
        self.assertFalse(r["native_fixtures_rerun"])


if __name__=="__main__":
    unittest.main()
