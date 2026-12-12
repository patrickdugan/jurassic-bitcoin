#!/usr/bin/env python3
"""Unit & receipt-integrity tests for HBS-13 ordered PBFT service and 16/64-leaf leases."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
RECEIPT = HERE / "hbs13-service-receipt.json"


class TestHbs13Service(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        assert RECEIPT.is_file(), f"missing {RECEIPT}"
        cls.data = json.loads(RECEIPT.read_text(encoding="utf-8"))

    def test_reconfiguration_chain_and_controls(self) -> None:
        d = self.data
        self.assertEqual(d["schema"], "hbs13-ordered-bft-service-receipt")
        self.assertEqual(d["signature_scheme"], "ML-DSA-44")
        self.assertEqual(d["final_epoch"], 3)
        self.assertEqual(len(d["reconfiguration_chain"]), 3)
        self.assertTrue(d["all_controls_passed"])
        self.assertGreaterEqual(len(d["controls"]), 22)
        for name, passed in d["controls"].items():
            self.assertTrue(passed, f"control failed: {name}")

    def test_strict_cancel_vs_relaxed_retire_distinction(self) -> None:
        fences = self.data["separate_fence_receipts"]
        strict = fences["strict_cancellation_receipt"]
        relaxed = fences["relaxed_irreversible_retirement_receipt"]
        self.assertEqual(strict["receipt_kind"], "strict_cancellation")
        self.assertTrue(strict["blocks_cached_replay"])
        self.assertFalse(strict["retracts_previously_issued_signature"])
        self.assertEqual(relaxed["receipt_kind"], "relaxed_irreversible_retirement")
        self.assertEqual(relaxed["previous_state"], "pending")
        self.assertTrue(relaxed["permanently_consumed"])
        self.assertFalse(relaxed["promises_inflight_cancellation"])

    def test_direct_profiles_and_restricted_material(self) -> None:
        profs = self.data["direct_profiles_exercised"]
        p20 = profs["20_chain_direct"]
        p16 = profs["16_chain_direct"]
        self.assertEqual(p20["wire_bytes_at_16_leaves"], 402)
        self.assertEqual(p20["lease_size"], 16)
        self.assertEqual(p20["restricted_secret_bytes_per_leaf"], 16 * (1 + 20))
        self.assertEqual(p16["wire_bytes_at_16_leaves"], 338)
        self.assertEqual(p16["lease_size"], 64)
        self.assertEqual(p16["restricted_secret_bytes_per_leaf"], 16 * (1 + 16))

    def test_hardware_qualification_boundary(self) -> None:
        hp = self.data["hardware_probe"]
        self.assertFalse(hp["hardware_qualification"])
        self.assertEqual(hp["probe_mode"], "READ_ONLY_ZERO_DEVICE_WRITES")
        self.assertGreaterEqual(len(hp["hardware_prerequisites_for_non_clonable_state"]), 4)

    def test_measured_service_costs_monotonic_quorum(self) -> None:
        m = self.data["measured_service_costs_by_config"]
        self.assertEqual(m["N4_Q3_f1"]["quorum_commit_sig_bytes"], 3 * 2420)
        self.assertEqual(m["N7_Q5_f2"]["quorum_commit_sig_bytes"], 5 * 2420)
        self.assertEqual(m["N10_Q7_f3"]["quorum_commit_sig_bytes"], 7 * 2420)
        self.assertLess(m["N4_Q3_f1"]["mean_cert_verify_ms"], m["N7_Q5_f2"]["mean_cert_verify_ms"])
        self.assertLess(m["N7_Q5_f2"]["mean_cert_verify_ms"], m["N10_Q7_f3"]["mean_cert_verify_ms"])


if __name__ == "__main__":
    unittest.main()
