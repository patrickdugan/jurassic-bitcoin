#!/usr/bin/env python3
"""Unit & receipt-integrity tests for HBS-14 dedicated Spartan-WHIR authorization circuit."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
HBS_ROOT = HERE.parent
RECEIPTS = HERE / "receipts"


class TestHbs14WhirAuth(unittest.TestCase):
    def test_v1_oracle_parity_and_controls(self) -> None:
        v1 = json.loads((RECEIPTS / "hbs14-v1-receipt.json").read_text(encoding="utf-8"))
        rel = json.loads((HBS_ROOT / "relation-receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(v1["backend"]["commit"], "14d6da4211eda59e65cfd0af5e2dcd89d523edc3")
        self.assertEqual(v1["backend"]["max_security_bits"], 123)
        self.assertTrue(v1["backend"]["requested_128bit_rejected_with_security_above_maximum"])

        # Exact statement parity across all 3 sequential transitions
        self.assertEqual(len(v1["sequential_transitions"]), 3)
        for tr, expected in zip(v1["sequential_transitions"], rel["positive"]):
            self.assertEqual(tr["statement"], expected["statement"])
            self.assertEqual(tr["before_root"], expected["before"])
            self.assertEqual(tr["after_root"], expected["after"])
            self.assertEqual(tr["batch_digest"], expected["batch"])
            self.assertTrue(tr["proof_100b_direct"]["verified"])
            self.assertTrue(tr["proof_100b_direct"]["wrong_public_input_rejected"])
            self.assertTrue(tr["proof_100b_direct"]["mutated_instance_rejected"])
            self.assertTrue(tr["proof_116b_direct"]["verified"])
            self.assertTrue(tr["proof_116b_direct"]["wrong_public_input_rejected"])

        # Step 2 full-ZK control
        self.assertTrue(v1["sequential_transitions"][1]["proof_100b_full_zk"]["verified"])
        self.assertTrue(v1["sequential_transitions"][1]["proof_100b_full_zk"]["wrong_public_input_rejected"])

        # Cross-step proof substitution rejected
        self.assertTrue(v1["proof_substitution_rejected"])

        # All 24 prepared mutations + 3 additional circuit controls rejected
        neg = v1["negative_controls"]
        self.assertGreaterEqual(len(neg), 27)
        for item in neg:
            self.assertTrue(item["rejected"], f"negative control not rejected: {item['name']}")

        # In-circuit WOTS auth arm
        auth_trs = v1["in_circuit_auth_arm"]["transitions"]
        self.assertEqual(len(auth_trs), 3)
        for tr in auth_trs:
            self.assertTrue(tr["proof_100b_direct"]["verified"])
            self.assertTrue(tr["forged_wots_rejected"])
            self.assertTrue(tr["wrong_actor_key_rejected"])
        self.assertTrue(auth_trs[2]["replayed_wots_rejected"])

    def test_split_verifier_receipt(self) -> None:
        sv = json.loads((RECEIPTS / "split-verifier-receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(len(sv["sequential_verified_steps"]), 3)
        for st in sv["sequential_verified_steps"]:
            self.assertTrue(st["verified"])
        self.assertEqual(sv["negative_controls_count"], 10)
        for name, item in sv["negative_controls"].items():
            self.assertTrue(item["rejected"], f"split control failed: {name}")

    def test_v2_sparse_scaling_and_honesty_boundary(self) -> None:
        v2 = json.loads((RECEIPTS / "hbs14-v2-scaling-receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(len(v2["negative_controls"]), 10)
        for c in v2["negative_controls"]:
            self.assertTrue(c["rejected"])
        self.assertTrue(v2["fold_continuity_negative_control_rejected"])
        self.assertEqual([r["batch_size"] for r in v2["direct_monolithic_rows"]], [1, 16, 32, 64, 256])
        for r in v2["direct_monolithic_rows"]:
            self.assertTrue(r["proof_100b_direct"]["verified"])
            self.assertTrue(r["proof_116b_direct"]["verified"])
        rows_100 = [r for r in v2["binary_tree_rows"] if r["security_bits"] == 100]
        rows_116 = [r for r in v2["binary_tree_rows"] if r["security_bits"] == 116]
        self.assertEqual([r["batch_size"] for r in rows_100], [64, 256, 1024, 8192])
        self.assertEqual([r["batch_size"] for r in rows_116], [64, 256, 1024, 8192])
        self.assertFalse(v2["honesty_boundary"]["in_circuit_recursive_whir_verifier_arithmetized"])
        for r in v2["binary_tree_rows"]:
            self.assertTrue(r["verified_all_tree_proofs"])

    def test_garbled_verifier_receipt(self) -> None:
        gb = json.loads((RECEIPTS / "hbs14-garbled-verifier-receipt.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(gb["fixtures"]), 2)
        for fx in gb["fixtures"]:
            self.assertTrue(fx["execute_honest_accept"])
            self.assertTrue(fx["execute_tampered_proof_reject"])
            self.assertTrue(fx["execute_wrong_pi_reject"])
            self.assertTrue(fx["garble_eval_honest_accept"])
            self.assertTrue(fx["garble_eval_tampered_reject"])
            self.assertGreater(fx["nonfree_gates"], 0)
            self.assertGreater(fx["garbled_ciphertext_bytes"], 0)

    def test_gpu_cuda_primitive_receipt(self) -> None:
        gpu = json.loads((RECEIPTS / "hbs14-gpu-cuda-receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(len(gpu["ntt_benchmarks"]), 4)
        for row in gpu["ntt_benchmarks"]:
            self.assertTrue(row["bit_exact_cpu_match"])
            self.assertTrue(row["roundtrip_intt_ok"])
        for row in gpu["poseidon2_merkle_benchmarks"]:
            self.assertTrue(row["bit_exact_root_match"])
        for row in gpu["pow_grinding_benchmarks"]:
            self.assertTrue(row["cpu_verified"])


if __name__ == "__main__":
    unittest.main()
