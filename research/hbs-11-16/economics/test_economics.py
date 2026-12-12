#!/usr/bin/env python3
"""Unit & determinism tests for HBS-15 lease & proof economics."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
RECEIPT = HERE / "hbs15-economics-receipt.json"


class TestHbs15Economics(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        assert RECEIPT.is_file(), f"missing {RECEIPT}"
        cls.data = json.loads(RECEIPT.read_text(encoding="utf-8"))

    def test_historical_baseline_reproduced_exactly(self) -> None:
        hb = self.data["proof_backed_batch_and_amortization"]["historical_baseline_reproduced"]
        self.assertEqual(hb["batch_size"], 256)
        self.assertAlmostEqual(hb["exact_per_item_bytes"], 397.17578125, places=6)
        self.assertEqual(hb["per_item_bytes"], 397.18)

    def test_leases_dominate_persig_on_latency_bandwidth_and_outage_availability(self) -> None:
        hl = self.data["headline_comparisons"]["n4_402B_5pct_churn"]
        ps, l16, l64, l256 = hl["per_sig"], hl["lease_16"], hl["lease_64"], hl["lease_256_stranded_control"]
        self.assertGreater(ps["latency_p50_ms"], l16["latency_p50_ms"] * 4.0)
        self.assertGreater(ps["service_bandwidth_bytes_per_spend"], l16["service_bandwidth_bytes_per_spend"] * 10.0)
        self.assertGreater(l16["service_bandwidth_bytes_per_spend"], l64["service_bandwidth_bytes_per_spend"])
        self.assertGreater(l16["recovery_availability_under_2pct_outage_pct"], ps["recovery_availability_under_2pct_outage_pct"])
        self.assertGreater(l64["recovery_availability_under_2pct_outage_pct"], l16["recovery_availability_under_2pct_outage_pct"])
        # Stranded capacity grows monotonically with lease size (256-leaf control demonstrates stranding penalty!)
        self.assertLess(l16["stranded_leaves_total_pct_of_allocated"], l64["stranded_leaves_total_pct_of_allocated"])
        self.assertLess(l64["stranded_leaves_total_pct_of_allocated"], l256["stranded_leaves_total_pct_of_allocated"])

    def test_proof_backed_scaling_and_honesty_boundary(self) -> None:
        rows = {r["batch_size_B"]: r for r in self.data["proof_backed_batch_and_amortization"]["proof_backed_batch_scaling"]}
        for b in (1, 16, 32, 64, 256):
            self.assertIn("direct_spartan_whir_measured", rows[b])
        for b in (64, 256, 1024, 8192):
            tr = rows[b]["chunked_tree_spartan_whir_100b"]
            self.assertFalse(tr["in_circuit_recursive_verifier_arithmetized"])
            self.assertGreater(tr["non_recursive_full_tree_per_item_bytes"], tr["MODELED_if_genuine_recursive_root_only_per_item_bytes"])
        # Shared-proof + 16-leaf lease at W=256 beats 7,856 B SLH-DSA by >10x
        sw = self.data["proof_backed_batch_and_amortization"]["shared_proof_multi_wallet_amortization"]
        w256_l16 = next(r for r in sw if r["independent_wallets_W"] == 256 and r["lease_size_L"] == 16)
        self.assertGreater(w256_l16["savings_vs_7856B_slh_dsa_402B_x"], 10.0)


if __name__ == "__main__":
    unittest.main()
