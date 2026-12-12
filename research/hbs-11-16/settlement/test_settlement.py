#!/usr/bin/env python3
"""Unit & receipt-integrity tests for HBS-16 Bitcoin Core 31.1 settlement & ECC retirement study."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
RECEIPT = HERE / "hbs16-settlement-receipt.json"


class TestHbs16Settlement(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        assert RECEIPT.is_file(), f"missing {RECEIPT}"
        cls.data = json.loads(RECEIPT.read_text(encoding="utf-8"))

    def test_stock_core_and_ecc_bypass_controls(self) -> None:
        d = self.data
        self.assertEqual(d["schema"], "hbs16-settlement-ecc-retirement-receipt")
        self.assertEqual(d["pins"]["bitcoin_core_version"], 310100)
        self.assertTrue(d["ecc_bypass_empirically_confirmed"])
        spends = {s["label"]: s for s in d["isolated_core31_spends"]}
        self.assertEqual(spends["host_gated_p2wpkh_direct_402B"]["external_hbs_bytes"], 402)
        self.assertEqual(spends["host_gated_p2wpkh_direct_338B"]["external_hbs_bytes"], 338)
        self.assertTrue(spends["host_gated_p2wpkh_direct_402B"]["external_tamper_rejected"])
        self.assertTrue(spends["host_gated_p2wpkh_direct_338B"]["external_tamper_rejected"])
        self.assertTrue(spends["ecc_bypass_without_hbs_auth"]["core_block_mined"])
        self.assertFalse(spends["ecc_bypass_without_hbs_auth"]["consensus_enforces_hbs"])

    def test_segwit_v2_and_pure_hashlock_controls(self) -> None:
        v2 = self.data["stock_core31_segwit_v2_p2mr_control"]
        self.assertTrue(v2["p2mr_funding_mined"])
        self.assertFalse(v2["empty_witness_spend_relay_allowed"])
        self.assertTrue(v2["empty_witness_spend_consensus_block_accepted"])

        hl = self.data["pure_hashlock_p2wsh_control"]
        self.assertFalse(hl["uses_ecc_or_checksig"])
        self.assertTrue(hl["wrong_preimage_rejected"])
        self.assertTrue(hl["destination_redirection_with_same_preimage_accepted"])

    def test_unverified_designation_preserved(self) -> None:
        w = self.data["espressovm_pqsb_reduced_wrappers"]
        self.assertEqual(w["cryptographic_qualification"], "UNVERIFIED")
        self.assertTrue(w["uses_op_checksig_for_tx_binding"])
        self.assertEqual(w["controls_count"], 19)
        self.assertGreaterEqual(len(w["outstanding_obligations"]), 3)
        self.assertEqual(self.data["qualification_boundaries"]["espressovm_reduced_wrappers_status"], "UNVERIFIED")
        self.assertFalse(self.data["qualification_boundaries"]["experimental_native_pq_active_in_core"])
        self.assertFalse(self.data["qualification_boundaries"]["stock_core_enforces_pq_or_hbs"])

    def test_experimental_native_pq_weight_ordering(self) -> None:
        comp = {c["profile"]: c for c in self.data["experimental_native_pq_comparisons"]}
        for entry in comp.values():
            self.assertFalse(entry["active_in_stock_bitcoin_core_31_1"])
            self.assertEqual(entry["consensus_engine"], "EXPERIMENTAL_ISOLATED_PQ_CONSENSUS_PROTOTYPE_NOT_BITCOIN_CORE")
            self.assertEqual(entry["ecc_keys_present"], 0)
        self.assertEqual(comp["direct_20_chain_402B_at_16leaves"]["weight_units"], 968)
        self.assertEqual(comp["direct_16_chain_338B_at_16leaves"]["weight_units"], 904)
        self.assertLess(comp["direct_16_chain_338B_at_16leaves"]["weight_units"], comp["direct_20_chain_402B_at_16leaves"]["weight_units"])
        self.assertLess(comp["direct_20_chain_402B_at_16leaves"]["weight_units"], comp["imported_espressovm15_stateless_slh_dsa_128s_7856B"]["weight_units"])


if __name__ == "__main__":
    unittest.main()
