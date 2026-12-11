from dataclasses import replace
import unittest

from intent_binding import (OwnerPolicy, Transaction, TxInput, TxOutput, bip143_all,
                            compact_size, fixture_transaction, prepare_intent,
                            published_vector, reject_codeseparator)


class IntentTests(unittest.TestCase):
    def setUp(self):
        self.tx, self.policy = fixture_transaction()

    def test_published_bip143_vector(self):
        self.assertTrue(published_vector()["matches"])

    def test_every_transaction_component_changes_digest(self):
        tx, p = self.tx, self.policy
        original = bip143_all(tx, 0, p.witness_script, p.funding_amount)
        changed = [replace(tx, version=1), replace(tx, locktime=1),
                   replace(tx, inputs=(replace(tx.inputs[0], index=1),)),
                   replace(tx, inputs=(replace(tx.inputs[0], txid_le=b"z" * 32),)),
                   replace(tx, inputs=(replace(tx.inputs[0], sequence=4),)),
                   replace(tx, outputs=(replace(tx.outputs[0], amount=10_001), tx.outputs[1])),
                   replace(tx, outputs=(replace(tx.outputs[0], script=b"\x51"), tx.outputs[1])),
                   replace(tx, outputs=tuple(reversed(tx.outputs)))]
        for mutation in changed:
            self.assertNotEqual(original, bip143_all(mutation, 0, p.witness_script, p.funding_amount))
        self.assertNotEqual(original, bip143_all(tx, 0, p.witness_script, p.funding_amount + 1))
        self.assertNotEqual(original, bip143_all(tx, 0, b"\x51", p.funding_amount))

    def test_policy_rejects_diversion_fee_expiry_and_funding(self):
        tx, p = self.tx, self.policy
        cases = [(replace(tx, outputs=(TxOutput(10_000, b"\x51"), tx.outputs[1])), p, 1),
                 (replace(tx, outputs=(tx.outputs[0], replace(tx.outputs[1], amount=80_000))), p, 1),
                 (replace(tx, outputs=(replace(tx.outputs[0], amount=30_000), replace(tx.outputs[1], amount=68_000))), p, 1),
                 (replace(tx, inputs=(replace(tx.inputs[0], index=1),)), p, 1),
                 (tx, p, 1001)]
        for mutated, policy, height in cases:
            with self.assertRaises(ValueError):
                prepare_intent(mutated, policy, height)

    def test_network_and_policy_are_bound(self):
        original = prepare_intent(self.tx, self.policy, 1)
        network = prepare_intent(self.tx, replace(self.policy, network_id=b"n" * 32), 1)
        policy = prepare_intent(self.tx, replace(self.policy, max_fee=2_501), 1)
        self.assertEqual(original["bip143_digest"], network["bip143_digest"])
        self.assertNotEqual(original, network)
        self.assertNotEqual(original["policy_digest"], policy["policy_digest"])

    def test_sighash_scope_is_explicit(self):
        for flag in (0, 2, 3, 0x81, True):
            with self.assertRaises(ValueError):
                bip143_all(self.tx, 0, self.policy.witness_script, 100_000, flag)

    def test_codeseparator_inside_push_is_data(self):
        reject_codeseparator(b"\x01\xab\x75\x51")
        reject_codeseparator(b"\x4c\x01\xab\x75\x51")
        for script in (b"\xab", b"\x02\xab", b"\x4d\x01"):
            with self.assertRaises(ValueError):
                reject_codeseparator(script)

    def test_duplicate_inputs_and_noncanonical_numbers(self):
        with self.assertRaises(ValueError):
            replace(self.tx, inputs=self.tx.inputs * 2).serialize_unsigned()
        with self.assertRaises(ValueError):
            replace(self.tx, inputs=(replace(self.tx.inputs[0], index=True),)).serialize_unsigned()
        with self.assertRaises(ValueError):
            replace(self.tx, outputs=(TxOutput(-1, b"\x51"),)).serialize_unsigned()

    def test_compact_size_boundaries(self):
        expected = {252: "fc", 253: "fdfd00", 65535: "fdffff", 65536: "fe00000100"}
        self.assertEqual({n: compact_size(n).hex() for n in expected}, expected)


if __name__ == "__main__":
    unittest.main()
