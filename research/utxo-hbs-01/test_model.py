import unittest
from dataclasses import replace
from model import (Chain, Coin, FixtureTree, H, Ledger, Signer, SigningError,
                   example_tx, forge, verify)


class StateLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = FixtureTree(slots=16)
        cls.attacker = FixtureTree(b"public-attacker-fixture", slots=1)

    def setUp(self):
        self.ledger = Ledger()
        self.signer = Signer(self.tree, self.ledger)
        self.tx = example_tx()
        self.coin = Coin(self.tx.network, self.tree.root, self.tx.input_amount)
        self.chain = Chain({self.tx.outpoint: self.coin})

    def test_signed_fields_reject_mutations(self):
        witness = self.signer.sign(self.tx)
        self.assertTrue(verify(self.tx, witness, self.tree.root))
        out = self.tx.outputs[0]
        mutations = [replace(self.tx, network="another-chain"),
                     replace(self.tx, outpoint="another:0"),
                     replace(self.tx, input_amount=100001),
                     replace(self.tx, sequence=1),
                     replace(self.tx, outputs=(replace(out, recipient="attacker"),)),
                     replace(self.tx, outputs=(replace(out, amount=98999),)),
                     replace(self.tx, outputs=(replace(out, successor_root=H(b"evil").hex()),)),
                     replace(self.tx, outputs=self.tx.outputs + self.tx.outputs)]
        for tx in mutations:
            with self.subTest(tx=tx):
                self.assertFalse(verify(tx, witness, self.tree.root))

    def test_leaf_and_merkle_path_binding(self):
        w = self.signer.sign(self.tx)
        self.assertFalse(verify(self.tx, replace(w, slot=1), self.tree.root))
        self.assertFalse(verify(self.tx, replace(w, path=(H(b"bad"),) + w.path[1:]), self.tree.root))
        self.assertFalse(verify(self.tx, w, H(b"another-root")))

    def test_single_disclosure_control(self):
        w = self.signer.sign(self.tx)
        target = example_tx(100, "attacker", self.attacker.root.hex())
        self.assertIsNone(forge([(self.tx, w)], target, self.tree.root))

    def test_reused_leaf_forgery_wins_first_spend(self):
        disclosures = [(example_tx(i), self.tree.raw_sign(example_tx(i), 0)) for i in range(16)]
        target = example_tx(100, "attacker", self.attacker.root.hex())
        attack = forge(disclosures, target, self.tree.root)
        self.assertIsNotNone(attack)
        self.assertTrue(verify(target, attack, self.tree.root))
        self.assertTrue(self.chain.accept(target, attack))
        self.assertFalse(self.chain.accept(*disclosures[0]))
        self.assertEqual(self.chain.coins[f"{target.txid()}:0"].root, self.attacker.root)
        child = replace(example_tx(outpoint=f"{target.txid()}:0"), input_amount=98900,
                        outputs=(replace(target.outputs[0], amount=98000),))
        self.assertTrue(self.chain.accept(child, Signer(self.attacker, Ledger()).sign(child)))

    def test_fresh_slots_block_transcript_recombination(self):
        disclosures = [(example_tx(i), self.signer.sign(example_tx(i))) for i in range(16)]
        target = example_tx(100, "attacker", self.attacker.root.hex())
        self.assertEqual(len({w.slot for _, w in disclosures}), 16)
        self.assertTrue(all(forge([d], target, self.tree.root) is None for d in disclosures))
        with self.assertRaises(ValueError):
            forge(disclosures, target, self.tree.root)

    def test_cached_retry_returns_identical_bytes(self):
        first = self.signer.sign(self.tx)
        second = self.signer.sign(self.tx)
        self.assertEqual(first.wire(), second.wire())
        self.assertEqual(len(self.ledger.burned), 1)

    def test_crash_burns_reserved_leaf(self):
        with self.assertRaises(SigningError):
            self.signer.sign(self.tx, crash_after_reserve=True)
        self.assertEqual(self.signer.sign(self.tx).slot, 1)
        self.assertEqual(len(self.ledger.burned), 2)

    def test_sequential_shared_allocation(self):
        other = Signer(self.tree, self.ledger)
        self.assertEqual(self.signer.sign(example_tx(0)).slot, 0)
        self.assertEqual(other.sign(example_tx(1)).slot, 1)

    def test_duplicate_funding_shares_signature_budget(self):
        a = self.signer.sign(self.tx)
        duplicate = example_tx(outpoint="duplicate:0")
        b = self.signer.sign(duplicate)
        self.assertEqual((a.slot, b.slot), (0, 1))
        self.chain.coins[duplicate.outpoint] = self.coin
        self.assertTrue(self.chain.accept(self.tx, a))
        self.assertTrue(self.chain.accept(duplicate, b))

    def test_reorg_keeps_burns_and_allows_cached_replay(self):
        w = self.signer.sign(self.tx)
        self.assertTrue(self.chain.accept(self.tx, w))
        self.chain.reorg(self.tx, self.coin)
        self.assertIn((self.tree.root, 0), self.ledger.burned)
        self.assertEqual(self.signer.sign(example_tx(1)).slot, 1)
        self.assertEqual(self.signer.sign(self.tx).wire(), w.wire())
        self.assertTrue(self.chain.accept(self.tx, w))

    def test_uncertain_restore_refuses_stateful_signing(self):
        restored = Signer(self.tree, Ledger(), trusted_state=False)
        with self.assertRaises(SigningError):
            restored.sign(self.tx)

    def test_budget_exhaustion(self):
        for i in range(16):
            self.signer.sign(example_tx(i))
        with self.assertRaises(SigningError):
            self.signer.sign(example_tx(16))

    def test_successor_root_starts_independent_budget(self):
        successor = FixtureTree(b"public-fresh-successor", slots=1)
        tx = example_tx(successor_root=successor.root.hex())
        self.assertTrue(self.chain.accept(tx, self.signer.sign(tx)))
        child = replace(example_tx(outpoint=f"{tx.txid()}:0"), input_amount=99000,
                        outputs=(replace(tx.outputs[0], amount=98000),))
        w = Signer(successor, self.ledger).sign(child)
        self.assertEqual(w.slot, 0)
        self.assertTrue(self.chain.accept(child, w))

    def test_tree_configuration_domain_separates_keys(self):
        small = FixtureTree(slots=1)
        self.assertNotEqual(small.public_keys[0], self.tree.public_keys[0])

    def test_overspend_rejected_despite_valid_signature(self):
        tx = replace(self.tx, outputs=(replace(self.tx.outputs[0], amount=100001),))
        self.assertFalse(self.chain.accept(tx, self.signer.sign(tx)))

    def test_replaced_parent_rebinds_child_with_fresh_slot(self):
        successor = FixtureTree(b"public-replacement-child", slots=4)
        parent_a = example_tx(successor_root=successor.root.hex())
        parent_b = replace(parent_a, sequence=1)
        child_a = replace(example_tx(outpoint=f"{parent_a.txid()}:0"), input_amount=99000,
                          outputs=(replace(parent_a.outputs[0], amount=98000),))
        child_b = replace(child_a, outpoint=f"{parent_b.txid()}:0")
        signer = Signer(successor, self.ledger)
        a, b = signer.sign(child_a), signer.sign(child_b)
        self.assertEqual((a.slot, b.slot), (0, 1))
        self.assertFalse(verify(child_b, a, successor.root))
        self.assertTrue(verify(child_b, b, successor.root))
        chain_a = Chain({parent_a.outpoint: self.coin})
        chain_b = Chain({parent_b.outpoint: self.coin})
        self.assertTrue(chain_a.accept(parent_a, self.signer.sign(parent_a)))
        self.assertTrue(chain_b.accept(parent_b, self.signer.sign(parent_b)))
        self.assertTrue(chain_a.accept(child_a, a))
        self.assertTrue(chain_b.accept(child_b, b))


if __name__ == "__main__":
    unittest.main()
