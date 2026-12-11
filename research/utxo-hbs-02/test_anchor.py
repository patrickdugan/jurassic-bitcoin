import threading
import unittest
from dataclasses import replace
from anchor import Anchor, AnchorError, H, HostMap, KeyState, SimulatedCrash, StaleProof, anchor_experiment


class AnchorTests(unittest.TestCase):
    def setUp(self):
        self.host = HostMap([KeyState(0, H(b"key-a"), 4), KeyState(1, H(b"key-b"), 4)])
        self.anchor = Anchor.from_host(self.host)
        self.calls = []
        self.intent = H(b"intent")

    def probe(self, key, counter, intent):
        self.calls.append((key, counter, intent))
        self.assertEqual(self.anchor.root, self.host.root)
        return H(key + counter.to_bytes(8, "big") + intent)

    def test_commit_precedes_callback_and_binds_intent(self):
        before = self.anchor.root
        self.anchor.sign(self.host, 0, self.intent, self.probe)
        self.assertNotEqual(before, self.anchor.root)
        self.assertEqual(self.host.states[0].counter, 1)
        self.assertEqual(self.calls, [(H(b"key-a"), 0, self.intent)])

    def test_host_only_rollback_fails_before_callback(self):
        old = self.host.clone()
        self.anchor.sign(self.host, 0, self.intent, self.probe)
        with self.assertRaises(StaleProof):
            self.anchor.sign(old, 0, H(b"new"), self.probe)
        self.assertEqual(len(self.calls), 1)

    def test_leaf_fields_are_committed(self):
        state, proof = self.host.open(0)
        for mutation in (replace(state, key_id=H(b"other")), replace(state, index=1),
                         replace(state, capacity=5), replace(state, counter=1), replace(state, disabled=True)):
            with self.subTest(state=mutation), self.assertRaises(StaleProof):
                self.anchor.authorize(mutation, proof, self.intent, self.probe)
        self.assertEqual(self.calls, [])

    def test_merkle_sibling_tampering_rejected(self):
        state, proof = self.host.open(0)
        with self.assertRaises(StaleProof):
            self.anchor.authorize(state, (H(b"tampered"),), self.intent, self.probe)

    def test_proof_encoding_and_depth_rejected(self):
        state, proof = self.host.open(0)
        for path in ((), proof + proof, (b"x" * 31,)):
            with self.subTest(path=path), self.assertRaises(StaleProof):
                self.anchor.authorize(state, path, self.intent, self.probe)
        self.assertEqual(self.calls, [])

    def test_index_outside_tree_rejected(self):
        state, proof = self.host.open(0)
        with self.assertRaises(StaleProof):
            self.anchor.authorize(replace(state, index=2), proof, self.intent, self.probe)

    def test_duplicate_key_family_provisioning_rejected(self):
        with self.assertRaises(ValueError):
            HostMap([KeyState(0, H(b"a"), 4), KeyState(1, H(b"a"), 4)])

    def test_invalid_counter_bounds_rejected(self):
        for counter in (-1, 5, True):
            with self.subTest(counter=counter), self.assertRaises(ValueError):
                replace(self.host.states[0], counter=counter)

    def test_exhaustion_fails_before_callback(self):
        for i in range(4):
            self.anchor.sign(self.host, 0, H(bytes([i])), self.probe)
        with self.assertRaises(AnchorError):
            self.anchor.sign(self.host, 0, self.intent, self.probe)
        self.assertEqual([row[1] for row in self.calls], [0, 1, 2, 3])

    def test_committed_disabled_key_refuses_signing(self):
        host = HostMap([KeyState(0, H(b"disabled"), 4, disabled=True)])
        with self.assertRaises(AnchorError):
            Anchor.from_host(host).sign(host, 0, self.intent, self.probe)
        self.assertEqual(self.calls, [])

    def test_callback_failure_burns_reservation(self):
        def broken(*args):
            raise RuntimeError("backend failed")
        with self.assertRaises(RuntimeError):
            self.anchor.sign(self.host, 0, self.intent, broken)
        self.anchor.sign(self.host, 0, self.intent, self.probe)
        self.assertEqual(self.calls[0][1], 1)

    def test_crash_after_anchor_leaves_stale_host(self):
        with self.assertRaises(SimulatedCrash):
            self.anchor.sign(self.host, 0, self.intent, self.probe, "after_anchor")
        self.assertEqual(self.host.states[0].counter, 0)
        with self.assertRaises(StaleProof):
            self.anchor.sign(self.host, 0, self.intent, self.probe)
        self.assertEqual(self.calls, [])

    def test_crash_after_host_update_consumes_leaf(self):
        with self.assertRaises(SimulatedCrash):
            self.anchor.sign(self.host, 0, self.intent, self.probe, "after_host")
        self.anchor.sign(self.host, 0, self.intent, self.probe)
        self.assertEqual(self.calls[0][1], 1)

    def test_competing_snapshot_requests_allow_one_callback(self):
        state, proof = self.host.open(0)
        start, results = threading.Barrier(2), []
        def worker(message):
            start.wait()
            try:
                self.anchor.authorize(state, proof, message, self.probe, self.host.install)
                results.append("signed")
            except StaleProof:
                results.append("stale")
        workers = [threading.Thread(target=worker, args=(H(bytes([i])),)) for i in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive())
        self.assertCountEqual(results, ["signed", "stale"])
        self.assertEqual(len(self.calls), 1)

    def test_both_anchor_and_host_rollback_negative_control(self):
        old_root, old_host = self.anchor.root, self.host.clone()
        self.anchor.sign(self.host, 0, self.intent, self.probe)
        Anchor(old_root, 2).sign(old_host, 0, H(b"different"), lambda *row: self.calls.append(row))
        self.assertEqual([row[1] for row in self.calls], [0, 0])
        self.assertNotEqual(self.calls[0][2], self.calls[1][2])

    def test_noncanonical_intent_refused(self):
        before = self.anchor.root
        with self.assertRaises(ValueError):
            self.anchor.sign(self.host, 0, b"short", self.probe)
        self.assertEqual(before, self.anchor.root)

    def test_deterministic_negative_control_receipt(self):
        receipt = anchor_experiment()
        self.assertTrue(receipt["both_states_rollback_reused_key_counter"])
        self.assertEqual(receipt["callbacks_after_anchor_crash"], 0)


if __name__ == "__main__":
    unittest.main()
