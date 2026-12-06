import hashlib
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from claim_fence import ClaimFence, FenceError
from trace_plan import reference_trace, disputed_step, verify_trace, finite_tree_cost, transition


def h(value):
    return hashlib.sha256(value).hexdigest()


class FenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "fence.db"
        self.f = ClaimFence(self.path, "fixture")
        self.claim = h(b"statement")
        self.successor = h(b"successor")
        self.artifact = b"public synthetic artifact"
        self.anchor = self.f.register("d", self.claim, self.successor, self.f.genesis)[1]

    def tearDown(self):
        self.f.close()
        self.temp.cleanup()

    def reserve(self):
        ok, self.anchor = self.f.reserve("d", self.claim, self.anchor)
        self.assertTrue(ok)

    def release(self):
        self.reserve()
        _, self.anchor = self.f.seal("d", h(self.artifact), self.anchor)
        _, self.anchor = self.f.release("d", "watcher", self.anchor)

    def test_fixed_identity_and_deployment(self):
        self.assertFalse(self.f.register("d", self.claim, self.successor, self.anchor)[0])
        with self.assertRaises(FenceError):
            self.f.register("d", h(b"other"), self.successor, self.anchor)
        with self.assertRaises(FenceError):
            ClaimFence(self.path, "other")

    def test_requires_independent_reservation_checkpoint(self):
        old = self.anchor
        self.reserve()
        with self.assertRaises(FenceError):
            self.f.seal("d", h(self.artifact), old)
        self.assertTrue(self.f.seal("d", h(self.artifact), self.anchor)[0])

    def test_crash_after_reservation_never_grants_again(self):
        self.reserve()
        self.f.close()
        self.f = ClaimFence(self.path, "fixture")
        self.assertFalse(self.f.reserve("d", self.claim, self.anchor)[0])
        with self.assertRaises(FenceError):
            self.f.replay("d", self.artifact, "watcher", self.anchor)

    def test_anchor_release_and_exact_replay(self):
        self.reserve()
        _, sealed = self.f.seal("d", h(self.artifact), self.anchor)
        with self.assertRaises(FenceError):
            self.f.release("d", "watcher", self.anchor)
        _, self.anchor = self.f.release("d", "watcher", sealed)
        with self.assertRaises(FenceError):
            self.f.replay("d", self.artifact, "watcher", sealed)
        self.assertEqual(self.f.replay("d", self.artifact, "watcher", self.anchor)[0],
                         h(self.artifact))
        with self.assertRaises(FenceError):
            self.f.replay("d", b"changed", "watcher", self.anchor)
        with self.assertRaises(FenceError):
            self.f.release("d", "different", self.anchor)
        with self.assertRaises(FenceError):
            self.f.seal("d", h(b"changed"), self.anchor)

    def test_reorg_keeps_disclosure(self):
        self.release()
        _, self.anchor = self.f.note_chain("d", h(b"block-a"), self.anchor)
        _, self.anchor = self.f.note_chain("d", None, self.anchor)
        self.f.close()
        self.f = ClaimFence(self.path, "fixture")
        s, _ = self.f.inspect("d", self.anchor)
        self.assertIsNone(s["block"])
        self.assertEqual(s["audience"], "watcher")
        self.assertFalse(self.f.reserve("d", self.claim, self.anchor)[0])
        self.assertEqual(self.f.replay("d", self.artifact, "watcher", self.anchor)[0],
                         h(self.artifact))

    def test_old_backup_rejected_by_new_external_checkpoint(self):
        backup = Path(self.temp.name) / "old.db"
        with sqlite3.connect(backup) as dst:
            self.f.db.backup(dst)
        self.reserve()
        old = ClaimFence(backup, "fixture")
        try:
            with self.assertRaises(FenceError):
                old.reserve("d", self.claim, self.anchor)
        finally:
            old.close()

    def test_journal_change_rejected(self):
        self.reserve()
        self.f.db.execute("UPDATE journal SET digest=? WHERE seq=1", ("0"*64,))
        with self.assertRaises(FenceError):
            self.f.inspect("d", self.anchor)

    def test_concurrent_reservation_single_grant(self):
        barrier = threading.Barrier(2)
        results, errors = [], []
        def worker():
            local = ClaimFence(self.path, "fixture")
            try:
                barrier.wait(timeout=5)
                results.append(local.reserve("d", self.claim, self.anchor)[0])
            except Exception as exc:
                errors.append(exc)
            finally:
                local.close()
        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads: t.start()
        for t in threads: t.join(10)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(errors, [])
        self.assertEqual(sorted(results), [False, True])


class TraceTests(unittest.TestCase):
    def test_every_single_transition_divergence(self):
        for n in (1, 2, 3, 4, 8, 16, 31, 64):
            ref = reference_trace(bytes(32), n)
            self.assertTrue(verify_trace(ref))
            for i in range(n):
                claim = list(ref[:i + 1])
                claim.append(h(b"synthetic divergent state").encode()[:32])
                for j in range(i + 1, n):
                    claim.append(transition(j, claim[-1]))
                k, rounds = disputed_step(ref, claim)
                self.assertEqual(k, i)
                self.assertLessEqual(len(rounds), (n-1).bit_length())
                self.assertFalse(verify_trace(claim))

    def test_matching_endpoint_requires_different_game(self):
        ref = reference_trace(bytes(32), 4)
        with self.assertRaises(ValueError):
            disputed_step(ref, ref)
        # Intermediate inconsistency with matching final endpoint: exhaustive
        # verification still rejects. Endpoint bisection cannot start.
        claim = list(ref)
        claim[2] = b"\x01"*32
        self.assertFalse(verify_trace(claim))
        with self.assertRaises(ValueError):
            disputed_step(ref, claim)

    def test_tree_cost(self):
        d = finite_tree_cost(2)
        self.assertEqual(d["presigned_edges"], 6)
        self.assertEqual(d["path_edges"], 2)
        self.assertEqual(finite_tree_cost(10)["presigned_edges"], 2046)
        self.assertEqual(finite_tree_cost(20)["presigned_edges"], 2097150)
        self.assertFalse(d["production_ready"])


if __name__ == "__main__":
    unittest.main()
