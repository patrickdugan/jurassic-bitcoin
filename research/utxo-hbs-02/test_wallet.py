"""Real process faults and actual SHRINCS checks; public test keys only."""
import argparse
from dataclasses import replace
import json
import multiprocessing as mp
import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest import mock

from wallet import (PIN, PendingIntent, SHRINCSBackend, SQLiteLedger, StaleClaim,
                    StateCorruption, Wallet, example_intent, intent_digest,
                    make_fixture_key)

DEFAULT_UPSTREAM = Path(__file__).resolve().parents[3] / "shrincs-upstream"


def concurrent_worker(upstream, key, db_path, attempt, start, output):
    try:
        wallet = Wallet(SHRINCSBackend(upstream, key), SQLiteLedger(db_path))
        output.put(("ready", attempt, None))
        if not start.wait(30):
            raise RuntimeError("start barrier timed out")
        answer = wallet.sign_intent(example_intent(attempt))
        output.put((attempt, answer.counter, answer.signature))
    except Exception as error:
        output.put(("error", type(error).__name__, str(error)))


def kill_worker(upstream, key, db_path, phase, connection):
    wallet = Wallet(SHRINCSBackend(upstream, key), SQLiteLedger(db_path))
    def hook(reached, claim):
        if reached == phase:
            connection.send((reached, claim.counter))
            mp.Event().wait()
    wallet.sign_intent(example_intent(), hook=hook)


class WalletTests(unittest.TestCase):
    upstream = os.environ.get("UTXO_HBS_SHRINCS_UPSTREAM", str(DEFAULT_UPSTREAM))
    facts = {}

    @classmethod
    def setUpClass(cls):
        cls.key = make_fixture_key(cls.upstream, "wallet-primary", depth=4)
        cls.small_key = make_fixture_key(cls.upstream, "wallet-small", depth=1)
        cls.backend = SHRINCSBackend(cls.upstream, cls.key)
        cls.facts = {}

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="utxo-hbs-02-wallet-")
        self.path = Path(self.temp.name) / "ledger.sqlite"
        self.ledger = SQLiteLedger(self.path)
        self.wallet = Wallet(self.backend, self.ledger)

    def tearDown(self):
        self.temp.cleanup()

    def test_eight_processes_allocate_distinct_leaves(self):
        ctx = mp.get_context("spawn")
        start, output = ctx.Event(), ctx.Queue()
        workers = [ctx.Process(target=concurrent_worker,
                   args=(self.upstream, self.key, str(self.path), i, start, output))
                   for i in range(8)]
        try:
            for worker in workers:
                worker.start()
            ready = [output.get(timeout=30) for _ in workers]
            self.assertTrue(all(row[0] == "ready" for row in ready), ready)
            start.set()
            rows = [output.get(timeout=30) for _ in workers]
            for worker in workers:
                worker.join(15)
                self.assertEqual(worker.exitcode, 0)
            self.assertTrue(all(row[0] != "error" for row in rows), rows)
            counters = sorted(row[1] for row in rows)
            self.assertEqual(counters, list(range(8)))
            for attempt, counter, sig in rows:
                self.assertTrue(self.backend.verify(intent_digest(example_intent(attempt)), sig))
            self.assertEqual(self.ledger.state(self.key.key_id)["next_counter"], 8)
            self.facts["concurrent"] = {"processes": 8, "counters": counters, "verified": 8}
        finally:
            for worker in workers:
                if worker.is_alive():
                    worker.kill()
                    worker.join(10)
            output.close()

    def kill_at(self, phase):
        ctx = mp.get_context("spawn")
        receiver, sender = ctx.Pipe(duplex=False)
        worker = ctx.Process(target=kill_worker,
                             args=(self.upstream, self.key, str(self.path), phase, sender))
        worker.start()
        try:
            self.assertTrue(receiver.poll(15), "worker failed to reach injected phase")
            self.assertEqual(receiver.recv(), (phase, 0))
            worker.kill()
            worker.join(10)
            self.assertEqual(worker.exitcode, -signal.SIGKILL)
        finally:
            if worker.is_alive():
                worker.kill()
                worker.join(10)
            receiver.close()
            sender.close()

    @unittest.skipUnless(os.name == "posix", "SIGKILL fault model requires POSIX")
    def test_kill_after_reserve_burns_leaf(self):
        self.kill_at("after_reserve")
        reopened = Wallet(self.backend, SQLiteLedger(self.path))
        self.assertEqual(reopened.ledger.state(self.key.key_id)["next_counter"], 1)
        with self.assertRaises(PendingIntent):
            reopened.sign_intent(example_intent())
        self.assertTrue(reopened.ledger.abandon_pending(self.key.key_id, intent_digest(example_intent())))
        answer = reopened.sign_intent(example_intent())
        self.assertEqual(answer.counter, 1)
        self.assertTrue(self.backend.verify(answer.digest, answer.signature))
        self.facts["kill_after_reserve"] = {"burned_counter": 0, "retry_counter": 1, "verified": True}

    @unittest.skipUnless(os.name == "posix", "SIGKILL fault model requires POSIX")
    def test_kill_after_sign_before_cache_burns_leaf(self):
        self.kill_at("after_sign")
        self.ledger.abandon_pending(self.key.key_id, intent_digest(example_intent()))
        answer = Wallet(self.backend, SQLiteLedger(self.path)).sign_intent(example_intent())
        self.assertEqual(answer.counter, 1)
        self.facts["kill_after_sign"] = {"burned_counter": 0, "retry_counter": 1, "verified": True}

    @unittest.skipUnless(os.name == "posix", "SIGKILL fault model requires POSIX")
    def test_kill_after_cache_replays_exact_signature(self):
        self.kill_at("after_cache")
        with self.ledger.connect() as db:
            stored = db.execute("SELECT signature FROM claims WHERE counter=0").fetchone()[0]
        answer = Wallet(self.backend, SQLiteLedger(self.path)).sign_intent(example_intent())
        self.assertTrue(answer.cached)
        self.assertEqual(answer.signature, stored)
        self.assertEqual(self.ledger.state(self.key.key_id)["next_counter"], 1)
        self.facts["kill_after_cache"] = {"counter": 0, "byte_identical": True, "next_counter": 1}

    def test_pending_abandon_rejects_late_completion(self):
        digest = intent_digest(example_intent())
        old = self.ledger.reserve(self.key, digest)
        with self.assertRaises(PendingIntent):
            self.ledger.reserve(self.key, digest)
        self.assertTrue(self.ledger.abandon_pending(self.key.key_id, digest))
        new = self.ledger.reserve(self.key, digest)
        self.assertEqual((old.counter, new.counter), (0, 1))
        with self.assertRaises(StaleClaim):
            self.ledger.finish(old, b"late callback")
        self.ledger.finish(new, self.backend.sign(digest, new.counter))
        answer = self.wallet.sign_intent(example_intent())
        self.assertTrue(answer.cached)
        self.assertEqual(answer.counter, 1)
        self.facts["abandoned_claim"] = {"old_counter": 0, "new_counter": 1, "late_completion_rejected": True}

    def test_cache_corruption_rejected(self):
        self.wallet.sign_intent(example_intent())
        for corrupted in (b"tampered", None, "wrong storage type"):
            with self.subTest(corrupted=corrupted):
                with self.ledger.connect() as db:
                    db.execute("UPDATE claims SET signature=? WHERE counter=0", (corrupted,))
                with mock.patch.object(self.backend, "sign", side_effect=AssertionError("must not re-sign")) as signing:
                    with self.assertRaises(StateCorruption):
                        self.wallet.sign_intent(example_intent())
                    self.assertEqual(signing.call_count, 0)
        self.assertEqual(self.ledger.state(self.key.key_id)["next_counter"], 1)
        self.facts["cache_corruption_rejected"] = True
        self.facts["cache_corruption_shapes_rejected_before_signing"] = 3

    def test_outpoint_changes_share_key_budget(self):
        outpoints = ["deposit-a:0", "deposit-b:0", "parent-old:1", "parent-replaced:1"]
        answers = [self.wallet.sign_intent(example_intent(outpoint=p)) for p in outpoints]
        self.assertEqual([a.counter for a in answers], [0, 1, 2, 3])
        self.assertTrue(all(self.backend.verify(a.digest, a.signature) for a in answers))
        self.facts["outpoint_aliases"] = {"outpoints": 4, "key_families": 1, "counters": [0, 1, 2, 3]}

    def test_immutable_metadata_rejected(self):
        for changed in (replace(self.key, capacity=32), replace(self.key, shape="unbalanced")):
            self.assertEqual(changed.key_id, self.key.key_id)
            with self.assertRaises(StateCorruption):
                self.ledger.register_key(changed)
        self.facts["metadata_mutations_rejected"] = 2

    def test_reservation_commit_precedes_backend(self):
        seen = []
        def hook(phase, claim):
            if phase == "after_reserve":
                self.assertEqual(SQLiteLedger(self.path).state(self.key.key_id)["next_counter"], 1)
                self.assertEqual(self.ledger.claims(self.key.key_id), [(0, "stateful", "pending")])
                seen.append(phase)
        self.wallet.sign_intent(example_intent(), hook=hook)
        self.assertEqual(seen, ["after_reserve"])
        self.facts["reservation_visible_before_crypto"] = True

    def test_snapshot_rollback_negative_control(self):
        snapshot = Path(self.temp.name) / "old-snapshot.sqlite"
        self.ledger.snapshot(snapshot)
        original = self.wallet.sign_intent(example_intent(0))
        rolled_back = Wallet(self.backend, SQLiteLedger(snapshot))
        second = rolled_back.sign_intent(example_intent(1))
        self.assertEqual((original.counter, second.counter), (0, 0))
        self.assertNotEqual(original.digest, second.digest)
        self.assertTrue(self.backend.verify(original.digest, original.signature))
        self.assertTrue(self.backend.verify(second.digest, second.signature))
        self.facts["unsafe_snapshot_control"] = {
            "same_key": True, "reused_counter": 0, "different_messages": 2,
            "valid_signatures": 2, "claim": "counter reuse reproduced; no forgery attempted"}

    def test_exhaustion_uses_actual_stateless_signature(self):
        backend = SHRINCSBackend(self.upstream, self.small_key)
        wallet = Wallet(backend, self.ledger)
        first = wallet.sign_intent(example_intent(0))
        second = wallet.sign_intent(example_intent(1))
        recovered = wallet.sign_intent(example_intent(2))
        self.assertEqual((first.counter, second.counter, recovered.counter), (0, 1, None))
        self.assertEqual((recovered.mode, len(recovered.signature)), ("stateless", 5777))
        self.assertTrue(backend.verify(recovered.digest, recovered.signature))
        self.facts["exhaustion"] = {"capacity": 2, "stateful_counters": [0, 1],
                                    "recovery_signature_bytes": 5777, "verified": True}

    def test_uncertain_state_disables_fast_path_persistently(self):
        recovered = self.wallet.sign_intent(example_intent(), trusted_state=False)
        self.assertEqual((recovered.mode, recovered.counter, len(recovered.signature)),
                         ("stateless", None, 5777))
        self.assertEqual(self.ledger.state(self.key.key_id),
                         {"next_counter": 0, "capacity": 16, "fast_disabled": True})
        reopened = Wallet(self.backend, SQLiteLedger(self.path))
        later = reopened.ledger.reserve(self.key, intent_digest(example_intent(1)), trusted_state=True)
        self.assertEqual((later.mode, later.counter), ("stateless", None))
        replay = reopened.sign_intent(example_intent())
        self.assertTrue(replay.cached)
        self.assertEqual(replay.signature, recovered.signature)
        self.facts["uncertain_state"] = {"fresh_stateful_counter_issued": False,
                                         "fast_disabled_persists": True,
                                         "recovery_signature_bytes": 5777, "verified": True}

    def test_import_recomputes_stored_roots(self):
        altered_sk = self.key.secret_key[:-1] + bytes([self.key.secret_key[-1] ^ 1])
        altered_pk = self.backend.s.shrincs_pubkey_from_seckey(altered_sk)
        forged = replace(self.key, secret_key=altered_sk, public_key=altered_pk)
        with self.assertRaises(ValueError):
            SHRINCSBackend(self.upstream, forged)
        self.facts["forged_import_root_rejected_before_signing"] = True


def run_receipt(upstream):
    """Execute this suite once and return stable observations for an aggregate runner."""
    WalletTests.upstream = str(Path(upstream).resolve())
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(WalletTests))
    if not result.wasSuccessful():
        raise RuntimeError("wallet lifecycle suite failed")
    return {"status": "PASS", "tests_run": result.testsRun, "tests_skipped": len(result.skipped),
            "upstream_commit": PIN, "facts": WalletTests.facts,
            "scope": {"backend": "actual pinned SHRINCS on synthetic intent digests",
                      "concurrency": "eight processes; POSIX lock serializes private-key signing",
                      "crashes": "SIGKILL at acknowledged phase boundaries",
                      "storage": "SQLite WAL plus synchronous FULL; snapshot rollback remains unsafe",
                      "hardware_rollback_tested": False, "power_loss_tested": False,
                      "seed_policy": "public deterministic fixtures only"}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", default=str(DEFAULT_UPSTREAM))
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    receipt = run_receipt(args.upstream)
    if args.receipt:
        args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps(receipt, indent=2, sort_keys=True))
