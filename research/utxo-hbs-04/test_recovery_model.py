"""Independent protocol, transaction-order and process-exit recovery checks."""
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from recovery_model import (Burn, BurnCertificate, BurnVote, Consumed, DurableSigner,
    H, InFlight, NoQuorum, Rejected, burn_for, callback_order_enumeration,
    crash_observations, delayed_assembly_trace, fixture, fixture_committee, isolated_signer_control,
    probe_output, quorum_enumeration, rollback_control, split_recovery_trace)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "signer.db"
        self.group = fixture_committee()
        self.request = fixture(self.group)
        self.calls = []
        self.callback = lambda r: self.calls.append(r) or probe_output(r)
        self.gate = DurableSigner(self.path, self.group, self.request, self.callback)
        self.cert = self.group.certificate(self.request)
        self.burn = self.group.burn_certificate(burn_for(self.request))

    def tearDown(self):
        self.gate.close()
        self.directory.cleanup()

    def test_all_sign_burn_quorums(self):
        result = quorum_enumeration()
        self.assertEqual(result["ordered_cases"], 80)
        self.assertEqual(result["quorums_from_fresh_vote_collections_after_burn"], 0)
        self.assertEqual(result["old_signing_certificates_still_valid"], 80)

    def test_every_legal_callback_event_order(self):
        result = callback_order_enumeration()
        self.assertEqual(result["legal_event_orders"], 10)
        self.assertEqual(result["fresh_leaf_callbacks"], 10)
        self.assertGreater(result["fence_attempts_blocked_by_pending_callback"], 0)

    def test_split_vote_stall_recovers_on_fresh_leaf(self):
        result = split_recovery_trace()
        self.assertEqual(result["old_proposals_blocked"], 2)
        self.assertEqual(result["burn_voters"], [0, 1, 2])
        self.assertEqual(result["fresh_callback_calls_including_retry"], 1)
        self.assertTrue(result["old_vote_locks_retained"])

    def test_old_certificate_stays_valid_after_replica_burn(self):
        self.assertTrue(self.group.verify(self.cert))
        self.assertTrue(self.group.verify_burn(self.burn))
        self.gate.execute(self.cert)
        self.assertEqual(len(self.calls), 1)

    def test_delayed_prechecked_certificate_rechecks_local_fence(self):
        self.assertTrue(self.group.verify(self.cert))
        self.gate.install_burn(self.burn)
        with self.assertRaises(Consumed):
            self.gate.execute(self.cert)
        self.assertEqual(self.calls, [])

    def test_issued_output_remains_valid_after_fence(self):
        output = self.gate.execute(self.cert)
        self.gate.install_burn(self.burn)
        self.assertEqual(output, probe_output(self.request))
        with self.assertRaises(Consumed):
            self.gate.execute(self.cert)
        self.assertEqual(len(self.calls), 1)

    def test_pending_callback_blocks_fence_on_second_connection(self):
        other = DurableSigner(self.path, self.group, self.request)
        observed = []
        def callback(request):
            with self.assertRaises(InFlight):
                other.install_burn(self.burn)
            observed.append("blocked")
            return probe_output(request)
        self.gate.callback = callback
        self.gate.execute(self.cert)
        other.install_burn(self.burn)
        self.assertTrue(self.gate.fenced(self.burn))
        self.assertEqual(observed, ["blocked"])
        other.close()

    def test_pending_callback_cannot_be_claimed_by_second_connection(self):
        other = DurableSigner(self.path, self.group, self.request)
        def callback(request):
            with self.assertRaises(Consumed):
                other.execute(self.cert)
            return probe_output(request)
        self.gate.callback = callback
        self.gate.execute(self.cert)
        other.close()

    def test_callback_exception_stays_pending_after_reopen(self):
        def callback(request):
            raise RuntimeError("injected interruption")
        self.gate.callback = callback
        with self.assertRaises(RuntimeError):
            self.gate.execute(self.cert)
        self.gate.close()
        self.gate = DurableSigner(self.path, self.group, self.request, self.callback)
        with self.assertRaises(Consumed):
            self.gate.execute(self.cert)
        with self.assertRaises(InFlight):
            self.gate.install_burn(self.burn)
        self.assertFalse(self.calls)

    def test_invalid_callback_output_stays_pending(self):
        self.gate.callback = lambda r: H(b"wrong callback output")
        with self.assertRaises(Rejected):
            self.gate.execute(self.cert)
        with self.assertRaises(InFlight):
            self.gate.install_burn(self.burn)

    def test_completed_cache_survives_reopen(self):
        first = self.gate.execute(self.cert)
        self.gate.close()
        self.gate = DurableSigner(self.path, self.group, self.request, self.callback)
        self.assertEqual(self.gate.execute(self.cert), first)
        self.assertEqual(len(self.calls), 1)

    def test_corrupted_completed_cache_rejected_without_callback(self):
        self.gate.execute(self.cert)
        self.gate.db.execute("UPDATE entries SET output=?", (H(b"corrupt"),))
        with self.assertRaises(Rejected):
            self.gate.execute(self.cert)
        self.assertEqual(len(self.calls), 1)

    def test_fence_persists_across_reopen(self):
        self.gate.install_burn(self.burn)
        self.gate.close()
        self.gate = DurableSigner(self.path, self.group, self.request, self.callback)
        self.assertTrue(self.gate.fenced(self.burn))
        with self.assertRaises(Consumed):
            self.gate.execute(self.cert)

    def test_same_leaf_and_unfenced_recovery_rejected(self):
        fresh = replace(self.request, leaf=1)
        with self.assertRaises(Rejected):
            self.gate.authorize_successor(self.burn, fresh)
        self.gate.install_burn(self.burn)
        with self.assertRaises(Rejected):
            self.gate.authorize_successor(self.burn, self.request)

    def test_capacity_exhaustion_cannot_wrap(self):
        self.gate.install_burn(self.burn)
        for leaf in (8, 2**63):
            with self.subTest(leaf=leaf), self.assertRaises(Rejected):
                self.gate.authorize_successor(self.burn, replace(self.request, leaf=leaf))

    def test_successor_scope_cannot_change(self):
        self.gate.install_burn(self.burn)
        for fields in ({"key_id": H(b"another key")}, {"signer_id": H(b"another signer")},
                       {"committee_id": H(b"another committee")}, {"epoch": 1}):
            with self.subTest(fields=fields), self.assertRaises(Rejected):
                self.gate.authorize_successor(self.burn, replace(self.request, leaf=1, **fields))

    def test_burn_certificate_field_mutations_rejected(self):
        for fields in ({"key_id": H(b"another key")}, {"leaf": 1},
                       {"committee_id": H(b"another committee")}, {"epoch": 1}):
            altered = replace(self.burn, request=replace(self.burn.request, **fields))
            with self.subTest(fields=fields), self.assertRaises(Rejected):
                self.gate.install_burn(altered)
        self.assertFalse(self.gate.fenced(self.burn))

    def test_burn_certificate_duplicate_unknown_and_partial_votes(self):
        one = self.burn.votes[0]
        for votes in ((one, one, one), self.burn.votes[:2],
                      tuple(BurnVote(i, H(b"unknown burn")) for i in range(3)), (None,)):
            with self.subTest(votes=votes), self.assertRaises(Rejected):
                self.gate.install_burn(replace(self.burn, votes=votes))
        self.assertFalse(self.gate.fenced(self.burn))

    def test_owner_admission_precedes_burn_and_sign_mutation(self):
        group = fixture_committee()
        request = replace(fixture(group), key_id=H(b"unadmitted key"))
        with self.assertRaises(Rejected):
            group.certificate(request)
        with self.assertRaises(Rejected):
            group.burn_certificate(burn_for(request))
        self.assertFalse(any(group.locks))
        self.assertFalse(any(group.burned))
        self.assertFalse(group.issued_burns)

    def test_partial_burn_stays_terminal_and_healed_quorum_completes(self):
        group = fixture_committee(withholding=(3,))
        request = fixture(group)
        with self.assertRaises(NoQuorum):
            group.burn_certificate(burn_for(request), (0, 1))
        self.assertIsNone(group.vote(0, request))
        self.assertIsNone(group.vote(1, request))
        self.assertTrue(group.verify_burn(group.burn_certificate(burn_for(request), (0, 1, 2))))

    def test_epoch_change_rejected_with_retained_state(self):
        group = fixture_committee()
        request = fixture(group, epoch=1)
        with self.assertRaises(Rejected):
            group.certificate(request)
        with self.assertRaises(Rejected):
            group.burn_certificate(burn_for(request))

    def test_canonical_burn_fields(self):
        for fields in ({"leaf": True}, {"epoch": -1}, {"key_id": b"short"}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                replace(self.burn.request, **fields)

    def test_provision_cannot_be_rebound(self):
        with self.assertRaises(Rejected):
            DurableSigner(self.path, self.group, replace(self.request, signer_id=H(b"other signer")))

    def test_process_crashes_preserve_committed_state(self):
        result = crash_observations()
        self.assertTrue(result["pending"]["fence_acknowledgement_blocked"])
        self.assertTrue(result["fence"]["committed_fence_survived"])

    def test_restored_replica_and_signer_negative_control(self):
        result = rollback_control()
        self.assertTrue(result["intact_signer_database_blocks_conflict"])
        self.assertEqual(result["after_full_signer_restore_distinct_callbacks_same_leaf"], 2)

    def test_isolated_signer_negative_control(self):
        result = isolated_signer_control()
        self.assertEqual(result["isolated_signer_delayed_old_callbacks"], 1)
        self.assertFalse(result["global_revocation_established"])

    def test_old_votes_assembled_after_burn_are_still_a_valid_certificate(self):
        result = delayed_assembly_trace()
        self.assertTrue(result["late_certificate_still_valid"])
        self.assertEqual(result["callbacks_after_persisted_fence"], 0)


if __name__ == "__main__":
    unittest.main()
