"""Bounded independent checks for reservation identity and enforced signing."""
from dataclasses import replace
import unittest

from reservations import (Certificate, Committee, Consumed, H, NoQuorum, Rejected,
                          Reservation, SignerBoundary, Vote, fixture, run_receipt)


class ReservationTests(unittest.TestCase):
    def setUp(self):
        self.group = Committee()
        self.request = fixture(self.group)
        self.calls = []
        self.allowed = {self.request.message_id}
        def sign(key, leaf, digest):
            self.calls.append((key, leaf, digest))
            return H(key + leaf.to_bytes(8, "big") + digest)
        self.signer = SignerBoundary(self.group, self.request.key_id,
            self.request.signer_id, 4, 0, lambda r: r.message_id in self.allowed, sign,
            lambda key, leaf, digest, output:
            output == H(key + leaf.to_bytes(8, "big") + digest))

    def test_exhaustive_quorums_and_fault_controls(self):
        receipt = run_receipt()
        self.assertEqual(receipt["safe_quorum_enumeration"]["ordered_cases"], 80)
        self.assertEqual(receipt["safe_quorum_enumeration"]["observed_conflicting_certificates"], 0)
        self.assertEqual(receipt["unsafe_quorum_enumeration"]["ordered_cases"], 180)
        self.assertGreater(receipt["unsafe_quorum_enumeration"]["observed_conflicting_certificates"], 0)
        self.assertTrue(all(receipt["unsafe_identity_controls"].values()))
        self.assertEqual(receipt["competing_proposal_liveness"]["proposals_still_blocked_after_healing"], 2)

    def test_partial_votes_do_not_authorize_signing(self):
        votes = tuple(self.group.vote(i, self.request) for i in (0, 1))
        with self.assertRaises(Rejected):
            self.signer.execute(Certificate(self.request, votes))
        self.assertFalse(self.calls)
        self.assertFalse(self.signer.history)

    def test_duplicate_votes_cannot_form_quorum(self):
        vote = self.group.vote(0, self.request)
        with self.assertRaises(Rejected):
            self.signer.execute(Certificate(self.request, (vote, vote, vote)))
        self.assertFalse(self.calls)

    def test_unknown_ideal_identity_attestation_rejected(self):
        forged = tuple(Vote(i, self.request.message_id) for i in range(3))
        with self.assertRaises(Rejected):
            self.signer.execute(Certificate(self.request, forged))
        self.assertFalse(self.calls)

    def test_certificate_binds_all_request_fields(self):
        cert = self.group.certificate(self.request)
        mutations = ({"key_id": H(b"another key")}, {"leaf": 1},
                     {"digest": H(b"another intent")}, {"signer_id": H(b"another signer")},
                     {"epoch": 1}, {"committee_id": H(b"another committee")})
        for change in mutations:
            with self.subTest(change=change), self.assertRaises(Rejected):
                self.signer.execute(replace(cert, request=replace(self.request, **change)))
        self.assertFalse(self.calls)

    def test_old_epoch_certificate_rejected_before_callback(self):
        cert = self.group.certificate(self.request)
        self.signer.epoch = 1  # History remains present across the modeled epoch update.
        with self.assertRaises(Rejected):
            self.signer.execute(cert)
        self.assertFalse(self.calls)

    def test_new_epoch_cannot_reopen_replica_leaf_budget(self):
        self.group.certificate(self.request, (0, 1, 3))
        changed = replace(self.request, epoch=1, digest=H(b"another intent"))
        self.assertEqual(self.request.reservation_id, changed.reservation_id)
        with self.assertRaises(NoQuorum):
            self.group.certificate(changed)

    def test_owner_authorization_required(self):
        self.allowed.clear()
        cert = self.group.certificate(self.request)
        with self.assertRaises(Rejected):
            self.signer.execute(cert)
        self.assertFalse(self.calls)

    def test_wrong_signer_scope_rejected(self):
        request = replace(self.request, signer_id=H(b"different device"))
        self.allowed.add(request.message_id)
        with self.assertRaises(Rejected):
            self.signer.execute(self.group.certificate(request))
        self.assertFalse(self.calls)

    def test_capacity_bound_rejected(self):
        request = replace(self.request, leaf=4)
        self.allowed.add(request.message_id)
        with self.assertRaises(Rejected):
            self.signer.execute(self.group.certificate(request))
        self.assertFalse(self.calls)

    def test_identical_certificate_retry_uses_cache(self):
        cert = self.group.certificate(self.request)
        first = self.signer.execute(cert)
        self.assertEqual(self.signer.execute(cert), first)
        self.assertEqual(len(self.calls), 1)

    def test_cache_corruption_fails_before_new_callback(self):
        cert = self.group.certificate(self.request)
        self.signer.execute(cert)
        for corrupt in (None, b"", "text", H(b"wrong nonempty signature")):
            self.signer.history[self.request.slot] = (self.request.message_id, "complete", corrupt)
            with self.subTest(corrupt=corrupt), self.assertRaises(Rejected):
                self.signer.execute(cert)
        self.assertEqual(len(self.calls), 1)

    def test_invalid_callback_output_stays_consumed(self):
        cert = self.group.certificate(self.request)
        self.signer.signing_callback = lambda *args: H(b"invalid output")
        with self.assertRaises(Rejected):
            self.signer.execute(cert)
        with self.assertRaises(Consumed):
            self.signer.execute(cert)

    def test_callback_failure_stays_consumed(self):
        cert = self.group.certificate(self.request)
        def fail(*args):
            raise RuntimeError("injected signing failure")
        self.signer.signing_callback = fail
        with self.assertRaises(RuntimeError):
            self.signer.execute(cert)
        with self.assertRaises(Consumed):
            self.signer.execute(cert)
        self.assertEqual(self.signer.history[self.request.slot][1], "pending")

    def test_withdrawal_burns_even_a_preexisting_certificate(self):
        cert = self.group.certificate(self.request)
        self.signer.withdraw(self.request)
        with self.assertRaises(Consumed):
            self.signer.execute(cert)
        self.assertEqual(self.signer.history[self.request.slot][1], "withdrawn")
        self.assertFalse(self.calls)

    def test_timeout_cannot_unlock_replica_votes(self):
        self.group.vote(0, self.request)
        changed = replace(self.request, digest=H(b"replacement after timeout"))
        for _ in range(10):
            self.assertIsNone(self.group.vote(0, changed))
        self.assertEqual(self.group.locks[0][self.request.reservation_id], self.request.message_id)

    def test_signer_restore_replays_backend_without_durable_history(self):
        cert = self.group.certificate(self.request)
        self.signer.execute(cert)
        self.signer.history.clear()  # Explicit unsafe rollback of the trusted signer state.
        self.signer.execute(cert)
        self.assertEqual(len(self.calls), 2)

    def test_canonical_request_types_required(self):
        for changes in ({"leaf": True}, {"epoch": -1}, {"digest": b"short"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(self.request, **changes)


if __name__ == "__main__":
    unittest.main()
