from copy import deepcopy
import hashlib
import os
from pathlib import Path
import unittest

from admission import (AdmissionRejected, AdmissionVerifier, admit_and_reserve, fixture_authorities,
                       grant_digest, leaf_reservation_id, make_grant_body, rejection_cases,
                       reservation_payload, revocation_quorum_enumeration, sign_grant, sign_request, strict_json)
from espresso_bridge import load_espresso


class CountingStore:
    def __init__(self):
        self.calls = []

    def handle_reserve(self, **kwargs):
        self.calls.append(kwargs)
        return {"ok": True}


class AdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.environ.get("UTXO_HBS_ESPRESSO")
        if not path:
            raise RuntimeError("UTXO_HBS_ESPRESSO must name the pinned checkout")
        cls.crypto = load_espresso(path)
        (cls.config, cls.owner, cls.device_pk, cls.device, cls.attacker_pk,
         cls.attacker) = fixture_authorities(cls.crypto, hashlib.sha256(b"PUBLIC unit key identity").digest())
        cls.key_id = next(iter(cls.config["keys"]))
        cls.body = make_grant_body(cls.config, cls.key_id, cls.device_pk, "ab" * 32)
        cls.grant = sign_grant(cls.crypto, cls.owner, cls.body)
        cls.raw = reservation_payload(cls.key_id, 0, bytes.fromhex("cd" * 32), cls.body["signer_id"])
        cls.request = sign_request(cls.crypto, cls.device, cls.grant,
                                   leaf_reservation_id(cls.key_id, 0), "ab" * 32, cls.raw)
        cls.cases = rejection_cases(cls.crypto, cls.config, cls.owner, cls.device_pk,
                                    cls.device, cls.attacker, cls.grant, cls.raw)

    def test_valid_delegation_reaches_store_once(self):
        store = CountingStore()
        result = admit_and_reserve(AdmissionVerifier(self.config, self.crypto), store, self.request)
        self.assertTrue(result["ok"])
        self.assertEqual(len(store.calls), 1)
        self.assertEqual(store.calls[0]["reservation_id"], leaf_reservation_id(self.key_id, 0))

    def test_adversarial_requests_never_reach_store(self):
        for name, request in self.cases.items():
            with self.subTest(name=name):
                store = CountingStore()
                with self.assertRaises(AdmissionRejected):
                    admit_and_reserve(AdmissionVerifier(self.config, self.crypto), store, request)
                self.assertEqual(store.calls, [])

    def test_revocation_checks_before_existing_request_can_reach_store(self):
        config = deepcopy(self.config)
        config["revoked_grants"] = [grant_digest(self.body)]
        store = CountingStore()
        with self.assertRaisesRegex(AdmissionRejected, "revoked"):
            admit_and_reserve(AdmissionVerifier(config, self.crypto), store, self.request)
        self.assertEqual(store.calls, [])

    def test_expiration_uses_trusted_snapshot(self):
        config = deepcopy(self.config)
        config["trusted_height"] = 101
        with self.assertRaisesRegex(AdmissionRejected, "height"):
            AdmissionVerifier(config, self.crypto).verify(self.request)

    def test_snapshot_defensively_copies_provisioning(self):
        config = deepcopy(self.config)
        verifier = AdmissionVerifier(config, self.crypto)
        config["keys"][self.key_id]["owner_pubkey"] = self.attacker_pk
        config["revoked_grants"].append(grant_digest(self.body))
        self.assertEqual(verifier.verify(self.request).grant_id, grant_digest(self.body))

    def test_registered_full_public_key_must_match_identity(self):
        config = deepcopy(self.config)
        config["keys"][self.key_id]["full_public_key"] = "ff" * 32
        with self.assertRaises(AdmissionRejected):
            AdmissionVerifier(config, self.crypto)

    def test_trust_integers_reject_boolean_coercion(self):
        for field in ("trusted_height", "config_epoch"):
            config = deepcopy(self.config)
            config[field] = True
            with self.assertRaises(AdmissionRejected):
                AdmissionVerifier(config, self.crypto)

    def test_valid_owner_can_delegate_smaller_interval(self):
        body = {**self.body, "first_counter": 3, "last_counter": 4}
        grant = sign_grant(self.crypto, self.owner, body)
        for counter in (2, 3, 4, 5):
            raw = reservation_payload(self.key_id, counter, bytes.fromhex("cd" * 32), self.body["signer_id"])
            request = sign_request(self.crypto, self.device, grant,
                                   leaf_reservation_id(self.key_id, counter), "ab" * 32, raw)
            if counter in (3, 4):
                self.assertEqual(AdmissionVerifier(self.config, self.crypto).verify(request).grant_id, grant_digest(body))
            else:
                with self.assertRaises(AdmissionRejected):
                    AdmissionVerifier(self.config, self.crypto).verify(request)

    def test_owner_signature_rejects_changed_grant_nonce(self):
        grant = deepcopy(self.grant)
        grant["body"]["grant_nonce"] = "ef" * 32
        request = sign_request(self.crypto, self.device, grant,
                               leaf_reservation_id(self.key_id, 0), "ab" * 32, self.raw)
        with self.assertRaisesRegex(AdmissionRejected, "owner signature"):
            AdmissionVerifier(self.config, self.crypto).verify(request)

    def test_canonical_parser_rejects_duplicate_keys_and_constants(self):
        for data in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}', b'\xff'):
            with self.assertRaises(AdmissionRejected):
                strict_json(data)

    def test_revocation_disclosure_threshold_with_one_fault(self):
        result = revocation_quorum_enumeration()
        self.assertEqual(sum(row["cases"] for row in result["rows"]), 320)
        self.assertEqual(result["minimum_updated_replicas_for_new_vote_quorums"], 3)
        self.assertEqual([row["possible_revoked_grant_quorums"] for row in result["rows"]],
                         [20, 32, 12, 0, 0])


if __name__ == "__main__":
    unittest.main()
