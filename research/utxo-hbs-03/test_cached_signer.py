"""Cache corruption, identity and path checks with the pinned SHRINCS verifier."""
from dataclasses import replace
import os
from pathlib import Path
import unittest
from unittest import mock

from cached_signer import (CTX, PIN, CacheError, CachedSigner, PublicTreeCache,
                           build_cache, fixture_key, load_reference)


def corrupt_node(cache, level, index):
    levels = [list(row) for row in cache.levels]
    value = levels[level][index]
    levels[level][index] = value[:-1] + bytes([value[-1] ^ 1])
    return replace(cache, levels=tuple(tuple(row) for row in levels))


class CachedSignerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = os.environ.get("UTXO_HBS_SHRINCS_UPSTREAM",
                                      str(Path(__file__).resolve().parents[3] / "shrincs-upstream"))
        cls.s = load_reference(cls.upstream)
        cls.sk, cls.pk = fixture_key(cls.s, "unit-primary", 2)
        cls.cache = build_cache(cls.s, cls.sk, cls.pk)
        cls.signer = CachedSigner(cls.upstream, cls.sk, cls.pk, cls.cache)

    def test_cached_bytes_match_reference_and_verify(self):
        for counter in (0, 1, 3):
            message = b"public parity fixture " + bytes([counter])
            reference = self.s.shrincs_sign(message, CTX, self.sk, counter, None)
            cached = self.signer.sign(message, CTX, counter)
            self.assertEqual(cached, reference)
            self.assertTrue(self.s.shrincs_verify(message, cached, CTX, self.pk))
            self.assertFalse(self.s.shrincs_verify(message + b"x", cached, CTX, self.pk))

    def test_serialized_public_cache_roundtrip(self):
        restored = PublicTreeCache.from_bytes(self.s, self.cache.to_bytes(), self.pk, self.sk[64:66])
        self.assertEqual(restored, self.cache)
        self.assertEqual(len(restored.to_bytes()), len(self.cache.to_bytes()))

    def test_namespace_mutations_reject_before_secret_operation(self):
        changes = [replace(self.cache, reference_commit="0" * 40),
                   replace(self.cache, public_key=self.pk[:-1] + bytes([self.pk[-1] ^ 1])),
                   replace(self.cache, structure=bytes([1, 3]))]
        for altered in changes:
            with self.subTest(cache=altered):
                with mock.patch.object(self.s, "PRF_msg_sf", side_effect=AssertionError("secret work reached")) as secret:
                    with self.assertRaises(CacheError):
                        self.signer.sign(b"rejected fixture", CTX, 2, supplied_cache=altered)
                    self.assertEqual(secret.call_count, 0)

    def test_selected_path_mutations_reject_before_secret_operation(self):
        # For leaf2, mutate its own public key or one of its authentication siblings.
        for level, index in ((0, 2), (0, 3), (1, 0)):
            altered = corrupt_node(self.cache, level, index)
            with self.subTest(level=level, index=index):
                with mock.patch.object(self.s, "PRF_msg_sf", side_effect=AssertionError("secret work reached")) as secret:
                    with self.assertRaises(CacheError):
                        self.signer.sign(b"rejected fixture", CTX, 2, supplied_cache=altered)
                    self.assertEqual(secret.call_count, 0)

    def test_valid_other_key_cache_rejected_before_secret_operation(self):
        other_sk, other_pk = fixture_key(self.s, "unit-other-key", 2)
        other_cache = build_cache(self.s, other_sk, other_pk)
        other_cache.validate(self.s, other_pk, other_sk[64:66])
        with mock.patch.object(self.s, "PRF_msg_sf", side_effect=AssertionError("secret work reached")) as secret:
            with self.assertRaises(CacheError):
                self.signer.sign(b"cross-key rejected fixture", CTX, 2, supplied_cache=other_cache)
            self.assertEqual(secret.call_count, 0)

    def test_load_rejects_any_changed_node(self):
        for level, row in enumerate(self.cache.levels):
            for index in range(len(row)):
                with self.subTest(level=level, index=index):
                    with self.assertRaises(CacheError):
                        PublicTreeCache.from_bytes(self.s, corrupt_node(self.cache, level, index).to_bytes(),
                                                   self.pk, self.sk[64:66])

    def test_noncanonical_or_truncated_payload_rejected(self):
        payload = self.cache.to_bytes()
        for altered in (b"", payload[:-1], payload + b"x", b"x" + payload[1:]):
            with self.subTest(length=len(altered)), self.assertRaises(CacheError):
                PublicTreeCache.from_bytes(self.s, altered, self.pk, self.sk[64:66])

    def test_exhausted_and_invalid_counters_rejected_before_secret_operation(self):
        for counter in (None, -1, 4, True):
            with self.subTest(counter=counter):
                with mock.patch.object(self.s, "PRF_msg_sf", side_effect=AssertionError("secret work reached")) as secret:
                    with self.assertRaises(CacheError):
                        self.signer.sign(b"rejected fixture", CTX, counter)
                    self.assertEqual(secret.call_count, 0)

    def test_imported_seed_cannot_claim_other_public_roots(self):
        altered = bytes([self.sk[0] ^ 1]) + self.sk[1:]
        with self.assertRaises(CacheError):
            CachedSigner(self.upstream, altered, self.pk, self.cache)


if __name__ == "__main__":
    unittest.main()
