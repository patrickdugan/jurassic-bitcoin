"""Profile pinning, public cache checks and compact reference parity."""
from dataclasses import replace
import os
from pathlib import Path
import unittest
from unittest import mock

from compact_cached import (CACHE_MAGIC, CHAIN_BITS, CacheError, KeyBinding, ProfileCache,
    ProfileCachedSigner, ProfileError, ProfileVerifier, build_profile_cache,
    first_chain_secret, fixture_key, fixture_seed, load_profile)


class CompactCachedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = os.environ.get("UTXO_HBS_SHRINCS_UPSTREAM",
                                      str(Path(__file__).resolve().parents[3] / "shrincs-upstream"))
        cls.fixtures = []
        cls.message = b"PUBLIC HBS04 unit fixed OTS message"
        for bits in CHAIN_BITS:
            profile = load_profile(cls.upstream, bits, 2)
            sk, pk = fixture_key(profile, "unit")
            binding = KeyBinding(profile.commitment, pk)
            cache = build_profile_cache(profile, sk, binding)
            signer = ProfileCachedSigner(profile, sk, binding, cache,
                                          trusted_binding_commitment=binding.commitment)
            signature = signer.sign(cls.message, 0, binding_commitment=binding.commitment)
            cls.fixtures.append((profile, sk, binding, cache, signer, signature))

    def test_all_compact_profiles_match_reference(self):
        for profile, sk, binding, _, signer, signature in self.fixtures:
            with self.subTest(bits=profile.chain_bits):
                reference = profile.module.shrincs_sign(self.message, signer.context, sk, 0, None)
                self.assertEqual(reference, signature)
                self.assertEqual(len(signature), profile.signature_bytes)
                self.assertTrue(signer.verifier.verify(self.message, signature, binding_commitment=binding.commitment))

    def test_changed_message_and_signature_reject(self):
        for _, _, binding, _, signer, signature in self.fixtures:
            self.assertFalse(signer.verifier.verify(self.message + b"x", signature, binding_commitment=binding.commitment))
            self.assertFalse(signer.verifier.verify(self.message, signature[:-1] + bytes([signature[-1] ^ 1]),
                                                   binding_commitment=binding.commitment))

    def test_request_binding_rejects_before_message_prf(self):
        for profile, _, binding, _, signer, _ in self.fixtures:
            for requested in (None, binding.commitment.hex(), b"x" * 32):
                with mock.patch.object(profile.module, "PRF_msg_sf", side_effect=AssertionError("PRF reached")) as operation:
                    with self.assertRaises(ProfileError):
                        signer.sign(b"rejection only", 1, binding_commitment=requested)
                    self.assertEqual(operation.call_count, 0)

    def test_foreign_profile_cache_rejects_before_message_prf(self):
        for profile, _, binding, _, signer, _ in self.fixtures:
            for other_profile, _, _, foreign_cache, _, _ in self.fixtures:
                if other_profile is profile:
                    continue
                with mock.patch.object(profile.module, "PRF_msg_sf", side_effect=AssertionError("PRF reached")) as operation:
                    with self.assertRaises(CacheError):
                        signer.sign(b"rejection only", 1, binding_commitment=binding.commitment, supplied_cache=foreign_cache)
                    self.assertEqual(operation.call_count, 0)

    def test_relabelled_foreign_cache_still_rejects_before_message_prf(self):
        profile, _, binding, _, signer, _ = self.fixtures[0]
        foreign = replace(self.fixtures[1][3], profile_commitment=profile.commitment,
                          binding_commitment=binding.commitment)
        with mock.patch.object(profile.module, "PRF_msg_sf", side_effect=AssertionError("PRF reached")) as operation:
            with self.assertRaises(CacheError):
                signer.sign(b"rejection only", 1, binding_commitment=binding.commitment, supplied_cache=foreign)
            self.assertEqual(operation.call_count, 0)

    def test_mutated_selected_node_rejects_before_message_prf(self):
        profile, _, binding, cache, signer, _ = self.fixtures[0]
        levels = [list(row) for row in cache.tree.levels]
        levels[0][0] = bytes([levels[0][0][0] ^ 1]) + levels[0][0][1:]
        bad_tree = replace(cache.tree, levels=tuple(tuple(row) for row in levels))
        bad_cache = replace(cache, tree=bad_tree)
        with mock.patch.object(profile.module, "PRF_msg_sf", side_effect=AssertionError("PRF reached")) as operation:
            with self.assertRaises(CacheError):
                signer.sign(b"rejection only", 1, binding_commitment=binding.commitment, supplied_cache=bad_cache)
            self.assertEqual(operation.call_count, 0)

    def test_bare_unbound_cache_rejected(self):
        _, _, binding, cache, signer, _ = self.fixtures[0]
        with self.assertRaises(CacheError):
            signer.sign(b"rejection only", 1, binding_commitment=binding.commitment, supplied_cache=cache.tree)

    def test_cache_encoding_roundtrip(self):
        for profile, _, binding, cache, _, _ in self.fixtures:
            self.assertEqual(ProfileCache.from_bytes(profile, binding, cache.to_bytes()), cache)

    def test_cache_header_and_length_mutations_reject(self):
        profile, _, binding, cache, _, _ = self.fixtures[0]
        payload = cache.to_bytes()
        offset = len(CACHE_MAGIC)
        mutations = (b"", payload[:-1], payload + b"x", payload[:offset] + bytes([payload[offset] ^ 1]) + payload[offset + 1:],
                     payload[:offset + 32] + bytes([payload[offset + 32] ^ 1]) + payload[offset + 33:])
        for data in mutations:
            with self.subTest(length=len(data)), self.assertRaises(CacheError):
                ProfileCache.from_bytes(profile, binding, data)

    def test_constructor_rejects_self_consistent_foreign_binding(self):
        profile, sk, binding, cache, _, _ = self.fixtures[1]
        trusted = self.fixtures[0][2].commitment
        with self.assertRaises(ProfileError):
            ProfileVerifier(profile, binding, trusted_binding_commitment=trusted)
        with self.assertRaises(ProfileError):
            ProfileCachedSigner(profile, sk, binding, cache, trusted_binding_commitment=trusted)

    def test_profile_manifest_is_bound_into_context(self):
        for profile, _, binding, _, signer, signature in self.fixtures:
            self.assertIn(profile.commitment, signer.context)
            self.assertIn(binding.commitment, signer.context)
            altered_context = signer.context[:-1] + bytes([signer.context[-1] ^ 1])
            self.assertFalse(profile.module.shrincs_verify(self.message, signature, altered_context, binding.public_key))

    def test_foreign_verifier_and_binding_reject(self):
        for profile, _, binding, _, signer, signature in self.fixtures:
            for other_profile, _, other_binding, _, other_signer, _ in self.fixtures:
                if other_profile is profile:
                    continue
                self.assertFalse(other_signer.verifier.verify(self.message, signature, binding_commitment=binding.commitment))
                self.assertFalse(signer.verifier.verify(self.message, signature, binding_commitment=other_binding.commitment))
                self.assertFalse(other_profile.module.shrincs_verify(self.message, signature, signer.context, binding.public_key))

    def test_invalid_counter_and_wire_reject(self):
        profile, _, binding, _, signer, signature = self.fixtures[0]
        for counter in (-1, 4, True, None):
            with mock.patch.object(profile.module, "PRF_msg_sf", side_effect=AssertionError("PRF reached")) as operation:
                with self.assertRaises(CacheError):
                    signer.sign(b"rejection only", counter, binding_commitment=binding.commitment)
                self.assertEqual(operation.call_count, 0)
        for altered in (b"", signature[:-1], signature + b"x", bytes([signature[0] ^ 1]) + signature[1:], b"\0" * 5777):
            self.assertFalse(signer.verifier.verify(self.message, altered, binding_commitment=binding.commitment))

    def test_fixture_kdf_separates_width_and_depth(self):
        profiles = [item[0] for item in self.fixtures]
        profiles.append(load_profile(self.upstream, 4, 3))
        seeds = [fixture_seed(profile, "unit") for profile in profiles]
        self.assertEqual(len(set(seeds)), len(profiles))
        self.assertEqual(len({first_chain_secret(profile, seed) for profile, seed in zip(profiles, seeds)}), len(profiles))

    def test_same_seed_width_overlap_control(self):
        shared = b"\x42" * 48
        secrets = [first_chain_secret(profile, shared) for profile, *_ in self.fixtures]
        self.assertEqual(len(set(secrets)), 1)

    def test_profile_input_validation(self):
        for bits, depth in ((True, 2), (5, 2), (4, 0), (4, 7), (4, True)):
            with self.subTest(bits=bits, depth=depth), self.assertRaises(ProfileError):
                load_profile(self.upstream, bits, depth)

    def test_inconsistent_direct_profile_declaration_rejected(self):
        profile = self.fixtures[0][0]
        for changes in ({"chain_bits": 7}, {"depth": True}, {"loaded_source_sha256": "X" * 64}):
            with self.subTest(changes=changes), self.assertRaises(ProfileError):
                replace(profile, **changes)


if __name__ == "__main__":
    unittest.main()
