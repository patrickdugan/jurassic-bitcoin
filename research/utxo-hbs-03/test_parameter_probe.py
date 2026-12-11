"""Changed-parameter execution tests; successful verification supplies no proof."""
import os
from pathlib import Path
import unittest
from unittest import mock

from cached_signer import load_reference
from compact_frontier import digest128_profile
from parameter_probe import (CHAIN_BITS, DEPTH, SOURCE_LINE, first_chain_secret,
                             fixture_message, load_profile, make_fixture_key,
                             rewrite_source, shared_seed_control)


class ParameterProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = os.environ.get("UTXO_HBS_SHRINCS_UPSTREAM",
                                      str(Path(__file__).resolve().parents[3] / "shrincs-upstream"))
        cls.profiles = [load_profile(cls.upstream, bits) for bits in CHAIN_BITS]
        cls.fixtures = []
        for profile in cls.profiles:
            sk, pk = make_fixture_key(profile, "unit-fixtures")
            rows = []
            for counter in (0, 15):
                message = fixture_message(counter, "unit-fixtures")
                signature = profile.module.shrincs_sign(message, profile.context, sk, counter, None)
                if isinstance(signature, profile.module.Err):
                    raise RuntimeError("unit signature failed")
                rows.append((counter, message, signature))
            cls.fixtures.append((profile, sk, pk, rows))

    def test_derived_parameters_match_exact_padded_digest_frontier(self):
        for profile in self.profiles:
            expected = digest128_profile(profile.chain_bits)
            self.assertEqual(profile.module.WOTS_C_CHAIN_COUNT, expected["chains"])
            self.assertEqual(profile.module.WOTS_C_CONSTANT_SUM, expected["target_sum"])
            self.assertEqual(profile.module.WOTS_TW_CHAIN_BITS, 4)
            self.assertEqual(profile.module.SHRINCS_SL_SIGNATURE_SIZE, 5777)

    def test_actual_sizes_and_matched_verification(self):
        for profile, _, pk, rows in self.fixtures:
            expected = {4: 596, 6: 436, 7: 388}[profile.chain_bits]
            for counter, message, signature in rows:
                with self.subTest(bits=profile.chain_bits, counter=counter):
                    self.assertEqual(len(signature), expected)
                    self.assertTrue(profile.module.shrincs_verify(message, signature, profile.context, pk))

    def test_altered_message_and_signature_rejected(self):
        for profile, _, pk, rows in self.fixtures:
            for _, message, signature in rows:
                self.assertFalse(profile.module.shrincs_verify(message + b"x", signature, profile.context, pk))
                altered = signature[:-1] + bytes([signature[-1] ^ 1])
                self.assertFalse(profile.module.shrincs_verify(message, altered, profile.context, pk))

    def test_cross_profile_verifiers_and_contexts_rejected(self):
        for profile, _, pk, rows in self.fixtures:
            for other in self.profiles:
                if other.parameter_id == profile.parameter_id:
                    continue
                for _, message, signature in rows:
                    self.assertFalse(profile.module.shrincs_verify(message, signature, other.context, pk))
                    self.assertFalse(other.module.shrincs_verify(message, signature, profile.context, pk))

    def test_active_seeds_roots_contexts_and_first_chain_secrets_are_distinct(self):
        self.assertEqual(len({p.fixture_seed("unit-fixtures") for p in self.profiles}), 3)
        self.assertEqual(len({p.context for p in self.profiles}), 3)
        self.assertEqual(len({first_chain_secret(p, p.fixture_seed("unit-fixtures")) for p in self.profiles}), 3)
        self.assertEqual(len({pk for _, _, pk, _ in self.fixtures}), 3)

    def test_shared_seed_control_uses_no_signature_calls(self):
        patches = [mock.patch.object(p.module, "shrincs_sign", side_effect=AssertionError("negative control must not sign"))
                   for p in self.profiles]
        with patches[0], patches[1], patches[2]:
            result = shared_seed_control(self.profiles)
        self.assertTrue(result["same_seed_first_chain_secret_equal_across_profiles"])
        self.assertTrue(result["stateful_roots_differ"])
        self.assertEqual(result["signatures_produced"], 0)

    def test_isolation_and_baseline_byte_parity(self):
        baseline = load_reference(self.upstream)
        self.assertEqual(baseline.WOTS_C_CHAIN_BITS, 4)
        self.assertEqual(len({p.module.__name__ for p in self.profiles}), 3)
        self.assertEqual([p.module.WOTS_C_CHAIN_BITS for p in self.profiles], [4, 6, 7])
        profile, sk, _, rows = self.fixtures[0]
        self.assertEqual(profile.source["upstream_source_sha256"], profile.source["loaded_source_sha256"])
        self.assertEqual(profile.source["unified_diff"], "")
        for counter, message, signature in rows:
            self.assertEqual(baseline.shrincs_sign(message, profile.context, sk, counter, None), signature)

    def test_source_rewrite_requires_one_exact_declaration(self):
        for source in ("", SOURCE_LINE + SOURCE_LINE, "WOTS_C_CHAIN_BITS = 4\n"):
            with self.assertRaises(ValueError):
                rewrite_source(source, 6)
        for bits in (True, 5, 8, -1):
            with self.assertRaises(ValueError):
                rewrite_source(SOURCE_LINE, bits)
        modified, record = rewrite_source(SOURCE_LINE, 7)
        self.assertEqual(modified, "WOTS_C_CHAIN_BITS  = 7\n")
        self.assertEqual(record["declaration_matches"], 1)


if __name__ == "__main__":
    unittest.main()
