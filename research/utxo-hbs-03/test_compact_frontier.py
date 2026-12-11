"""Independent finite checks of exact codebook counts and projection boundaries."""
from collections import Counter
from fractions import Fraction
import itertools
import math
import unittest

from compact_frontier import (GOLF_LAYERS, coefficient_inclusion_exclusion,
                              digest128_profile, probability_record, rank_counts,
                              run_receipt, uniform_profile, wire_size)


class CompactFrontierTests(unittest.TestCase):
    def test_small_counts_match_direct_enumeration(self):
        for chains in range(5):
            for radix in range(2, 5):
                actual = Counter(map(sum, itertools.product(range(radix), repeat=chains)))
                self.assertEqual(rank_counts(chains, radix),
                                 tuple(actual[i] for i in range(chains * (radix - 1) + 1)))

    def test_inclusion_exclusion_matches_every_small_coefficient(self):
        for chains in range(7):
            for radix in range(2, 8):
                for total, expected in enumerate(rank_counts(chains, radix)):
                    self.assertEqual(coefficient_inclusion_exclusion(chains, radix, total), expected)

    def test_histogram_mass_symmetry_and_middle_maximum(self):
        for chains, radix in ((32, 16), (26, 32), (22, 64), (19, 128), (16, 256), (21, 54)):
            row = rank_counts(chains, radix)
            self.assertEqual(sum(row), radix ** chains)
            self.assertEqual(row, row[::-1])
            self.assertEqual(row[len(row) // 2], max(row))

    def test_small_antichain_width_by_exhaustive_subsets(self):
        for chains, radix in ((2, 2), (3, 2), (2, 3)):
            words = list(itertools.product(range(radix), repeat=chains))
            comparable = [(i, j) for i, a in enumerate(words) for j, b in enumerate(words)
                          if i < j and (all(x <= y for x, y in zip(a, b))
                                        or all(y <= x for x, y in zip(a, b)))]
            largest = 0
            for subset in range(1 << len(words)):
                if subset.bit_count() <= largest:
                    continue
                if all(not ((subset >> i) & 1 and (subset >> j) & 1) for i, j in comparable):
                    largest = subset.bit_count()
            self.assertEqual(largest, max(rank_counts(chains, radix)))

    def test_padded_digest_mapping_counts_128_bit_domain(self):
        for b in range(4, 9):
            profile = digest128_profile(b)
            chains, radix = profile["chains"], profile["radix"]
            self.assertEqual((chains - 1) * b + profile["last_digit_bits"], 128)
            self.assertEqual(radix ** (chains - 1) * (1 << profile["last_digit_bits"]), 1 << 128)
            if b in (4, 8):
                self.assertEqual(profile["codebook_count_decimal"],
                                 uniform_profile(chains, radix)["codebook_count_decimal"])
            else:
                self.assertLess(int(profile["codebook_count_decimal"]),
                                max(rank_counts(chains, radix)))

    def test_current_baseline_and_golf_source_counts(self):
        baseline = digest128_profile(4)
        self.assertEqual((baseline["chains"], baseline["radix"], baseline["target_sum"]), (32, 16, 240))
        self.assertEqual(baseline["signature_bytes_if_hbs02_format_depth4"], 596)
        for chains, radix, total, declared in GOLF_LAYERS:
            self.assertEqual(coefficient_inclusion_exclusion(chains, radix, total), declared)

    def test_shorter_same_radix_codebooks_cannot_keep_baseline_cardinality(self):
        baseline = max(rank_counts(32, 16))
        for chains in (18, 20, 21, 22):
            self.assertLess(max(rank_counts(chains, 16)), baseline)

    def test_grind_probability_matches_exact_small_fraction(self):
        record = probability_record(3, 8, 5)
        self.assertEqual(record["acceptance_probability_exact"], {"numerator": "3", "denominator": "8"})
        self.assertEqual(record["expected_independent_draws_exact"], {"numerator": "8", "denominator": "3"})
        self.assertAlmostEqual(record["failure_log2"], math.log2(float(Fraction(5, 8) ** 5)), places=8)

    def test_work_orientation_and_conditional_wire_size(self):
        p = uniform_profile(21, 54, 444)
        self.assertEqual((p["signing_chain_steps"], p["verification_chain_steps"]), (444, 669))
        self.assertEqual(p["public_key_chain_steps"], 21 * 53)
        self.assertEqual((wire_size(20, 4), wire_size(21, 4), wire_size(22, 6)), (404, 420, 468))
        with self.assertRaises(ValueError):
            wire_size(20, 0)

    def test_bounded_inputs_and_receipt_scope(self):
        for dimensions in ((True, 16), (65, 16), (2, 257), (-1, 16)):
            with self.assertRaises(ValueError):
                rank_counts(*dimensions)
        receipt = run_receipt()
        self.assertEqual(len(receipt["golf_declared_layers"]), 4)
        self.assertTrue(all(p["source_count_reproduced"] for p in receipt["golf_declared_layers"]))
        self.assertFalse(receipt["source_observations"]["golf_acceptance_rerun"])
        control = next(x for x in receipt["same_radix_reduction_controls"] if x["chains"] == 20)
        hard_grind = control["grind_if_omitted_digest_bits_are_required_zero"]
        self.assertGreater(hard_grind["log2_expected_independent_draws"], 53)
        self.assertLess(hard_grind["success_union_bound_log2"], -37)


if __name__ == "__main__":
    unittest.main()
