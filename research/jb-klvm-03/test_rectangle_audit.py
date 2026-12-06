import unittest
from fractions import Fraction
from rectangle_audit import (
    min_cross_pairs, uniform_offdiag_floor, partition_check, cover_counts,
    conflict_graph, clique_number, chromatic_number, check_matrix_universes,
    check_approximate_covers, gap_example, report,
)


class RectangleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.receipt = report()

    def test_diagonal_exact_and_partial(self):
        self.assertEqual(min_cross_pairs(7, 3), 10)
        self.assertEqual(min_cross_pairs(7, 7), 0)
        self.assertEqual(min_cross_pairs(4, 2), 4)
        self.assertEqual(min_cross_pairs(2, 1), 2)
        self.assertEqual(min_cross_pairs(0, 0), 0)
        self.assertIsNone(min_cross_pairs(1, 0))
        self.assertEqual(uniform_offdiag_floor(4, 2, 1), Fraction(1, 6))
        self.assertEqual(uniform_offdiag_floor(4, 4, 2), Fraction(1, 3))

    def test_partition_exhaustive(self):
        r = self.receipt["partition_audit"]
        self.assertEqual(r["dimensions_checked"], 55)
        self.assertGreater(r["compositions_checked"], 1000)

    def test_general_cover_coloring(self):
        rs = self.receipt["relation_universes"]
        self.assertEqual(sum(r["relations"] for r in rs), 530)
        self.assertTrue(all(r["coloring_mismatches"] == 0 for r in rs))
        # All-ones relation needs only one rectangle.
        self.assertEqual(cover_counts(3)[511], 1)

    def test_sharp_bound_over_all_small_acceptance_matrices(self):
        rs = self.receipt["approximate_cover_audit"]
        self.assertEqual(sum(r["acceptance_matrices"] for r in rs), 66066)
        self.assertEqual(sum(r["completeness_budget_cases"] for r in rs), 54)
        self.assertTrue(all(r["mismatches"] == 0 for r in rs))

    def test_strict_gap(self):
        r = self.receipt["strict_fooling_set_gap_example"]
        self.assertEqual((r["rectangle_cover"],r["fooling_set"]), (4,3))
        self.assertEqual(r["rectangle_cover"], r["chromatic_number"])

    def test_invalid_dimensions(self):
        for args in ((-1,1),(1,-1),(1.0,2)):
            with self.assertRaises(ValueError):
                min_cross_pairs(*args)
        with self.assertRaises(ValueError):
            uniform_offdiag_floor(2,3,1)
        with self.assertRaises(ValueError):
            cover_counts(5)

    def test_scope_is_not_overclaimed(self):
        for key in ("computational_security_established", "bitcoin_factorization_established",
                    "opcode_lower_bound_established"):
            self.assertFalse(self.receipt[key])


if __name__ == "__main__":
    unittest.main()
