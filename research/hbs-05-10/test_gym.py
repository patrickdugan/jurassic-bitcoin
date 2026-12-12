import itertools
import json
import math
import unittest

from batch import included, proof, transition, tree
from frontier import D, coeff, padded, rank, search, tail, unrank
from gym import HERE
from live import auth, encode, keys, slot
from recovery import State


class Math(unittest.TestCase):
    def test_all_small_words(self):
        rad = (3, 2, 5, 4)
        for s in range(11):
            words = [x for x in itertools.product(*map(range, rad)) if sum(x) == s]
            for i, x in enumerate(words):
                self.assertEqual(rank(rad, s, x), i)
                self.assertEqual(unrank(rad, s, i), x)
            self.assertRaises(ValueError, unrank, rad, s, len(words))

    def test_bad_digit(self):
        self.assertRaises(ValueError, rank, (2, 3), 3, (2, 1))

    def test_exact_counts(self):
        for n in range(1, 6):
            for r in (2, 3, 5):
                self.assertEqual(sum(coeff(n, r, s) for s in range(n * r)), r**n)

    def test_tail_rounding(self):
        for p in (1, D // 5, D - 1):
            for k in range(5):
                self.assertGreaterEqual(
                    tail(p, k) * D ** (1 << k), D**2 * (D - p) ** (1 << k)
                )

    def test_tail_threshold(self):
        for b in range(4, 13):
            row = padded(b)
            self.assertEqual(row["twoByteOK"], b <= 7)
            self.assertTrue(row["lifetime_ok"])

    def test_prior_golf(self):
        for n, r, v in [
            (18, 155, 1314),
            (19, 117, 1069),
            (20, 92, 835),
            (21, 73, 721),
            (22, 60, 596),
        ]:
            row = search(n)[0]
            self.assertEqual((row["radix"], row["verify"]), (r, v))

    def test_combinatorial_floor(self):
        for n in (12, 20, 32):
            h = search(n)[0]["lower"]
            self.assertLess(math.comb(h + n - 2, n - 1), padded(4)["count"])

    def test_padded_matches_historical(self):
        from compact_frontier import digest128_profile

        for b in range(4, 9):
            old = digest128_profile(b)
            self.assertEqual(old["target_sum"], padded(b)["sign"])

    def test_samples(self):
        rows = json.loads((HERE / "results/samples.json").read_bytes())
        self.assertEqual(len({r["binding"] for r in rows}), 40)
        self.assertEqual(sum(r["verified"] for r in rows), 10240)


class Controls(unittest.TestCase):
    def setUp(self):
        self.s = State("k", 8)
        self.s.apply(["grant", "g", 0, 8, 1])
        self.s.apply(["lease", "g", 0, 4, [1]])

    def bad(self, *args):
        old = self.s.root()
        self.assertRaises(ValueError, self.s.apply, list(args))
        self.assertEqual(self.s.root(), old)

    def test_scope(self):
        self.bad("lease", "g", 4, 9, [1])
        self.bad("lease", "g", 3, 5, [1])
        self.bad("lease", "g", 4, 6, [2])
        self.bad("pending", "g", False, 1, [1])
        self.bad("pending", "g", 5, 6, [1])

    def test_final(self):
        self.s.apply(["pending", "g", 0, 1, [1, "x"]])
        self.bad("sign", "g", 0, 1, [1, "y"])
        self.s.apply(["sign", "g", 0, 1, [1, "x"]])
        self.bad("pending", "g", 0, 1, [1, "x"])
        self.s.apply(["burn", "g", 1, 2, None])
        self.bad("pending", "g", 1, 2, [1, "x"])

    def test_revoked(self):
        self.s.apply(["revoke", "g", 0, 8, None])
        self.bad("pending", "g", 0, 1, [1, "x"])
        self.bad("grant", "g", 0, 8, 1)

    def test_leaf_identity(self):
        def compute(i):
            return slot(
                [dict(key="k", epoch=i, committee=i)],
                [dict(leaf=0, outpoint=i, intent=i)],
            )

        self.assertEqual(compute(1), compute(2))

    def test_paths(self):
        t = tree([b"a", b"b"])
        p = proof(t, 0)
        self.assertFalse(included(b"a", 1, p, t[-1][0]))
        self.assertFalse(included(b"a", 0, p, b"x"))

    def test_metadata_and_auth(self):
        g = ["regtest", 1, "fixture", 8192, "d", keys("batch-device")[0].hex(), 0, 1]
        owner = auth("batch-owner", b"grant/", g)
        old = State("fixture", 8192).root()
        rows = [encode(["sign", 0, "00" * 32])]
        d = auth("batch-device", b"batch/", [old, g, tree(rows)[-1][0].hex()])
        transition(old, g, owner, rows, d)
        for args in [
            (old, g, owner, rows, owner),
            (old, g, d, rows, d),
            ("00", g, owner, rows, d),
            (old, g, owner, [encode(["burn", 0, "00" * 32])], d),
        ]:
            self.assertRaises(ValueError, transition, *args)


if __name__ == "__main__":
    unittest.main()
