"""Joint signing and verification ceilings for independent products of chains."""

import itertools, json, sys, hashlib
from pathlib import Path
from math import comb
from functools import lru_cache

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from frontier import padded, coeff, rank, unrank, search


def balanced(n, t):
    a, k = divmod(t, n)
    return (a + 1,) * (n - k) + (a + 2,) * k


@lru_cache(10000)
def count(n, s, v):
    # Inclusion-exclusion grouped by the two balanced radix values.
    a, k = divmod(s + v, n)
    m = min(s, v)
    return sum(
        (-1) ** (i + j)
        * comb(n - k, i)
        * comb(k, j)
        * comb(m - i * (a + 1) - j * (a + 2) + n - 1, n - 1)
        for i in range(min(n - k, m // (a + 1)) + 1)
        for j in range(min(k, (m - i * (a + 1)) // (a + 2)) + 1)
    )


def brute():
    # Longest antichain by exhaustive comparable-mask deletion.
    cases = 0
    for n in (1, 2, 3):
        for s, v in itertools.product(range(4), repeat=2):
            best = 0
            for caps in itertools.product(range(s + v + 1), repeat=n):
                if sum(caps) > s + v:
                    continue
                words = [
                    w
                    for w in itertools.product(*(range(c + 1) for c in caps))
                    if sum(w) <= v and sum(caps) - sum(w) <= s
                ]
                masks = []
                for x in words:
                    masks.append(
                        sum(
                            1 << j
                            for j, y in enumerate(words)
                            if all(a <= b for a, b in zip(x, y))
                            or all(b <= a for a, b in zip(x, y))
                        )
                    )

                def width(mask):
                    if not mask:
                        return 0
                    i = mask.bit_length() - 1
                    return max(width(mask ^ (1 << i)), 1 + width(mask & ~masks[i]))

                best = max(best, width((1 << len(words)) - 1))
                cases += 1
            assert best == count(n, s, v)
    return cases


def minimum(n, v, m):
    if comb(n - 1 + v, n - 1) < m:
        return None
    lo, hi = -1, n * v
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if count(n, mid, v) >= m:
            hi = mid
        else:
            lo = mid
    assert count(n, hi, v) >= m and (hi == 0 or count(n, hi - 1, v) < m)
    return hi


def run():
    m = padded(4)["count"]
    rows = []
    for n in range(12, 33):
        u = search(n)[0]
        b = u["verify"]
        for v in sorted({240, 500, 835, 1222, 2040, 6651, b, u["lower"]}):
            s = minimum(n, v, m)
            rows.append(
                dict(
                    n=n,
                    v=v,
                    min_sign=s,
                    count=None if s is None else count(n, s, v),
                    radices=None if s is None else sorted(set(balanced(n, s + v))),
                )
            )
    # Equal budgets with n-1 chains embed by appending a zero-cap chain.
    assert count(31, 240, 240) < m == count(32, 240, 240)
    for n in (20, 31):
        v = 835 if n == 20 else 240
        s = minimum(n, v, m)
        rad = balanced(n, s + v)
        for i in (0, m // 2, m - 1):
            assert rank(rad, v, unrank(rad, v, i)) == i
    # Cross-check pinned historical four-layer stateless codebooks.
    from compact_frontier import GOLF_LAYERS

    for n, r, v, c in GOLF_LAYERS:
        assert coeff(n, r, v) == c
    return dict(
        target=m,
        max31=count(31, 240, 240),
        small_products=brute(),
        golf=GOLF_LAYERS,
        rows=rows,
    )


if __name__ == "__main__":
    data = (json.dumps(run(), sort_keys=True, indent=2) + "\n").encode()
    output = HERE / "joint.json"
    if "--write" in sys.argv:
        output.write_bytes(data)
    else:
        assert output.read_bytes() == data
    print(hashlib.sha256(data).hexdigest())
