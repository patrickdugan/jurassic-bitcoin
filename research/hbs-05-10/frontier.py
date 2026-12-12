"""Exact finite codebooks. No cryptographic claims."""

from functools import lru_cache
from math import comb, log2

from gym import ProcessPoolExecutor, digest, emit

D = 2**128


def coeff(n, r, s):
    if s < 0 or s > n * (r - 1):
        return 0
    if not n:
        return int(s == 0)
    return sum(
        (-1) ** j * comb(n, j) * comb(s - j * r + n - 1, n - 1)
        for j in range(min(n, s // r) + 1)
    )


@lru_cache(4)
def suffix(radices, total):
    """Truncated coefficients in reverse order."""
    rows = [[1]]
    for r in reversed(radices):
        prev = rows[-1]
        row = []
        v = 0
        for k in range(min(total + 1, len(prev) + r - 1)):
            if k < len(prev):
                v += prev[k]
            if 0 <= k - r < len(prev):
                v -= prev[k - r]
            row.append(v)
        rows.append(row)
    return rows


def ways(row, s):
    return row[s] if 0 <= s < len(row) else 0


def unrank(radices, s, i):
    rows = suffix(radices, s)
    if type(i) != int or not 0 <= i < ways(rows[-1], s):
        raise ValueError("rank")
    out = []
    for j, r in enumerate(radices):
        for d in range(r):
            w = ways(rows[-2 - j], s - d)
            if i < w:
                out.append(d)
                s -= d
                break
            i -= w
    return tuple(out)


def rank(radices, s, word):
    if len(word) != len(radices) or sum(word) != s:
        raise ValueError("word")
    rows = suffix(radices, s)
    i = 0
    for j, (d, r) in enumerate(zip(word, radices)):
        if type(d) != int or not 0 <= d < r:
            raise ValueError("digit")
        i += sum(ways(rows[-2 - j], s - x) for x in range(d))
        s -= d
    return i


def tail(valid, n):
    # directed upward rounding scaled by 2^256 after each squaring
    scale = D * D
    a = (D - valid) * D
    for _ in range(n):
        a = (a * a + scale - 1) // scale
    return a


def record(kind, n, cap, v, m, c):
    k = min(D, m)
    upper = tail(k, 8 * c)
    return dict(
        mapping=kind,
        chains=n,
        links=cap,
        sign=cap - v,
        verify=v,
        count=m,
        accepted=k,
        bits=round(log2(k), 5),
        mean=round(D / k, 6),
        counter=c,
        wire=[18 + c + 16 * (n + d) for d in (4, 6, 8)],
        failureUpperOver2pow256=upper,
        lifetime_ok=upper <= 1 << 88,
        modulo_preimages=divmod(D, m),
    )


def padded(b):
    r = 2**b
    n = (127 + b) // b
    step = 1 << (n * b - 128)
    cap = n * (r - 1)
    s = (cap + 2 - step) // 2
    m = sum(coeff(n - 1, r, s - d) for d in range(0, r, step))
    row = record("padded", n, cap, cap - s, m, 2 if b <= 7 else 3)
    return dict(row, width=b, step=step, twoByteOK=tail(m, 16) <= 1 << 88)


def search(n):
    target = padded(4)["accepted"]
    # Minimum uniform radix for baseline acceptance, then minimum v.
    lo, hi = 1, 16384
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if coeff(n, mid, n * (mid - 1) // 2) >= target:
            hi = mid
        else:
            lo = mid
    r = hi
    cap = n * (r - 1)
    lo = -1
    hi = cap // 2
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if coeff(n, r, mid) >= target:
            hi = mid
        else:
            lo = mid
    v = hi
    bound = 0
    while comb(bound + n - 1, n - 1) < target:
        bound += 1
    assert bound <= v
    row = record("threshold", n, cap, v, coeff(n, r, v), 2)

    # At fixed links, transfer one unit from longest to shortest until balanced.
    def mixed(total):
        a, k = divmod(total, n)
        return (a + 1,) * (n - k) + (a + 2,) * k

    lo = cap - n
    hi = cap
    while hi - lo > 1:
        z = (lo + hi) // 2
        if ways(suffix(mixed(z), z // 2)[-1], z // 2) >= target:
            hi = z
        else:
            lo = z
    rad = mixed(hi)
    count = ways(suffix(rad, hi // 2)[-1], hi // 2)
    for idx in (0, count // 2, count - 1):
        assert rank(rad, hi // 2, unrank(rad, hi // 2, idx)) == idx
    return [
        dict(row, radix=r, lower=bound),
        dict(record("mixed", n, hi, hi // 2, count, 2), radices=rad, lower=bound),
    ]


def grind(case):
    # 16 distinct synthetic digests x 65536 counters, including failures.
    count = 0
    for j in range(16):
        prefix = (
            digest(b"HBS06 seed")[:16]
            + bytes(48)
            + bytes(9)
            + bytes([j])
            + digest(bytes([j, case]))
            + bytes(8)
        )
        for i in range(65536):
            h = int.from_bytes(digest(prefix + i.to_bytes(2, "big"))[:16], "big")
            if case == 8:
                count += sum(h.to_bytes(16, "big")) == 2040
            else:
                count += h < threshold
    return dict(map=case, trials=2**20, accepted=count)


threshold = coeff(20, 92, 835)


def main():
    with ProcessPoolExecutor(2) as pool:
        padded_rows = list(pool.map(padded, range(4, 13)))
        rows = sum(pool.map(search, range(12, 33)), [])
        trials = list(pool.map(grind, [8, 92]))
    assert [r["wire"][:2] for r in padded_rows[4:7]] == [
        [341, 373],
        [325, 357],
        [293, 325],
    ]
    # Size vs verifier links conditional on >= baseline cardinality and lifetime.
    candidates = [
        r
        for r in rows + padded_rows
        if r["accepted"] >= padded_rows[0]["accepted"] and r["lifetime_ok"]
    ]

    def dominates(a, b):
        x, y = (a["wire"][0], a["verify"]), (b["wire"][0], b["verify"])
        return x != y and all(i <= j for i, j in zip(x, y))

    pareto = [
        (r["mapping"], r["chains"], r["wire"][0], r["verify"])
        for r in candidates
        if not any(dominates(a, r) for a in candidates)
    ]
    emit(
        "frontier.json",
        dict(padded=padded_rows, enumerative=rows, pareto=pareto, trials=trials),
    )
    print(pareto, trials)


if __name__ == "__main__":
    main()
