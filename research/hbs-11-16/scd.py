"""Independent finite witnesses for the HBS joint chain-capacity theorem."""
import itertools
import json
from pathlib import Path


def decompose(caps):
    """Peel each product of two chains into saturated symmetric chains."""
    chains = [[()]]
    for b in caps:
        out = []
        for chain in chains:
            a = len(chain) - 1
            for k in range(min(a, b) + 1):
                out.append([chain[i] + (k,) for i in range(a-k+1)] +
                           [chain[a-k] + (j,) for j in range(k+1, b+1)])
        chains = out
    return chains


def coefficient(caps, rank):
    """Independent sliding-window DP; cap is the maximum index, not radix."""
    if rank < 0 or rank > sum(caps):
        return 0
    row = [1] + [0]*rank
    for cap in caps:
        nxt, window = [], 0
        for j in range(rank+1):
            window += row[j]
            if j > cap:
                window -= row[j-cap-1]
            nxt.append(window)
        row = nxt
    return row[rank]


def balanced(n, total):
    q, r = divmod(total, n)
    return (q,)*(n-r) + (q+1,)*r


def capacity(n, sign, verify):
    return coefficient(balanced(n, sign+verify), min(sign, verify))


def check_partition(caps, chains):
    seen = set()
    total = sum(caps)
    for chain in chains:
        assert chain and sum(chain[0])+sum(chain[-1]) == total
        for word in chain:
            assert len(word) == len(caps) and all(0 <= x <= a for x, a in zip(word,caps))
            assert word not in seen
            seen.add(word)
        for x,y in zip(chain,chain[1:]):
            assert all(a <= b for a,b in zip(x,y)) and sum(y)-sum(x) == 1
    assert seen == set(itertools.product(*(range(a+1) for a in caps)))
    for rank in range(total+1):
        assert sum(sum(c[0]) <= rank <= sum(c[-1]) for c in chains) == coefficient(caps,rank)
    return len(seen)


def minimum_sign(n, verify, target):
    lo, hi = -1, n*verify
    if capacity(n,hi,verify) < target:
        return None
    while hi-lo > 1:
        mid = (hi+lo)//2
        if capacity(n,mid,verify) >= target:
            hi = mid
        else:
            lo = mid
    assert capacity(n,hi,verify) >= target
    assert hi == 0 or capacity(n,hi-1,verify) < target
    return hi


def run():
    assert __debug__, "assertions required"
    products = words = balances = crossings = 0
    for n in range(1,5):
        for caps in itertools.product(range(4), repeat=n):
            chains = decompose(caps)
            words += check_partition(caps,chains)
            products += 1
            total = sum(caps)
            for m in range(total//2+1):
                # Every chain intersecting the truncated ideal crosses rank m.
                for chain in chains:
                    if sum(chain[0]) <= m:
                        assert any(sum(w) == m for w in chain)
                        crossings += 1
            for rank in range(total+1):
                assert coefficient(caps,rank) <= coefficient(balanced(n,total),rank)
                balances += 1
    baseline = coefficient((15,)*32,240)
    assert baseline == 5181241160064611531897369560287267312
    assert capacity(31,240,240) == 792281269671342175969537518050107040
    assert capacity(32,240,240) == baseline
    cases = [(31,240,baseline,277),(20,835,baseline,985),(16,2040,baseline,3079),
             (32,300,2**128,259),(31,300,2**128,295),(20,1200,2**128,1063),
             (16,3200,2**128,3152)]
    rows = []
    for n,v,target,expected in cases:
        s = minimum_sign(n,v,target)
        assert s == expected
        rows.append(dict(n=n,verify=v,min_sign=s,target=str(target),
                         attained=str(capacity(n,s,v)),previous=str(capacity(n,s-1,v))))
    # Wire sizes of direct encoders at 16 leaves: 18 metadata + 64 path.
    assert [82+16*n for n in (20,16)] == [402,338]
    return dict(status="PASS",products=products,words=words,rank_bounds=balances,
                chain_crossings=crossings,minimum_sign=rows,
                scope="Finite constructive SCD checks and exact integer arithmetic; no Lean theorem or signature security claim.")


if __name__ == "__main__":
    data = json.dumps(run(),indent=2,sort_keys=True)+"\n"
    path = Path(__file__).with_name("scd-receipt.json")
    import sys
    if sys.argv[1:] == ["--write"]:
        path.write_bytes(data.encode())
    else:
        assert path.read_bytes() == data.encode()
    print(data,end="")
