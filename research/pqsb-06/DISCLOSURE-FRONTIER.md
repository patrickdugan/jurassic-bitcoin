# PQSB-06C — cumulative pin disclosure at production dimensions

Status: executed CPU selection-only model; no Bitcoin Core, Lean, or production signing in this tranche.
Inputs: Espresso PQSB d021ad902931f606430276268941856df11f1415 (qsb2/p2wsh_pins.py); Jurassic a63ec2836182142522e5ea1b12ff392534a9e69a; Robin Linus, Binohash, https://robinlinus.com/binohash.pdf; BIP143 https://bips.dev/143/.

## Binohash boundary

The JB-PQVM-04 reduced one-puzzle script is not the original two-round Binohash protocol. The latter supplies a transaction attestation for a subsequent BitVM verification and claims classical collision resistance, under its assumptions, of roughly W1+W2 bits. Its use of classical ECDSA signature-size work needs an independent DLP-oracle audit. A proof about an attested payment is different from preventing an invalid payment of the same funding UTXO. The economic and transaction-graph mechanism making a failed proof lose or block collateral must be specified.

BIP143 always commits to the current input outpoint, even with ANYONECANPAY, and does not use FindAndDelete. A proposed precommitted fixed signature or digest in the same funding output faces self-reference through the funding txid. CODESEPARATOR changes scriptCode but does not remove that dependency. This observation applies to that proposed construction only, not a general impossibility result. Finite preauthorized outcome graphs remain a separate comparator with explicit setup and disclosure assumptions.

## History-dependent counting

Let O be the set of all disclosed openings and T the union of exposed tags with tags derivable from O. Commitment identities are unique in this model. Let A(O,T) be the number of distinct ordered h-tuples of openings that survive sequential pin removals. For each pinned slot i, pick g in O minus removed identities, remove it, and require the entry i places below its former index to lie in T and remain available. At the last pin, multiply by the falling factorial of remaining openings for the remaining unpinned positions.

Induction on the pinned prefix gives exact counts: first choices partition the accepted witnesses, and the unpinned suffix has no tag constraints. A is monotone under enlarging the disclosure sets. Identical witness replay leaves the sets unchanged. Independent pool identity domains do not inherit disclosures. These are selection-model facts, not consensus or hash-security proofs.

Conditional bound for the intended distance-gate branch: if every fixed opening assignment has acceptance probability at most product_i p_i under the stipulated fresh-digest random-oracle experiment, then the union bound gives A(O,T) product_i p_i. Exceptional signatures need a separately rederived term E(O,T), including all reachable prefixes with expanded opening sets; do not retain the upstream one-disclosure exceptional term unchanged. If the adversary chooses history adaptively using digest queries, fresh-query conditioning must be justified separately. Counts are not observed forgery rates.

## Executed receipt

Seed 20261207. 32 independent synthetic witness pairs per geometry, rejection-sampled uniformly over ordered candidate tuples satisfying upstream's single-witness arrangement cutoff. This is not a sample from actual transaction signing, and no distance gates were evaluated. The 8/3/2 toy model agrees with brute-force enumeration in 12544 checks, including 12432 ordered distinct-witness pairs (12424 grow). One-disclosure range 1–2, two-disclosure range 2–63.

| n/h/k | one disclosure | two min | two median | two p90 order statistic | two max |
|---|---:|---:|---:|---:|---:|
|79/9/4|120|2237760|32065620|76957440|116860680|
|88/8/6|2|1550|96677|227528|633274|

Median multiplicative increase: 267213.5 and 48338.5 (18.03 and 15.56 log2 units of the intended combinatorial factor). They are not certified security-bit losses for the whole scheme. Final CPU run took 2.255 seconds; initial 128-trial three-disclosure attempt exceeded its time limit, so the executed experiment was reduced to 32 trials and two disclosures. No third-disclosure results claimed.

Full raw second-disclosure counts (first column in every pair is the stated cutoff):
- 79/9/4: [52029360,116860680,38956320,35979120,44102520,47264760,36177240,13726800,9891360,76957440,5274960,25317720,2237760,37639080,24220800,25634160,90636120,9417600,9018720,116830080,39863880,32919480,19537560,22885680,17229840,37067400,7445520,105364800,11459040,31211760,20598480,43050600]
- 88/8/6: [107714,59346,126378,633274,40826,171460,150310,140780,24592,65452,101566,34534,1550,55708,14400,69634,49874,49680,194436,58484,131366,91788,161336,138032,89036,237598,8564,13158,110836,290208,356356,227528]
Sampling attempts 107 and 122 respectively.

## Reproduce (Python 3.10+, no dependencies)

```python
from functools import lru_cache
from itertools import permutations
from math import perm
from random import Random
import json, statistics, time

def witness(n,k,order):
    pool=list(range(n)); tags=[]
    for i,g in enumerate(order):
        if g not in pool: return None
        d=pool.index(g); pool.pop(d)
        if i<k:
            if d+i>=len(pool): return None
            tags.append(pool.pop(d+i))
    return frozenset(order),frozenset(tags)

def count(n,h,k,opens,tags):
    opens,tags=frozenset(opens),frozenset(tags)|frozenset(opens)
    @lru_cache(None)
    def go(i,used,shown):
        gone=used|shown
        if i==k:
            return perm(len(opens-gone),h-k) if len(opens-gone)>=h-k else 0
        total=0
        for g in opens-gone:
            at,skip=g+1,i
            while at<n and (at in gone or skip):
                if at not in gone: skip-=1
                at+=1
            if at<n and at in tags-gone:
                total+=go(i+1,used|{g},shown|{at})
        return total
    return go(0,frozenset(),frozenset())

def brute(n,h,k,opens,tags):
    return sum(w is not None and w[1]<=tags|opens for p in permutations(opens,h) if (w:=witness(n,k,p)) is not None)

def quant(x,p): return sorted(x)[int((len(x)-1)*p)]

def run():
    rng=Random(20261207); results={}
    start=time.perf_counter()
    W=[w for p in permutations(range(8),3) if (w:=witness(8,2,p)) is not None]
    checks=0; pairs=0; grows=0; one=[]; two=[]
    for j,(a,b) in enumerate(W):
        c=count(8,3,2,a,b); one.append(c)
        assert c==brute(8,3,2,a,b); checks+=1
        for l,(d,e) in enumerate(W):
            if j==l: continue
            v=count(8,3,2,a|d,b|e); two.append(v); pairs+=1; grows+=v>c
            assert v==brute(8,3,2,a|d,b|e); checks+=1
    results['toy']={'cross_checks':checks,'pairs':pairs,'grows':grows,'one':[min(one),max(one)],'two':[min(two),max(two)]}
    for n,h,k in [(79,9,4),(88,8,6)]:
        cutoff=perm(h-k,h-k); rows=[]; attempts=0
        for r in range(32):
            opens,tags=frozenset(),frozenset(); counts=[]
            for step in range(2):
                while True:
                    attempts+=1; w=witness(n,k,rng.sample(range(n),h))
                    if w is not None and count(n,h,k,*w)==cutoff: break
                opens|=w[0];tags|=w[1]
                counts.append(count(n,h,k,opens,tags))
            assert counts[0]==cutoff and counts==sorted(counts)
            rows.append(counts)
        results[f'{n}-{h}-{k}']={'trials':len(rows),'sampling_attempts':attempts,'cutoff':cutoff,'rows':rows,'stats':[{'min':min(x),'median':statistics.median(x),'p90_order_stat':quant(x,.90),'max':max(x)} for x in zip(*rows)]}
    results['wall_seconds']=time.perf_counter()-start
    return results
if __name__=='__main__': print(json.dumps(run(),indent=2))
```

## Next gate

Formalize history monotonicity, prove the intended assignment union bound with explicit query conditioning, and derive the expanded exceptional term against the actual interpreter. Test disjoint state pools and a fee-only CPFP path that never exposes a second distinct witness. For Spiral, audit the full two-round Binohash proof relation and separate collateral enforcement from transaction attestation. Keep dynamic-output enforcement open. No mainnet funds or deployment recommendation.
