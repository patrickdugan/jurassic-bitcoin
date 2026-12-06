"""Finite partial-domain rectangle and bounded local-tree audit.

Pure abstract Boolean relations. No Bitcoin implementation, cryptographic
operations, keys, transaction creation, or security reduction.
"""
from functools import lru_cache
from itertools import combinations, product
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "jb-klvm-03"))
from rectangle_audit import cover_counts, chromatic_number, min_cross_pairs


def subsets(mask):
    sub = mask
    while True:
        yield sub
        if sub == 0:
            return
        sub = (sub - 1) & mask


def partial_conflict(n, positive, negative):
    """An edge exists only if a crossed cell is explicitly forbidden.

    Unspecified cells are outside the eligible domain.
    """
    full = (1 << (n*n)) - 1
    if positive & negative or (positive | negative) & ~full:
        raise ValueError("invalid partial relation")
    cells = [(i, j) for i in range(n) for j in range(n)
             if positive >> (i*n+j) & 1]
    adj = [set() for _ in cells]
    for a,b in combinations(range(len(cells)),2):
        i,j = cells[a]
        u,v = cells[b]
        if negative & ((1 << (i*n+v)) | (1 << (u*n+j))):
            adj[a].add(b)
            adj[b].add(a)
    return adj


def partial_audit():
    rows = []
    for n in (1,2,3):
        dp = cover_counts(n)
        full = (1 << (n*n))-1
        checked = completions = 0
        for p in range(full+1):
            for neg in subsets(full ^ p):
                free = full ^ (p|neg)
                costs = [dp[p|s] for s in subsets(free)]
                expected = min(costs)
                observed = chromatic_number(partial_conflict(n,p,neg))
                assert observed == expected
                checked += 1
                completions += len(costs)
        assert checked == 3**(n*n)
        rows.append({"labels":n,"partial_relations":checked,
                     "completions_checked":completions,"mismatches":0})
    return rows


def monochromatic_cost(n, eligible_offdiag, labels):
    return sum(bool(eligible_offdiag >> (i*n+j) & 1) and labels[i]==labels[j]
               for i in range(n) for j in range(n) if i!=j)


def partial_error_audit():
    """Exact error counts for the complete diagonal on a partial domain.

    Compare every directed eligibility pattern and transcript budget with
    all full acceptance matrices and with all possible label assignments.
    """
    n=3
    dp=cover_counts(n)
    full=(1<<(n*n))-1
    diag=sum(1<<(i*n+i) for i in range(n))
    off=full^diag
    checks=0
    for eligible in subsets(off):
        for L in range(1,n+1):
            by_partition=min(monochromatic_cost(n,eligible,labels)
                             for labels in product(range(L),repeat=n))
            by_rect=min((m&eligible).bit_count() for m in range(full+1)
                        if m&diag==diag and dp[m]<=L)
            assert by_partition==by_rect
            checks+=1
    return {"labels":n,"eligibility_patterns":1<<(n*(n-1)),
            "budget_cases":checks,"mismatches":0,
            "complete_grid_budget_2":min_cross_pairs(3,2),
            "empty_cross_domain_budget_1":0}


@lru_cache(maxsize=None)
def trees(depth):
    """All fixed local Boolean decision trees over two labels per side."""
    halts=(("halt",False),("halt",True))
    if depth==0:
        return halts
    children=trees(depth-1)
    return halts+tuple((side,mask,t,f) for side in ("left","right")
                       for mask in range(4) for t in children for f in children)


def evaluate(t,p,o):
    if t[0]=="halt":
        return t[1]
    side,mask,a,b=t
    index=p if side=="left" else o
    return evaluate(a if mask>>index&1 else b,p,o)


def rectangles(t):
    """Each accepting leaf becomes a rectangle of local constraints."""
    if t[0]=="halt":
        return [(3,3)] if t[1] else []
    side,mask,a,b=t
    out=[]
    for child,guard in ((a,mask),(b,3^mask)):
        for rows,cols in rectangles(child):
            out.append((rows&guard,cols) if side=="left" else (rows,cols&guard))
    return out


def local_tree_audit():
    rows=[]
    for d in range(3):
        checked=0
        for t in trees(d):
            rect=rectangles(t)
            assert len(rect)<=2**d
            for p,o in product(range(2),repeat=2):
                represented=any((a>>p&1) and (b>>o&1) for a,b in rect)
                assert represented==evaluate(t,p,o)
                checked+=1
        rows.append({"depth":d,"trees":len(trees(d)),"pair_checks":checked,
                     "mismatches":0})
    return rows


def tangent_audit():
    # Integer affine lower bound and equality at both neighboring integers.
    count=0
    for q in range(21):
        for n in range(41):
            excess=n*(n-1)-(2*q*n-q*(q+1))
            assert excess==(n-q)*(n-q-1)
            assert excess>=0
            assert (excess==0)==(n==q or n==q+1)
            count+=1
    return {"bucket_cases":count,"mismatches":0}


def report():
    return {"schema":"jb-klvm04-partial-domain-capacity-v1",
            "scope":"finite abstract predicates and fixed local trees",
            "partial_domains":partial_audit(),
            "partial_error":partial_error_audit(),
            "local_trees":local_tree_audit(),
            "tangent":tangent_audit(),
            "actual_script_correspondence_proved":False,
            "actual_script_capacity_bound_proved":False,
            "computational_security_proved":False,
            "stock_consensus_candidate_established":False}


if __name__=="__main__":
    print(json.dumps(report(),indent=2))
