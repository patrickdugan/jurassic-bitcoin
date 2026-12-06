"""Finite separator and support-profile audit.

Pure Boolean relations and finite assignments, with no cryptography,
transaction construction, or Bitcoin execution. These are abstract models
of the information interface, not an actual consensus correspondence.
"""
from itertools import product
from fractions import Fraction
from pathlib import Path
import json
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"jb-klvm-03"))
from rectangle_audit import cover_counts


def rectangle_mask(n, left, right):
    return sum(1<<(i*n+j) for i in range(n) for j in range(n)
               if (left>>i&1) and (right>>j&1))


def union_mask(n, rectangles):
    result=0
    for l,r in rectangles:
        result |= rectangle_mask(n,l,r)
    return result


def merge_profiles(rectangles, by="right"):
    """Exact union-preserving coalescing of equal observable supports."""
    if by not in ("left","right"):
        raise ValueError("unknown side")
    grouped={}
    for l,r in rectangles:
        if not l or not r:
            continue
        key,other=(r,l) if by=="right" else (l,r)
        grouped[key]=grouped.get(key,0)|other
    return sorted((other,key) if by=="right" else (key,other)
                  for key,other in grouped.items())


def undominated(rectangles):
    """Drop rectangles contained in another, preserving the union."""
    rows=sorted(set((l,r) for l,r in rectangles if l and r))
    return [(l,r) for l,r in rows
            if not any((l,r)!=(a,b) and l&a==l and r&b==r for a,b in rows)]


def normalized(rectangles):
    """Repeat elementary compression to a fixed point, not optimal cover."""
    cur=sorted(set((l,r) for l,r in rectangles if l and r))
    while True:
        nxt=undominated(merge_profiles(merge_profiles(cur,"left"),"right"))
        if len(nxt)==len(cur):
            assert nxt==cur
            return nxt
        cur=nxt


def profile_audit():
    n=2
    dp=cover_counts(n)
    possible=list(product(range(1<<n),repeat=2))
    cases=improved=strict=nonoptimal=0
    for advice in product(possible,repeat=3):
        raw=union_mask(n,advice)
        left=merge_profiles(advice,"left")
        right=merge_profiles(advice,"right")
        norm=normalized(advice)
        assert all(union_mask(n,c)==raw for c in (left,right,norm))
        assert dp[raw]<=len(norm)<=min(len(left),len(right))
        cases+=1
        improved+=len(norm)<len(advice)
        strict+=len(norm)<min(len(left),len(right))
        nonoptimal+=len(norm)>dp[raw]
    return {"raw_advice_values":3,"cases":cases,
            "union_mismatches":0,"normalized_less_than_raw":improved,
            "strictly_better_than_single_side_merge":strict,
            "normalization_not_optimal_cases":nonoptimal}


def separator_join(left_rows,right_rows):
    """Join two relations using one common separator assignment."""
    return {(p,o) for p,s,l in left_rows for o,t,r in right_rows if s==t}


def local_projection(left_rows,right_rows):
    """Independently eliminate private slots, retaining common assignment."""
    left={(p,s) for p,s,l in left_rows}
    right={(o,s) for o,s,r in right_rows}
    return {(p,o) for p,s in left for o,t in right if s==t}


def decode_relation(mask,universe):
    return {row for i,row in enumerate(universe) if mask>>i&1}


def separator_audit():
    # One binary public label, one binary common variable, one binary
    # private variable per side. Every subset of the 8-element universe.
    universe=list(product((0,1),repeat=3))
    relations=[decode_relation(m,universe) for m in range(1<<len(universe))]
    cases=0
    for left in relations:
        for right in relations:
            assert separator_join(left,right)==local_projection(left,right)
            cases+=1
    return {"local_tables_per_side":len(relations),"paired_tables":cases,"mismatches":0}


def unique_footprint(queries):
    """A reusable slot is counted by identity, not by number of reads."""
    return sorted(set(queries))


def assignment_count(domains,footprint):
    count=1
    for slot in unique_footprint(footprint):
        if slot not in domains or type(domains[slot]) is not int or domains[slot]<0:
            raise ValueError("invalid slot domain")
        count*=domains[slot]
    return count


def projection_audit():
    # Abstract slot traces of length 0..5; three slots with binary domains.
    # Enumerate all complete assignments and compare their distinct projections.
    cases=0
    domains={0:2,1:2,2:2}
    assignments=list(product((0,1),repeat=3))
    for length in range(6):
        for trace in product(range(3),repeat=length):
            projected={tuple(a[i] for i in trace) for a in assignments}
            assert len(projected)==assignment_count(domains,trace)
            cases+=1
    return {"read_traces":cases,"full_assignments":len(assignments),"mismatches":0,
            "five_repeated_reads_capacity":assignment_count(domains,[0]*5),
            "three_distinct_reads_capacity":assignment_count(domains,[0,1,2])}


def report():
    return {"schema":"jb-klvm05-separator-profiles-v1",
            "scope":"finite abstract constraint separator and observable supports",
            "separator_join":separator_audit(),
            "support_profiles":profile_audit(),
            "shared_slot_projection":projection_audit(),
            "actual_script_correspondence_proved":False,
            "actual_script_capacity_bound_proved":False,
            "computational_security_proved":False,
            "stock_consensus_candidate_established":False}


if __name__=="__main__":
    print(json.dumps(report(),indent=2))
