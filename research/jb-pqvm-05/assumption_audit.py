"""Abstract public-predicate and contributor-coverage analysis.

No Bitcoin transaction construction, cryptographic search, or signing.
These finite examples test logical implications and allocation bounds.
"""
from fractions import Fraction
from itertools import product
import json


def acceptance_counts(rows):
    rows = tuple(tuple(row) for row in rows)
    if not rows or not rows[0] or any(len(r) != len(rows[0]) for r in rows):
        raise ValueError("nonempty rectangular finite predicate required")
    if any(type(b) is not bool for r in rows for b in r):
        raise ValueError("Boolean acceptance required")
    return tuple(sum(r) for r in rows), len(rows[0])


def expected_trials(count, total):
    """Independent uniform sampling with replacement; None denotes infinity."""
    if type(count) is not int or type(total) is not int or not 0 <= count <= total or total == 0:
        raise ValueError("invalid population")
    return Fraction(total, count) if count else None


def bounded_trials(count, total, budget):
    """Expected number of trials, stopping on acceptance or at a fixed budget."""
    expected_trials(count, total)
    if type(budget) is not int or budget < 0:
        raise ValueError("invalid budget")
    miss = Fraction(total-count, total)
    return sum((miss**i for i in range(budget)), Fraction(0))


def coverage_bounds(group_sizes, selections):
    """Minimum number of selected items from each group, without quotas.

    Exact combinatorial lower bound for selection without replacement.
    This is a coverage condition only, with no cryptographic security claim.
    """
    sizes = tuple(group_sizes)
    if not sizes or any(type(n) is not int or n <= 0 for n in sizes):
        raise ValueError("nonempty positive groups")
    if type(selections) is not int or not 0 <= selections <= sum(sizes):
        raise ValueError("selection outside population")
    n = sum(sizes)
    minima = tuple(max(0, selections - (n-s)) for s in sizes)
    return {"population": n, "selections": selections, "groups": sizes,
            "minimum_each": minima, "every_group_required": all(x > 0 for x in minima)}


def quota_check(group_sizes, quotas, selections):
    """Feasibility of selecting at least q_i items from every contributor."""
    sizes, quotas = tuple(group_sizes), tuple(quotas)
    coverage_bounds(sizes, selections)
    if len(sizes) != len(quotas) or any(type(q) is not int or q < 0 or q > n
                                       for n,q in zip(sizes,quotas)):
        raise ValueError("invalid quota vector")
    feasible = sum(quotas) <= selections
    return {"feasible": feasible, "all_groups_mandatory": feasible and all(q > 0 for q in quotas),
            "minimum_quota_total": sum(quotas),
            "scope": "abstract selection coverage, not a PQSB construction"}


def report():
    public_balanced = [(True,False,False,False),(False,True,False,False)]
    public_policy_gate = [(True,True,True,True),(False,False,False,False)]
    rows = []
    for name, table in (("balanced_public_predicate",public_balanced),
                        ("public_policy_gate_countermodel",public_policy_gate)):
        counts, n = acceptance_counts(table)
        rows.append({"case":name, "accepting_counts":counts, "population":n,
                     "expected_trials":[str(expected_trials(c,n)) if c else "infinite" for c in counts]})
    return {"schema":"jb-pqvm05-assumption-audit-v1",
            "scope":"finite noncryptographic model",
            "public_predicates":rows,
            "coverage":[coverage_bounds(s,h) for s,h in [((27,27),8),((18,18,18),8),
                        ((4,4,4),9),((4,4,4),8)]],
            "quota_example":quota_check((18,18,18),(1,1,1),8),
            "no_consensus_equivalence_claim":True,"production_ready":False}

if __name__ == "__main__":
    print(json.dumps(report(),indent=2))
