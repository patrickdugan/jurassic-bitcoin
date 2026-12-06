"""Structural separator analysis for a finite Boolean constraint language.

No Bitcoin execution, cryptographic primitives, signatures, transaction
construction or security reduction. All variables are abstract Boolean labels.
The graph bound is relative to a supplied conjunctive factorization.
"""
from itertools import product
import json

P, O, X, Y = range(4)
VARS = (P, O, X, Y)
SLOTS = (X, Y)
ALL = tuple(product((False, True), repeat=4))


def evaluate(e, env):
    op = e[0]
    if op == "lit":
        return e[1]
    if op == "read":
        return env[e[1]]
    if op == "neg":
        return not evaluate(e[1], env)
    if op == "both":
        return evaluate(e[1], env) and evaluate(e[2], env)
    if op == "branch":
        return evaluate(e[2] if evaluate(e[1], env) else e[3], env)
    raise ValueError("unsupported expression")


def deps(e):
    op = e[0]
    if op == "lit":
        return frozenset()
    if op == "read":
        return frozenset((e[1],))
    if op in ("neg", "both", "branch"):
        expected = {"neg": 2, "both": 3, "branch": 4}[op]
        if len(e) != expected:
            raise ValueError("invalid expression arity")
        return frozenset().union(*(deps(x) for x in e[1:]))
    raise ValueError("unsupported expression")


def semantic_deps(e):
    """Exact only for the four-variable finite fixture."""
    support = set()
    for i in VARS:
        for env in ALL:
            alternate = tuple(not v if j == i else v for j, v in enumerate(env))
            if evaluate(e, env) != evaluate(e, alternate):
                support.add(i)
                break
    return frozenset(support)


def expression_audit():
    leaves = [("lit", False), ("lit", True)] + [("read", i) for i in VARS]
    terms = leaves + [("neg", a) for a in leaves]
    terms += [("both", a, b) for a, b in product(leaves, repeat=2)]
    terms += [("branch", c, a, b) for c, a, b in product(leaves, repeat=3)]
    cases = strict = 0
    for e in terms:
        support = deps(e)
        seen = {}
        for env in ALL:
            key = tuple(env[i] for i in sorted(support))
            v = evaluate(e, env)
            assert seen.setdefault(key, v) == v
            cases += 1
        actual = semantic_deps(e)
        assert actual <= support
        strict += actual < support
    dead = ("branch", ("read", P), ("read", X), ("read", X))
    assert deps(dead) == {P, X} and semantic_deps(dead) == {X}
    return {"expressions": len(terms), "environment_checks": cases,
            "strict_syntactic_overapproximations": strict, "mismatches": 0}


def subsets(values):
    seq = tuple(values)
    for bits in product((False, True), repeat=len(seq)):
        yield frozenset(v for v,b in zip(seq,bits) if b)


def validate_supports(supports, weights):
    if P in weights or O in weights or any(type(v) is not int or v < 0 for v in weights.values()):
        raise ValueError("nonnegative integer private-slot weights required")
    universe = {P, O} | set(weights)
    if any(not s <= universe for s in supports):
        raise ValueError("unknown variable")


def best_placement(supports, weights):
    """Exhaust neutral-factor placements; forced public sides are pinned.

    The cost counts each cross-side slot once. Factors containing both
    public labels are outside this restricted partition class.
    """
    supports = tuple(frozenset(s) for s in supports)
    validate_supports(supports, weights)
    if any(P in s and O in s for s in supports):
        return None
    left = [i for i,s in enumerate(supports) if P in s]
    right = [i for i,s in enumerate(supports) if O in s]
    neutral = [i for i,s in enumerate(supports) if P not in s and O not in s]
    best = None
    for to_left in subsets(neutral):
        li = tuple(sorted(left + list(to_left)))
        ri = tuple(sorted(right + [i for i in neutral if i not in to_left]))
        ls = frozenset().union(*(supports[i] for i in li))
        rs = frozenset().union(*(supports[i] for i in ri))
        shared = ls & rs
        cost = sum(weights[v] for v in shared)
        candidate = (cost, len(shared), tuple(sorted(shared)), li, ri)
        if best is None or candidate < best:
            best = candidate
    return best


def connected_after_removal(supports, removed):
    """Independent graph reachability on the primal constraint graph."""
    adj = {P: set(), O: set()}
    for s in supports:
        nodes = s - removed
        for v in nodes:
            adj.setdefault(v,set()).update(nodes-{v})
    seen, frontier = {P}, [P]
    while frontier:
        v = frontier.pop()
        for u in adj[v]-seen:
            seen.add(u)
            frontier.append(u)
    return O in seen


def best_separator(supports, weights):
    supports = tuple(frozenset(s) for s in supports)
    validate_supports(supports, weights)
    candidates = [(sum(weights[v] for v in cut), len(cut), tuple(sorted(cut)))
                  for cut in subsets(weights)
                  if not connected_after_removal(supports, cut)]
    return min(candidates, default=None)


def structural_audit():
    # Every family of nonempty supports on four variables.
    possible = tuple(s for s in subsets(VARS) if s)
    checked = feasible = weighted = 0
    for family in subsets(possible):
        p = best_placement(family,{X:1,Y:1})
        c = best_separator(family,{X:1,Y:1})
        assert (p is None) == (c is None)
        if p is not None:
            assert p[0] == c[0]
            feasible += 1
            for weights in ({X:1,Y:3},{X:3,Y:1}):
                assert best_placement(family,weights)[0] == best_separator(family,weights)[0]
                weighted += 1
        checked += 1
    return {"support_families":checked, "structurally_separable":feasible,
            "joint_factor_families":checked-feasible,
            "additional_weighted_checks":weighted,"mismatches":0}


def table_value(mask, support, env):
    i=0
    for v in support:
        i=2*i+int(env[v])
    return bool(mask>>i&1)


def exact_relation(factors):
    return {(p,o) for p,o in product((False,True),repeat=2)
            if any(all(table_value(m,s,(p,o,x,y)) for s,m in factors)
                   for x,y in product((False,True),repeat=2))}


def factored_relation(factors,plan):
    """Enumerate left and right private assignments separately.

    Both sides must use the same selected common assignment.
    """
    _,_,shared,li,ri = plan
    relation=set()
    for key in product((False,True),repeat=len(shared)):
        def local_ok(ids, public, value):
            return any(env[public]==value
                       and tuple(env[v] for v in shared)==key
                       and all(table_value(factors[i][1],factors[i][0],env) for i in ids)
                       for env in ALL)
        left=[p for p in (False,True) if local_ok(li,P,p)]
        right=[o for o in (False,True) if local_ok(ri,O,o)]
        relation.update(product(left,right))
    return relation


def table_audit():
    supports=((P,X),(O,Y),(X,Y))
    plan=best_placement(supports,{X:1,Y:1})
    assert plan is not None and plan[0]==1
    checked=0
    for masks in product(range(16),repeat=3):
        factors=tuple(zip(supports,masks))
        assert exact_relation(factors)==factored_relation(factors,plan)
        checked+=1
    return {"table_triples":checked, "shared_boolean_slots":len(plan[2]),
            "mismatches":0}


def report():
    return {"schema":"jb-klvm06-dependency-separator-v1",
            "scope":"finite Boolean expressions and conjunctive constraint families",
            "expression_audit":expression_audit(),
            "structural_audit":structural_audit(),
            "factorized_table_audit":table_audit(),
            "actual_script_correspondence_proved":False,
            "actual_script_capacity_bound_proved":False,
            "computational_security_proved":False,
            "stock_consensus_candidate_established":False}


if __name__=="__main__":
    print(json.dumps(report(),indent=2))
