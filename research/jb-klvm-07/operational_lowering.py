"""Checked lowering of a finite abstract stack language.

The query is an arbitrary fixed four-entry table on two Boolean labels;
its result is true, false, or abort. There are no Bitcoin operations,
keys, cryptographic solvers, transaction encodings, or network actions.
"""
from itertools import product
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "jb-klvm-06"))
sys.path.insert(0, str(HERE.parent / "jb-klvm-03"))
from dependency_separator import P, O, X, Y, ALL, deps, evaluate, best_placement
from rectangle_audit import cover_counts

TRUE, FALSE = ("lit", True), ("lit", False)
HALT, ABORT = ("halt",), ("abort",)
SOURCES = (TRUE, FALSE) + tuple(("read", v) for v in (P, O, X, Y))


def load(e, tail):
    return ("push", e[1], tail) if e[0] == "lit" else ("read", e[1], tail)


def run(program, env, stack=()):
    """Independent concrete Boolean-stack semantics, including underflow."""
    while True:
        op = program[0]
        if op == "halt":
            return bool(stack) and stack[0]
        if op == "abort":
            return False
        if op in ("push", "read"):
            value = program[1] if op == "push" else env[program[1]]
            stack, program = (value,) + stack, program[2]
            continue
        if not stack:
            return False
        a, rest = stack[0], stack[1:]
        if op == "dup":
            stack, program = (a,) + stack, program[1]
        elif op == "drop":
            stack, program = rest, program[1]
        elif op == "neg":
            stack, program = (not a,) + rest, program[1]
        elif op in ("swap", "both"):
            if not rest:
                return False
            b, more = rest[0], rest[1:]
            stack = (b, a) + more if op == "swap" else (a and b,) + more
            program = program[1]
        elif op == "guard":
            if not a:
                return False
            stack, program = rest, program[1]
        elif op == "branch":
            stack, program = rest, program[1] if a else program[2]
        elif op == "observe":
            table = program[1]
            result = table[2 * int(env[O]) + int(a)]
            if result is None:
                return False
            stack, program = (result,) + rest, program[2]
        else:
            raise ValueError("unsupported program")


def lookup(table, arg, transform):
    """Lower a total Boolean table to the KLVM-06 expression grammar."""
    lit = lambda i: ("lit", transform(table[i]))
    return ("branch", ("read", O),
            ("branch", arg, lit(3), lit(2)),
            ("branch", arg, lit(1), lit(0)))


def lower(program, stack=()):
    op = program[0]
    if op == "halt":
        return stack[0] if stack else FALSE
    if op == "abort":
        return FALSE
    if op in ("push", "read"):
        node = ("lit" if op == "push" else "read", program[1])
        return lower(program[2], (node,) + stack)
    if not stack:
        return FALSE
    a, rest = stack[0], stack[1:]
    if op == "dup":
        return lower(program[1], (a,) + stack)
    if op == "drop":
        return lower(program[1], rest)
    if op == "neg":
        return lower(program[1], (("neg", a),) + rest)
    if op in ("swap", "both"):
        if not rest:
            return FALSE
        b, more = rest[0], rest[1:]
        new = (b, a) + more if op == "swap" else (("both", a, b),) + more
        return lower(program[1], new)
    if op == "guard":
        return ("both", a, lower(program[1], rest))
    if op == "branch":
        return ("branch", a, lower(program[1], rest), lower(program[2], rest))
    if op == "observe":
        table = program[1]
        valid = lookup(table, a, lambda x: x is not None)
        value = lookup(table, a, lambda x: x is True)
        return ("both", valid, lower(program[2], (value,) + rest))
    raise ValueError("unsupported program")


def paths(expr):
    """Exact disjunction of guarded conjunctions, not an optimizer."""
    op = expr[0]
    if op == "both":
        return [l + r for l in paths(expr[1]) for r in paths(expr[2])]
    if op == "branch":
        g, y, n = expr[1:]
        return [(g,) + path for path in paths(y)] + [
            (("neg", g),) + path for path in paths(n)]
    return [(expr,)]


def path_holds(path, env):
    return all(evaluate(e, env) for e in path)


def side_rectangles(path, plan):
    """Compute the abstract rectangle union of an already separated path."""
    _, _, shared, li, ri = plan
    rects = []
    for s in product((False, True), repeat=len(shared)):
        def local(ids, pub, value):
            return any(env[pub] == value
                       and tuple(env[v] for v in shared) == s
                       and all(evaluate(path[i], env) for i in ids)
                       for env in ALL)
        rows = [p for p in (False, True) if local(li, P, p)]
        cols = [o for o in (False, True) if local(ri, O, o)]
        rects.append((rows, cols))
    return rects


def rect_union(rectangles):
    return {(p, o) for rows, cols in rectangles for p in rows for o in cols}


def existential_relation(pred):
    return {(p,o) for p,o in product((False,True),repeat=2)
            if any(pred((p,o,x,y)) for x,y in product((False,True),repeat=2))}


def relation_mask(relation):
    return sum(1 << (2*int(p)+int(o)) for p,o in relation)


def fixtures():
    # Explicit underflow, terminal, and reusable-slot controls.
    for p in (HALT, ABORT, ("dup",HALT), ("drop",HALT), ("swap",HALT),
              ("neg",HALT), ("both",HALT), ("guard",HALT),
              ("branch",HALT,ABORT)):
        yield p, TRUE
    tails = (HALT, ABORT, ("dup",("both",HALT)), ("drop",HALT),
             ("neg",HALT), ("guard",("push",True,HALT)), ("swap",HALT),
             ("branch",("push",True,HALT),ABORT))
    for a, tail in product(SOURCES,tails):
        yield load(a,tail), TRUE
    for a,b in product(SOURCES,repeat=2):
        yield load(a,load(b,("both",HALT))), TRUE
        yield load(a,load(b,("swap",("guard",HALT)))), TRUE
        yield load(a,("dup",("guard",("branch",load(b,HALT),ABORT)))), TRUE
    # All 3^4 three-valued observation tables, with each possible argument.
    for table in product((None,False,True),repeat=4):
        for a in SOURCES:
            for tail in (HALT,("neg",HALT),("drop",("push",True,HALT))):
                yield load(a,("observe",table,tail)), TRUE
    # External eligibility is checked explicitly, never ignored.
    for a,b in product(SOURCES,repeat=2):
        yield load(a,HALT), b
    # Separability of each path must not be confused with whole-program
    # certification when another path has a joint public dependency.
    yield ("read",X,("branch",("read",P,HALT),
                     ("read",P,("read",O,("both",HALT))))), TRUE


def report():
    programs=evals=path_evals=paths_total=certified=joint_programs=0
    separated_paths=joint_paths=capacity_sum=0
    max_path_count=0
    dp=cover_counts(2)
    for program,eligibility in fixtures():
        expr=("both",eligibility,lower(program))
        cases=paths(expr)
        max_path_count=max(max_path_count,len(cases))
        programs+=1
        paths_total+=len(cases)
        for env in ALL:
            expected=run(program,env) and evaluate(eligibility,env)
            assert evaluate(expr,env)==expected
            assert any(path_holds(path,env) for path in cases)==expected
            evals+=1
            path_evals+=len(cases)
        whole=existential_relation(lambda env:run(program,env) and evaluate(eligibility,env))
        joined=set()
        all_separated=True
        bound=0
        for path in cases:
            support=[deps(e) for e in path]
            plan=best_placement(support,{X:1,Y:1})
            if plan is None:
                joint_paths+=1
                all_separated=False
                continue
            separated_paths+=1
            rectangles=side_rectangles(path,plan)
            expected=existential_relation(lambda env:path_holds(path,env))
            assert rect_union(rectangles)==expected
            assert len(rectangles)==2**len(plan[2])
            bound+=len(rectangles)
            joined.update(rect_union(rectangles))
        if all_separated:
            certified+=1
            assert joined==whole
            assert dp[relation_mask(whole)]<=bound
            capacity_sum+=bound
        else:
            joint_programs+=1
            # No assertion that the incomplete union represents the program.
            assert joined<=whole
    return {"schema":"jb-klvm07-operational-lowering-v1",
            "scope":"finite Boolean-stack language with fixed three-valued tables",
            "fixture_programs":programs,"environment_checks":evals,
            "guarded_path_checks":path_evals,"paths_total":paths_total,
            "max_paths_per_program":max_path_count,
            "separated_paths":separated_paths,"joint_paths":joint_paths,
            "structurally_certified_programs":certified,
            "programs_with_unclassified_joint_paths":joint_programs,
            "sum_of_certified_rectangle_capacities":capacity_sum,
            "lowering_mismatches":0,"factorization_mismatches":0,
            "actual_script_correspondence_proved":False,
            "actual_script_capacity_bound_proved":False,
            "computational_security_proved":False,
            "stock_consensus_candidate_established":False}


if __name__=="__main__":
    print(json.dumps(report(),indent=2))
