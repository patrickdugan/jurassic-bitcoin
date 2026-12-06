"""Logical DAG quotient and physical-template accounting for finite disputes.

No transaction construction, signing, key handling or consensus emulation.
Physical accounting assumes distinct successor outpoints for distinct
non-witness templates, a single contested predecessor, and exact-prevout
authorization. Witness alternatives may share an edge only after a separate
verifier has established identical physical and authenticated successor state.
"""
from collections import defaultdict
from dataclasses import dataclass


@dataclass(frozen=True)
class State:
    claim: str
    program: str
    trace: str
    lo: int
    hi: int
    endpoints: str
    value: int
    clock: str
    actor: str
    terminal: str = ""


@dataclass(frozen=True)
class Edge:
    label: str
    child: str
    template: str


@dataclass(frozen=True)
class Node:
    name: str
    level: int
    state: State
    edges: tuple = ()


def analyze(nodes, roots):
    """Count paths and exact-state quotient; physical edges count instances.

    Template labels are abstract identity certificates LOCAL to each parent.
    A repeated template is accepted only when all alternatives have equal
    continuation semantics. Labels themselves do not authenticate bytes.
    """
    nodes = tuple(nodes)
    roots = tuple(roots)
    by_id = {n.name: n for n in nodes}
    if not roots or len(set(roots)) != len(roots) or len(by_id) != len(nodes):
        raise ValueError("duplicate or missing identities")
    if any(r not in by_id or by_id[r].level != 0 for r in roots):
        raise ValueError("invalid root")
    layers = defaultdict(list)
    for n in nodes:
        if n.level < 0 or not 0 <= n.state.lo < n.state.hi or n.state.value < 0:
            raise ValueError("invalid state")
        if bool(n.state.terminal) == bool(n.edges):
            raise ValueError("terminal/continuation mismatch")
        if len({e.label for e in n.edges}) != len(n.edges):
            raise ValueError("ambiguous edge labels")
        for e in n.edges:
            if not e.template or e.child not in by_id or by_id[e.child].level != n.level + 1:
                raise ValueError("graph must be layered")
        layers[n.level].append(n)

    # Bottom-up semantic equivalence. Labels encode the available moves;
    # template IDs deliberately do not affect semantic equivalence.
    classes, intern, groups = {}, {}, {}
    for level in sorted(layers, reverse=True):
        for n in sorted(layers[level], key=lambda n: n.name):
            actions = tuple(sorted((e.label, classes[e.child]) for e in n.edges))
            key = (n.level, n.state, actions)
            classes[n.name] = intern.setdefault(key, len(intern))
            buckets = defaultdict(list)
            for e in n.edges:
                buckets[e.template].append(e)
            for es in buckets.values():
                if len({classes[e.child] for e in es}) != 1:
                    raise ValueError("shared template has incompatible continuation")
            groups[n.name] = tuple(buckets.values())

    # Physical graph unrolling. Same semantic vertex may be reached by
    # distinct exact-prevout templates. Count each physical occurrence.
    # A witness-only edge with several labels selects one canonical child.
    semantic_reachable = set()
    logical_paths = defaultdict(int)
    physical_occurrences = defaultdict(int)
    for r in roots:
        logical_paths[r] += 1
        physical_occurrences[r] += 1
    physical_edges = logical_edges = 0
    terminal_physical = terminal_histories = 0
    quotient_edges = set()
    for level in sorted(layers):
        for n in layers[level]:
            lp, pp = logical_paths[n.name], physical_occurrences[n.name]
            if lp:
                semantic_reachable.add(classes[n.name])
                for e in n.edges:
                    quotient_edges.add((classes[n.name], e.label, classes[e.child]))
                    logical_paths[e.child] += lp
                    logical_edges += lp
                if not n.edges:
                    terminal_histories += lp
            if pp:
                if not n.edges:
                    terminal_physical += pp
                for es in groups[n.name]:
                    # Equivalent continuations can differ in template sharing.
                    # Require identical concrete target for witness aliases;
                    # otherwise the physical realization is ambiguous.
                    if len({e.child for e in es}) != 1:
                        raise ValueError("witness aliases require one physical child")
                    physical_occurrences[es[0].child] += pp
                    physical_edges += pp
    return {
        "semantic_states": len(semantic_reachable),
        "semantic_labeled_edges": len(quotient_edges),
        "logical_history_edges": logical_edges,
        "terminal_histories": terminal_histories,
        "physical_template_instances": physical_edges,
        "terminal_outpoint_instances": terminal_physical,
        "scope": "conditional abstract accounting; no native transaction verification",
    }


def sample_state(depth, lo=0, hi=1, terminal=""):
    return State("claim-A", "program-A", "trace-A", lo, hi, "committed endpoints",
                 100000-depth, f"relative-stage-{depth}", "verifier", terminal)


def redundant_diamond(depth, witness_aliases=False):
    """Two labeled actions at every level, one continuation state."""
    if type(depth) is not int or not 0 <= depth <= 60:
        raise ValueError("invalid depth")
    result = []
    for i in range(depth + 1):
        edges = () if i == depth else (
            Edge("left", str(i+1), "one" if witness_aliases else "left-template"),
            Edge("right", str(i+1), "one" if witness_aliases else "right-template"),
        )
        result.append(Node(str(i), i, sample_state(i, terminal="done" if i == depth else ""), edges))
    return result, ("0",)


def interval_tree(steps):
    """Canonical bisection intervals. Each interval retains its own identity."""
    if type(steps) is not int or not 1 <= steps <= 65536:
        raise ValueError("invalid step count")
    nodes = []
    def visit(lo, hi, level):
        name = f"{lo}:{hi}"
        if hi-lo == 1:
            edges = ()
        else:
            mid = (lo+hi)//2
            edges = (Edge("left", visit(lo, mid, level+1), "left-template"),
                     Edge("right", visit(mid, hi, level+1), "right-template"))
        nodes.append(Node(name, level, sample_state(level, lo, hi,
                                                   "check-step" if not edges else ""), edges))
        return name
    root = visit(0, steps, 0)
    return nodes, (root,)


if __name__ == "__main__":
    import json
    rows = []
    for d in (2, 4, 8, 10, 16, 20):
        rows.append({"depth": d,
                     "distinct_templates": analyze(*redundant_diamond(d)),
                     "witness_alias_assumption": analyze(*redundant_diamond(d, True))})
    rows.append({"bisection_steps": 1024, "result": analyze(*interval_tree(1024))})
    print(json.dumps(rows, indent=2))
