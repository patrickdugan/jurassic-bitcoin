"""Abstract authorization information and rectangle-cover audit.

Inputs are finite Boolean relations and integer group sizes only.
No cryptographic operations, Bitcoin Script, signing, or transaction generation.
Exact deterministic acceptance and average error under an explicitly fixed
distribution are distinct from computational authorization security.
"""
from fractions import Fraction
from itertools import combinations
import json


def min_cross_pairs(covered: int, slots: int) -> int | None:
    """Sharp ordered off-diagonal count for covered diagonal labels.

    None means the requested completeness is impossible with zero slots.
    Empty slots are permitted. The full eligible grid is assumed.
    """
    if type(covered) is not int or type(slots) is not int or min(covered, slots) < 0:
        raise ValueError("nonnegative integer dimensions required")
    if slots == 0:
        return 0 if covered == 0 else None
    q, r = divmod(covered, slots)
    return slots * q * (q - 1) + 2 * r * q


def uniform_offdiag_floor(labels: int, covered: int, slots: int) -> Fraction | None:
    """Minimum acceptance fraction among all ordered distinct label pairs."""
    if type(labels) is not int or labels < 0 or not 0 <= covered <= labels:
        raise ValueError("invalid label count")
    n = min_cross_pairs(covered, slots)
    if n is None or labels < 2:
        return None
    return Fraction(n, labels * (labels - 1))


def compositions(total, parts):
    if parts == 0:
        if total == 0:
            yield ()
    elif parts == 1:
        yield (total,)
    else:
        for head in range(total + 1):
            for tail in compositions(total - head, parts - 1):
                yield (head,) + tail


def partition_check():
    cases = 0
    partitions = 0
    for c in range(11):
        for l in range(1, 6):
            candidates = list(compositions(c, l))
            observed = min(sum(x * (x - 1) for x in row) for row in candidates)
            assert observed == min_cross_pairs(c, l)
            partitions += len(candidates)
            cases += 1
    return {"dimensions_checked": cases, "compositions_checked": partitions}


def validate_n(n):
    if type(n) is not int or not 1 <= n <= 4:
        raise ValueError("exhaustive model supports 1..4 labels")


def rectangles(n):
    """Bit masks for every nonempty rectangle in an n-by-n grid."""
    validate_n(n)
    for rows in range(1, 1 << n):
        for cols in range(1, 1 << n):
            yield sum(1 << (i * n + j) for i in range(n) for j in range(n)
                      if rows >> i & 1 and cols >> j & 1)


def cover_counts(n):
    """Minimum number of rectangles whose union equals each Boolean matrix.

    Adding a rectangle can only increase the integer mask. The resulting
    acyclic dynamic program permits overlapping rectangles and computes exact
    minimum covers, rather than only disjoint partitions of the ones.
    """
    validate_n(n)
    masks = tuple(rectangles(n))
    size = 1 << (n * n)
    dp = [n * n + 1] * size
    dp[0] = 0
    for m in range(size):
        next_cost = dp[m] + 1
        for r in masks:
            t = m | r
            if t != m and next_cost < dp[t]:
                dp[t] = next_cost
    return dp


def conflict_graph(n, relation):
    """Vertices are accepted cells. Edges mean their rectangle is unsound."""
    validate_n(n)
    if type(relation) is not int or not 0 <= relation < 1 << (n * n):
        raise ValueError("relation outside grid")
    cells = [(i, j) for i in range(n) for j in range(n)
             if relation >> (i * n + j) & 1]
    adj = [set() for _ in cells]
    for a, b in combinations(range(len(cells)), 2):
        i, j = cells[a]
        u, v = cells[b]
        if not ((relation >> (i * n + v) & 1)
                and (relation >> (u * n + j) & 1)):
            adj[a].add(b)
            adj[b].add(a)
    return cells, adj


def clique_number(adj):
    """Maximum fooling-set size, exactly, on this tiny abstract graph."""
    best = 0

    def extend(chosen, candidates):
        nonlocal best
        if chosen + len(candidates) <= best:
            return
        best = max(best, chosen)
        while candidates:
            a = candidates.pop()
            extend(chosen + 1, candidates & adj[a])

    extend(0, set(range(len(adj))))
    return best


def chromatic_number(adj):
    """Exact graph coloring by a bounded backtracking search."""
    if not adj:
        return 0
    order = sorted(range(len(adj)), key=lambda v: (-len(adj[v]), v))
    colors = [-1] * len(adj)

    def feasible(at, used, cap):
        if at == len(order):
            return True
        v = order[at]
        blocked = {colors[w] for w in adj[v] if colors[w] >= 0}
        for c in range(min(used + 1, cap)):
            if c in blocked:
                continue
            colors[v] = c
            if feasible(at + 1, max(used, c + 1), cap):
                colors[v] = -1
                return True
            colors[v] = -1
        return False

    for cap in range(1, len(adj) + 1):
        if feasible(0, 0, cap):
            return cap
    raise AssertionError("individual colors must suffice")


def check_matrix_universes():
    reports = []
    for n in (1, 2, 3):
        dp = cover_counts(n)
        max_gap = 0
        for relation, cover in enumerate(dp):
            _, graph = conflict_graph(n, relation)
            fool = clique_number(graph)
            chromatic = chromatic_number(graph)
            assert fool <= cover == chromatic
            max_gap = max(max_gap, cover - fool)
        reports.append({"labels": n, "relations": len(dp),
                        "coloring_mismatches": 0, "max_cover_minus_fooling_set": max_gap})
    return reports


def check_approximate_covers(dp, n):
    """Search all acceptance matrices realizable within a rectangle budget.

    For each exact count of accepted diagonals, minimize the total number
    of accepted off-diagonal pairs. A rectangle budget can be padded with
    unused labels. This checks the sharp bound with partial completeness.
    """
    diag = sum(1 << (n * i + i) for i in range(n))
    minima = {}
    for mask, cover in enumerate(dp):
        c = (mask & diag).bit_count()
        errors = (mask & ~diag).bit_count()
        for l in range(cover, n + 1):
            key = (c, l)
            minima[key] = min(minima.get(key, n * n + 1), errors)
    checked = 0
    for c in range(n + 1):
        for l in range(n + 1):
            assert minima.get((c, l)) == min_cross_pairs(c, l)
            checked += 1
    return {"labels": n, "acceptance_matrices": len(dp),
            "completeness_budget_cases": checked, "mismatches": 0}


def gap_example(dp4):
    relation = 14302
    cells, graph = conflict_graph(4, relation)
    cover, fool, coloring = dp4[relation], clique_number(graph), chromatic_number(graph)
    assert cover == coloring == 4 and fool == 3
    return {"relation": [[(relation >> (i * 4 + j)) & 1 for j in range(4)] for i in range(4)],
            "accepted_cells": len(cells), "rectangle_cover": cover,
            "chromatic_number": coloring, "fooling_set": fool}


def report():
    dp4 = cover_counts(4)
    labels = 1 << 20
    return {
        "schema": "jb-klvm03-rectangle-information-v1",
        "scope": "finite abstract authorization relation, full eligible grid",
        "perfect_soundness": "fooling-set size lower-bounds shared transcript cardinality",
        "exact_general_relation": "minimum rectangle cover equals conflict graph chromatic number",
        "partition_audit": partition_check(),
        "relation_universes": check_matrix_universes(),
        "approximate_cover_audit": [check_approximate_covers(cover_counts(n), n) for n in (1, 2, 3)]
                                   + [check_approximate_covers(dp4, 4)],
        "strict_fooling_set_gap_example": gap_example(dp4),
        "complete_diagonal_examples": [
            {"labels": labels, "transcript_bits_fixed_width": b, "transcripts": 1 << b,
             "min_offdiag_accepts": min_cross_pairs(labels, 1 << b),
             "uniform_offdiag_error_exact": str(uniform_offdiag_floor(labels, labels, 1 << b))}
            for b in (4, 8, 12, 16, 20)
        ],
        "computational_security_established": False,
        "bitcoin_factorization_established": False,
        "opcode_lower_bound_established": False,
    }


if __name__ == "__main__":
    print(json.dumps(report(), indent=2))
