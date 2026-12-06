"""Finite logical checks for the scope of JB-KLVM-01.

All examples use Boolean states, abstract witness slots, or two output labels.
They do not represent a concrete Bitcoin script, signature, spend, solver, or
security reduction. No networking, keys, or transaction construction.
"""
from itertools import product
import hashlib
import json
import re
from pathlib import Path


def local_vs_global():
    """Two Boolean predicates on a single shared witness variable."""
    rows = []
    for a, b in product(range(4), repeat=2):
        local = bool(a) and bool(b)
        global_ = bool(a & b)
        rows.append({"predicate_a": a, "predicate_b": b,
                     "individually_satisfiable": local,
                     "jointly_satisfiable": global_})
    return {
        "cases": len(rows),
        "local_feasible": sum(r["individually_satisfiable"] for r in rows),
        "global_feasible": sum(r["jointly_satisfiable"] for r in rows),
        "local_without_global": sum(r["individually_satisfiable"] and not r["jointly_satisfiable"] for r in rows),
    }


def proof_linkage():
    """Audit independent checks versus a linked application relation.

    A and B are abstract state labels; only A is allowed. The digest token
    is an ideal injective label, not a cryptographic hash or a real txid.
    """
    rows = []
    for claim, actual, token in product(("A", "B"), repeat=3):
        proof_ok = claim == "A"
        actual_token_ok = token == actual
        old = proof_ok and actual_token_ok
        linked = proof_ok and actual_token_ok and claim == actual
        rows.append({"claim": claim, "actual": actual, "token": token,
                     "independent_checks": old, "linked_checks": linked})
    return {
        "cases": len(rows),
        "independent_accepts": sum(r["independent_checks"] for r in rows),
        "linked_accepts": sum(r["linked_checks"] for r in rows),
        "independent_inconsistent_accepts": sum(r["independent_checks"] and r["claim"] != r["actual"] for r in rows),
        "linked_inconsistent_accepts": sum(r["linked_checks"] and r["claim"] != r["actual"] for r in rows),
    }


def fixed_point_audit():
    """Dependency alone does not imply the absence of a fixed point."""
    rows = []
    for f in product((0, 1), repeat=2):
        rows.append({"map": list(f), "nonconstant": f[0] != f[1],
                     "fixed_points": sum(f[i] == i for i in (0, 1))})
    return {"cases": len(rows), "rows": rows,
            "nonconstant_with_fixed_point": sum(r["nonconstant"] and r["fixed_points"] > 0 for r in rows),
            "nonconstant_without_fixed_point": sum(r["nonconstant"] and r["fixed_points"] == 0 for r in rows)}


def source_ledger():
    """Ensure the review covers every audited theorem in the preserved source."""
    here = Path(__file__).resolve().parent
    source = (here.parent / "jb-klvm-01" / "KeylessAuthSpec.lean").read_bytes()
    text = source.decode("utf-8")
    names = re.findall(r"^#print axioms JBKLVM01\.(\w+)$", text, flags=re.M)
    ledger = json.loads((here / "theorem-ledger.json").read_text())
    expected = [r["theorem"] for r in ledger["entries"]]
    if names != expected or len(set(expected)) != len(expected):
        raise ValueError("ledger does not cover the baseline axiom audit")
    return {"audited_theorems": len(names),
            "source_sha256": hashlib.sha256(source).hexdigest(),
            "status": "source inventory verified; proof scope review only"}


def report():
    return {"schema": "jb-klvm02-review-preflight-v1",
            "scope": "finite logic only; no new native consensus result",
            "local_vs_global": local_vs_global(), "proof_linkage": proof_linkage(),
            "fixed_point": fixed_point_audit(), "ledger": source_ledger(),
            "universal_impossibility_established": False,
            "new_stock_consensus_candidate_established": False}


if __name__ == "__main__":
    print(json.dumps(report(), indent=2))
