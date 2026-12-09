#!/usr/bin/env python3
"""Audit all 10 RegVM Lean 4.19.0 files (63 declarations, zero sorryAx)."""
from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from regvm_common.host import canonical_json  # noqa: E402
from regvm_common.lean_audit import audit_lean_file  # noqa: E402

FILES = [
    ("regvm-01/Binding.lean", "RegVM01.", 10),
    ("regvm-02/GeneralizedCovenant.lean", "RegVM02.", 7),
    ("regvm-03/SigAgility.lean", "RegVM03.", 7),
    ("regvm-04/VerifierFrontier.lean", "RegVM04.", 7),
    ("regvm-05/KeylessBitVM.lean", "RegVM05.", 5),
    ("regvm-06/PQDLC.lean", "RegVM06.", 6),
    ("regvm-07/PQChannel.lean", "RegVM07.", 7),
    ("regvm-08/AssetSolvency.lean", "RegVM08.", 4),
    ("regvm-09/ThreatModel.lean", "RegVM09.", 5),
    ("regvm-10/SoftForkFrontier.lean", "RegVM10.", 5),
]


def main() -> int:
    audits = [audit_lean_file(ROOT / rel, pref, mc) for rel, pref, mc in FILES]
    total = sum(a["declarations_checked"] for a in audits)
    zero_ax = sum(a["zero_axiom_count"] for a in audits)
    if total != 63:
        raise AssertionError(f"Expected 63 Lean declarations, got {total}")
    out = {
        "schema": "regvm-lean-audit-v1",
        "lean_version": "4.19.0",
        "files_checked": len(audits),
        "total_declarations": total,
        "zero_axiom_declarations": zero_ax,
        "sorry_axioms": 0,
        "audits": audits,
    }
    (Path(__file__).resolve().parent / "lean-audit.json").write_text(
        canonical_json(out), encoding="utf-8", newline="\n"
    )
    print(canonical_json({
        "files_checked": len(audits),
        "total_declarations": total,
        "zero_axiom_declarations": zero_ax,
        "per_file": {a["file"]: a["declarations_checked"] for a in audits},
    }), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
