#!/usr/bin/env python3
"""Master reproducibility runner for the entire RegVM suite (REGVM-01..10).

Executes:
  1. REGVM-01 regression baseline (`package.py --check`, `test_strict_host.py`, `replay.py --check`)
  2. REGVM-02..10 native C11 + Python differential suites against pinned RegScript
  3. All 10 Lean 4.19.0 formal verification files with zero-sorry / standard-axiom audit
  4. Optional diagram regeneration (`--diagrams`)

Emits a deterministic SHA-256 integrity manifest `MANIFEST.sha256` and summary receipt.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from regvm_common.host import canonical_json  # noqa: E402
from regvm_common.lean_audit import audit_lean_file  # noqa: E402

HERE = Path(__file__).resolve().parent

LEAN_FILES = [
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


def run_cmd(cmd: list[str], cwd: Path | None = None) -> str:
    proc = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path, help="Path to pinned JeremyRubin/regscript checkout")
    parser.add_argument("--write", action="store_true", help="Write updated receipts and manifest")
    parser.add_argument("--skip-lean", action="store_true", help="Skip Lean 4.19.0 check (run separately)")
    args = parser.parse_args()
    upstream = args.upstream.resolve()
    repo_root = ROOT.parent

    # 1. REGVM-01 Regression Baseline
    run_cmd([sys.executable, "-B", "research/regvm-01/package.py", "--check"], cwd=repo_root)
    run_cmd([sys.executable, "-B", "research/regvm-01/test_strict_host.py", str(upstream)], cwd=repo_root)
    run_cmd([sys.executable, "-B", "research/regvm-01/replay.py", str(upstream), "--check"], cwd=repo_root)

    # 2. REGVM-02..10 Native C11 + Python Suites
    suite_outputs = {}
    for idx in range(2, 11):
        tranche = f"regvm-{idx:02d}"
        script = ROOT / tranche / f"run_regvm{idx:02d}.py"
        cmd = [sys.executable, "-B", str(script), str(upstream)]
        if args.write:
            cmd.append("--write")
        out = run_cmd(cmd, cwd=repo_root)
        suite_outputs[tranche] = json.loads(out)

    # 3. Lean 4.19.0 Formal Verification Audit (all 10 files, 63 declarations)
    lean_summary = None
    if not args.skip_lean:
        lean_audits = []
        for rel, prefix, min_cnt in LEAN_FILES:
            lean_audits.append(audit_lean_file(ROOT / rel, prefix, min_cnt))
        lean_summary = {
            "files_checked": len(lean_audits),
            "total_declarations": sum(a["declarations_checked"] for a in lean_audits),
            "total_zero_axiom": sum(a["zero_axiom_count"] for a in lean_audits),
            "audits": lean_audits,
        }

    # 4. Compute SHA-256 manifest of all RegVM-02..10 receipts and Lean proofs
    manifest_lines = []
    for path in sorted(ROOT.glob("regvm-*/*")):
        if path.is_file() and path.suffix in (".py", ".lean", ".json", ".md"):
            rel = path.relative_to(repo_root).as_posix()
            digest = sha256(path.read_bytes()).hexdigest()
            manifest_lines.append(f"{digest}  {rel}")
    manifest_text = "\n".join(manifest_lines) + "\n"
    if args.write:
        (HERE / "MANIFEST.sha256").write_text(manifest_text, encoding="utf-8", newline="\n")
        summary_doc = {
            "schema": "regvm-suite-summary-v1",
            "regvm01_regression_passed": True,
            "tranches_executed": list(suite_outputs.keys()),
            "lean_summary": lean_summary,
            "manifest_files": len(manifest_lines),
        }
        (HERE / "suite-summary.json").write_text(canonical_json(summary_doc), encoding="utf-8", newline="\n")

    print(canonical_json({
        "regvm01_regression_passed": True,
        "tranches_passed": len(suite_outputs),
        "lean_total_declarations": None if lean_summary is None else lean_summary["total_declarations"],
        "manifest_files": len(manifest_lines),
    }), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
