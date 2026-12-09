"""Lean 4.19.0 verification and axiom-audit helper."""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess


ALLOWED_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})


def find_lean_command() -> list[str]:
    """Locate Lean 4.19.0 on either Linux/WSL or Windows via elan."""
    elan = shutil.which("elan")
    if elan:
        return [elan, "run", "leanprover/lean4:v4.19.0", "lean"]
    lean = shutil.which("lean")
    if lean:
        return [lean]
    raise RuntimeError("Neither elan nor lean found on PATH")


def audit_lean_file(lean_file: Path, expected_prefix: str, min_theorems: int = 1) -> dict:
    """Run Lean kernel check and verify zero sorryAx and zero custom axioms."""
    cmd = find_lean_command() + [str(lean_file)]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Lean check failed for {lean_file} (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        )
    declarations: dict[str, list[str]] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith(f"'{expected_prefix}"):
            continue
        if "does not depend on any axioms" in line:
            name = line.split("'")[1]
            declarations[name] = []
        elif "depends on axioms:" in line:
            name = line.split("'")[1]
            raw = line.split("[", 1)[1].rsplit("]", 1)[0]
            axioms = [a.strip() for a in raw.split(",") if a.strip()]
            for ax in axioms:
                if ax not in ALLOWED_AXIOMS:
                    raise AssertionError(f"Disallowed axiom {ax!r} in {name}")
            declarations[name] = axioms
    if len(declarations) < min_theorems:
        raise AssertionError(
            f"Expected >= {min_theorems} audited declarations with prefix {expected_prefix!r}, "
            f"found {len(declarations)}:\n{proc.stdout}"
        )
    return {
        "file": lean_file.name,
        "declarations_checked": len(declarations),
        "zero_axiom_count": sum(1 for v in declarations.values() if not v),
        "declarations": declarations,
    }
