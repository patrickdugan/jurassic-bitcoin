"""Export Lean declarations only after the pinned kernel checks their proof terms."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent


def export(lean):
    source = (HERE / "Binding.lean").read_text(encoding="utf-8")
    version = subprocess.check_output([lean, "--version"], text=True).strip()
    if not re.search(r"version 4\.19\.0\b", version):
        raise ValueError("Lean 4.19.0 required")
    starts = list(re.finditer(r"(?m)^theorem (\w+)", source))
    names = [m.group(1) for m in starts]
    command = [lean, "-j1", "-DwarningAsError=true", "--stdin"]
    proc = subprocess.run(command, input=source+"\n"+"\n".join(
        "#print axioms Binding."+name for name in names), text=True, capture_output=True, encoding="utf-8")
    if proc.returncode or "sorryAx" in proc.stdout:
        raise RuntimeError(proc.stdout+proc.stderr)
    for match in starts:
        name = match.group(1)
        declaration = source[match.start():].split("\n\n", 1)[0]
        axiom_line = next(line for line in proc.stdout.splitlines() if "'Binding."+name+"'" in line)
        yield dict(format="jb-pqb01.lean.v1", theorem="Binding."+name, toolchain="leanprover/lean4:v4.19.0",
                   source_sha256=hashlib.sha256(source.encode()).hexdigest(), declaration=declaration,
                   kernel_axiom_report=axiom_line, domain="finite model")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("lean")
    for row in export(ap.parse_args().lean):
        print(json.dumps(row, ensure_ascii=True))
