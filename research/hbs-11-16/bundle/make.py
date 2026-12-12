#!/usr/bin/env python3
"""Deterministic source and receipt reproducibility archive for HBS-11 through HBS-16.

Includes only MIT/Apache-clean source files, Lean proofs, receipts, tests, and documentation
from `research/hbs-11-16/`. Strictly excludes build outputs (`target/`), temporary DBs,
large export dumps (`garbled_export/`), and external GPL-3.0 tooling.
"""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT.parents[1]


def inputs() -> list[Path]:
    rels = [
        # Root gym & paper
        "NEON_GOAL.md",
        "README.md",
        "PAPER.md",
        "scd.py",
        "scd-receipt.json",
        "relation.py",
        "relation-receipt.json",
        "bundle/make.py",
        # HBS-11 Lean formalization
        "lean/CapacityTheorem.lean",
        "lean/DifferentialCheck.lean",
        "lean/check_lean.py",
        "lean/axioms.txt",
        "lean/lean-receipt.json",
        # HBS-12 ROM & QROM security bounds + independent review
        "security/security_bounds.py",
        "security/security-receipt.json",
        "security/security_report.md",
        "security/independent_review.md",
        "security/test_security.py",
        # HBS-13 Ordered PBFT service & 16/64-leaf leases
        "service/ordered_bft_service.py",
        "service/hbs13-service-receipt.json",
        "service/test_service.py",
        # HBS-14 Dedicated Spartan-WHIR authorization circuit + split verifier + GPU kernels
        "whir_auth/Cargo.toml",
        "whir_auth/src/lib.rs",
        "whir_auth/src/r1cs_builder.rs",
        "whir_auth/src/hbs14_v1.rs",
        "whir_auth/src/hbs14_v2_sparse.rs",
        "whir_auth/src/main.rs",
        "whir_auth/split_verifier.py",
        "whir_auth/relation_v2_sparse.py",
        "whir_auth/gpu_cuda/koalabear_whir_gpu.cu",
        "whir_auth/test_whir_auth.py",
        "whir_auth/receipts/hbs14-v1-receipt.json",
        "whir_auth/receipts/hbs14-v2-scaling-receipt.json",
        "whir_auth/receipts/split-verifier-receipt.json",
        "whir_auth/receipts/hbs14-garbled-verifier-receipt.json",
        "whir_auth/receipts/hbs14-gpu-cuda-receipt.json",
        # HBS-15 Lease & proof economics
        "economics/economics_study.py",
        "economics/hbs15-economics-receipt.json",
        "economics/test_economics.py",
        # HBS-16 Bitcoin Core 31.1 settlement & ECC retirement
        "settlement/settlement_study.py",
        "settlement/hbs16-settlement-receipt.json",
        "settlement/test_settlement.py",
    ]
    paths = [ROOT / r for r in rels]
    missing = [p for p in paths if not p.is_file()]
    if missing:
        raise FileNotFoundError(f"missing bundle inputs: {[str(m) for m in missing]}")
    return paths


def pack() -> bytes:
    buf = io.BytesIO()
    files = {
        p.relative_to(BASE).as_posix(): p.read_bytes().replace(b"\r\n", b"\n")
        for p in inputs()
    }
    manifest = "".join(
        hashlib.sha256(data).hexdigest() + "  " + k + "\n"
        for k, data in sorted(files.items())
    )
    files["SHA256SUMS"] = manifest.encode("utf-8")
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for k, v in sorted(files.items()):
            info = zipfile.ZipInfo(k)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, v)
    return buf.getvalue()


if __name__ == "__main__":
    blob = pack()
    out_zip = ROOT / "bundle/hbs-11-16.zip"
    out_sums = ROOT / "bundle/SHA256SUMS"
    if "--write" in sys.argv:
        out_zip.parent.mkdir(parents=True, exist_ok=True)
        out_zip.write_bytes(blob)
        with zipfile.ZipFile(out_zip) as z:
            out_sums.write_bytes(z.read("SHA256SUMS"))
    else:
        assert out_zip.read_bytes() == blob, "bundle zip drift detected; rerun with --write"
    with zipfile.ZipFile(out_zip) as z:
        assert z.testzip() is None
        sums_text = z.read("SHA256SUMS").decode("utf-8")
        assert out_sums.read_bytes() == sums_text.encode("utf-8")
        for line in sums_text.splitlines():
            sha, k = line.split("  ", 1)
            assert sha == hashlib.sha256(z.read(k)).hexdigest(), f"checksum mismatch: {k}"
    print(len(blob), hashlib.sha256(blob).hexdigest())
