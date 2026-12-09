#!/usr/bin/env python3
"""Create/check the deterministic public REGVM-01 source and evidence bundle."""
from __future__ import annotations

import argparse
from hashlib import sha256
import io
from pathlib import Path
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ARCHIVE = HERE / "regvm-01-replay.zip"
MANIFEST = HERE / "MANIFEST.sha256"
BUNDLE_HASH = HERE / "BUNDLE.sha256"


def artifacts():
    paths = [p for p in HERE.iterdir() if p.is_file() and
             (p.suffix in (".py", ".lean", ".json", ".md", ".regasm", ".hex", ".txt")
              or p.name in ("lean-toolchain", ".gitignore"))]
    paths.append(ROOT / ".github/workflows/regvm-01.yml")
    return {str(p.relative_to(ROOT)): p.read_bytes() for p in sorted(paths)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true")
    action.add_argument("--check", action="store_true")
    args = parser.parse_args()
    files = artifacts()
    manifest = "".join(f"{sha256(data).hexdigest()}  {name}\n" for name, data in files.items()).encode()
    files[str(MANIFEST.relative_to(ROOT))] = manifest
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    archive_bytes = buffer.getvalue()
    archive_hash = f"{sha256(archive_bytes).hexdigest()}  {ARCHIVE.relative_to(ROOT)}\n".encode()
    for path, expected in ((MANIFEST, manifest), (ARCHIVE, archive_bytes), (BUNDLE_HASH, archive_hash)):
        if args.write:
            path.write_bytes(expected)
        elif not path.exists() or path.read_bytes() != expected:
            raise SystemExit(f"bundle verification failed: {path.relative_to(ROOT)}")
    print(f"Verified {len(files) - 1} source/evidence files; archive SHA256 {sha256(archive_bytes).hexdigest()}")


if __name__ == "__main__":
    main()
