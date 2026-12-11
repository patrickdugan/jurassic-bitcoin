#!/usr/bin/env python3
"""Build or verify the HBS02 allowlisted archive and SHA-256 manifest."""
import argparse
import hashlib
from pathlib import Path
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NAMES = [".gitignore", "README.md", "wallet.py", "test_wallet.py", "anchor.py",
         "test_anchor.py", "test_domains.py", "run_suite.py", "results.json",
         "compare_trees.py", "tree-comparison.json", "check_replay.py", "bundle.py"]
FILES = ["research/utxo-hbs-02/" + name for name in NAMES]
FILES += [".github/workflows/utxo-hbs-02.yml"]
MANIFEST = "research/utxo-hbs-02/manifest.sha256"
ARCHIVE = HERE / "utxo-hbs-02.zip"


def contents():
    data = {name: (ROOT / name).read_bytes() for name in sorted(FILES)}
    manifest = "".join(hashlib.sha256(value).hexdigest() + "  " + name + "\n"
                       for name, value in data.items()).encode()
    data[MANIFEST] = manifest
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = contents()
    if args.check:
        if (ROOT / MANIFEST).read_bytes() != data[MANIFEST]:
            raise SystemExit("FAIL: manifest differs from working files")
        with zipfile.ZipFile(ARCHIVE) as archive:
            if sorted(archive.namelist()) != sorted(data) or len(archive.namelist()) != len(data):
                raise SystemExit("FAIL: archive member list differs")
            for name, value in data.items():
                if archive.read(name) != value:
                    raise SystemExit("FAIL: archive content differs: " + name)
    else:
        (ROOT / MANIFEST).write_bytes(data[MANIFEST])
        with zipfile.ZipFile(ARCHIVE, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for name, value in sorted(data.items()):
                info = zipfile.ZipInfo(name, (2026, 12, 11, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                archive.writestr(info, value, compresslevel=9)
    print("PASS:", len(data), "archive members; SHA256", hashlib.sha256(ARCHIVE.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
