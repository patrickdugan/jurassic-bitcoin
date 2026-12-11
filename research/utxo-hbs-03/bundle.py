#!/usr/bin/env python3
"""Create or verify an allowlisted deterministic HBS03 reproducibility archive."""
import argparse
import hashlib
from pathlib import Path
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NAMES = [".gitignore", "README.md", "compact-notes.md", "dependencies.json",
         "cached_signer.py", "test_cached_signer.py", "cache-results.json",
         "compact_frontier.py", "test_compact_frontier.py", "compact-results.json",
         "parameter_probe.py", "test_parameter_probe.py", "parameter-results.json",
         "reservations.py", "test_reservations.py", "reservation-results.json",
         "intent_binding.py", "test_intent_binding.py", "espresso_bridge.py",
         "test_bridge_encoding.py", "bridge-results.json", "run_suite.py",
         "check_replay.py", "results.json", "bundle.py"]
FILES = ["research/utxo-hbs-03/" + name for name in NAMES]
FILES += ["research/utxo-hbs-02/wallet.py", ".github/workflows/utxo-hbs-03.yml"]
MANIFEST = "research/utxo-hbs-03/manifest.sha256"
ARCHIVE = HERE / "utxo-hbs-03.zip"


def contents():
    data = {name: (ROOT / name).read_bytes() for name in sorted(FILES)}
    data[MANIFEST] = "".join(hashlib.sha256(value).hexdigest() + "  " + name + "\n"
                             for name, value in data.items()).encode()
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = contents()
    if args.check:
        if (ROOT / MANIFEST).read_bytes() != data[MANIFEST]:
            raise SystemExit("FAIL: manifest differs")
        with zipfile.ZipFile(ARCHIVE) as archive:
            if sorted(archive.namelist()) != sorted(data) or len(archive.namelist()) != len(data):
                raise SystemExit("FAIL: archive member list differs")
            for name, value in data.items():
                if archive.read(name) != value:
                    raise SystemExit("FAIL: archive differs: " + name)
    else:
        (ROOT / MANIFEST).write_bytes(data[MANIFEST])
        with zipfile.ZipFile(ARCHIVE, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for name, value in sorted(data.items()):
                info = zipfile.ZipInfo(name, (2026, 12, 11, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                archive.writestr(info, value, compresslevel=9)
    print("PASS:", len(data), "members; SHA256", hashlib.sha256(ARCHIVE.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
