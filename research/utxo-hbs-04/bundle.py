#!/usr/bin/env python3
"""Create or verify the allowlisted HBS04 reproducibility archive."""
import argparse
import hashlib
from pathlib import Path
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NAMES = [".gitignore", "README.md", "dependencies.json", "admission-audit.md",
         "compact_cached.py", "test_compact_cached.py", "compact-cache-results.json", "compact-cache-notes.md",
         "admission.py", "test_admission.py", "admitted_bridge.py", "admission-results.json",
         "recovery_model.py", "test_recovery_model.py", "recovery-results.json", "recovery-notes.md",
         "run_suite.py", "check_replay.py", "results.json", "bundle.py"]
FILES = ["research/utxo-hbs-04/" + name for name in NAMES]
FILES += ["research/utxo-hbs-03/" + name for name in ("cached_signer.py", "parameter_probe.py",
          "compact_frontier.py", "espresso_bridge.py", "intent_binding.py", "reservations.py")]
FILES += ["research/utxo-hbs-02/wallet.py", ".github/workflows/utxo-hbs-04.yml"]
MANIFEST = "research/utxo-hbs-04/manifest.sha256"
ARCHIVE = HERE / "utxo-hbs-04.zip"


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
                info = zipfile.ZipInfo(name, (2026, 12, 12, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                archive.writestr(info, value, compresslevel=9)
    print("PASS:", len(data), "members; SHA256", hashlib.sha256(ARCHIVE.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
