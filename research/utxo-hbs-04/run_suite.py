#!/usr/bin/env python3
"""Run the HBS04 bounded experiments and write deterministic observations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import sqlite3
import sys
import unittest

PARENT = "b441aaf77eb5bbb15c2be4ca3985e2cdf3b742ae"


def run(upstream, espresso, output):
    os.environ["UTXO_HBS_SHRINCS_UPSTREAM"] = str(Path(upstream).resolve())
    os.environ["UTXO_HBS_ESPRESSO"] = str(Path(espresso).resolve())
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    sys.dont_write_bytecode = True
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    modules = ("test_compact_cached", "test_admission", "test_recovery_model")
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in modules)
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    if not outcome.wasSuccessful() or outcome.skipped:
        raise RuntimeError("a required unit test failed or was skipped")
    from compact_cached import run_receipt as compact
    from admitted_bridge import run_receipt as admission
    from recovery_model import run_receipt as recovery
    receipts = {"compact-cache-results.json": compact(upstream),
                "admission-results.json": admission(upstream, espresso),
                "recovery-results.json": recovery()}
    hashes = {}
    for name, receipt in receipts.items():
        if receipt.get("status") != "PASS":
            raise RuntimeError("experiment failed: " + name)
        data = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()
        (output / name).write_bytes(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    result = {"experiment": "UTXO-HBS-04", "status": "PASS", "parent_commit": PARENT,
              "tests": {"run": outcome.testsRun, "failures": len(outcome.failures),
                        "errors": len(outcome.errors), "skipped": len(outcome.skipped)},
              "runtime": {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                          "platform": platform.system()},
              "receipt_sha256": hashes,
              "scope": ["Hosted CPU, public synthetic fixtures, pinned source dependencies.",
                        "Compact cached signers execute separately from the original-profile live service.",
                        "Per-replica ML-DSA grant/device admission; trusted owner provisioning and configuration freshness.",
                        "Burn recovery uses ideal replica identities, a real SQLite journal and deterministic callback probes.",
                        "Uncertain pending callbacks remain blocked; full rollback and independent key holders defeat local fencing.",
                        "No native Bitcoin spending or new cryptographic qualification."]}
    (output / "results.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print("PASS:", outcome.testsRun, "unit tests and three experiment receipts")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--espresso", required=True)
    parser.add_argument("--out-dir", required=True, type=Path)
    args = parser.parse_args()
    run(args.upstream, args.espresso, args.out_dir)
