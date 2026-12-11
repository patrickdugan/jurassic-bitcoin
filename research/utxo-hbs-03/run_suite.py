#!/usr/bin/env python3
"""Run the bounded HBS03 experiments and write replayable aggregate evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import sqlite3
import sys
import unittest

PARENT = "e445c9d9485fff12ffd7c9dd535aa863023b7a55"


def run(upstream, espresso, output):
    os.environ["UTXO_HBS_SHRINCS_UPSTREAM"] = str(Path(upstream).resolve())
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    sys.dont_write_bytecode = True
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    names = ("test_cached_signer", "test_compact_frontier", "test_reservations",
             "test_intent_binding", "test_bridge_encoding", "test_parameter_probe")
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in names)
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    if not outcome.wasSuccessful() or outcome.skipped:
        raise RuntimeError("a required unit gate failed or was skipped")

    from cached_signer import run_receipt as cache
    from compact_frontier import run_receipt as compact
    from reservations import run_receipt as reservations
    from espresso_bridge import run_receipt as bridge
    from parameter_probe import run_receipt as parameters
    receipts = {"cache-results.json": cache(upstream),
                "compact-results.json": compact(),
                "reservation-results.json": reservations(),
                "parameter-results.json": parameters(upstream),
                "bridge-results.json": bridge(upstream, espresso)}
    hashes = {}
    for name, receipt in receipts.items():
        if receipt.get("status") != "PASS":
            raise RuntimeError("receipt failed: " + name)
        data = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()
        (output / name).write_bytes(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    result = {"experiment": "UTXO-HBS-03", "status": "PASS", "parent_commit": PARENT,
              "tests": {"run": outcome.testsRun, "failures": len(outcome.failures),
                        "errors": len(outcome.errors), "skipped": len(outcome.skipped)},
              "runtime": {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                          "platform": platform.system()},
              "receipt_sha256": hashes,
              "scope": ["CPU-only synthetic fixtures in a hosted workspace.",
                        "Real unchanged-reference cache comparisons and isolated changed-parameter crypto probes.",
                        "Finite reservation model uses ideal authentication; live bridge uses existing ML-DSA replica processes.",
                        "Physical rollback resistance, owner admission and full BFT ordering remain open.",
                        "No Core spend, public-chain operation or new cryptographic security qualification."]}
    (output / "results.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print("PASS:", outcome.testsRun, "unit tests and five experiment receipts")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--espresso", required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    run(args.upstream, args.espresso, args.out_dir)
