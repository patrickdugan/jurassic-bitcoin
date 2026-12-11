#!/usr/bin/env python3
"""Run the HBS02 wallet, anchor and pinned-domain gates once and record evidence."""
import argparse
import json
import os
import platform
import sqlite3
import sys
import unittest
from pathlib import Path


def run(upstream):
    os.environ["UTXO_HBS_SHRINCS_UPSTREAM"] = str(Path(upstream).resolve())
    from test_wallet import run_receipt
    from anchor import run_receipt as anchor_receipt
    wallet = run_receipt(upstream)
    if wallet["status"] != "PASS" or wallet["tests_skipped"]:
        raise RuntimeError("wallet gates failed or skipped")
    tests = unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromName(name)
                               for name in ("test_anchor", "test_domains")])
    result = unittest.TextTestRunner(verbosity=2).run(tests)
    if not result.wasSuccessful() or result.skipped:
        raise RuntimeError("anchor/domain gates failed or skipped")
    anchor = anchor_receipt(upstream)
    return {
        "experiment": "UTXO-HBS-02", "status": "PASS",
        "parent_commit": "9dbb74205656f988a92b0c8fb0345e1b582c7617",
        "upstream_commit": "4a01ad55578d83931ffa4b29f6a8931691725a12",
        "runtime": {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                    "platform": platform.system()},
        "wallet": wallet,
        "anchor_and_domains_tests": {"run": result.testsRun, "failures": len(result.failures),
                                     "errors": len(result.errors), "skipped": len(result.skipped)},
        "anchor": anchor,
        "limits": ["Process termination and stale-state fixtures; physical power loss untested.",
                   "SQLite with intact storage is a crash-consistency arm; restored snapshots can reuse counters.",
                   "The software anchor and signing callback form an assumed trusted boundary.",
                   "Full-state rollback deliberately violates that boundary and must reproduce key reuse.",
                   "Synthetic intents and public fixture seeds; native Bitcoin validation unimplemented."],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    receipt = run(args.upstream)
    args.out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print("PASS: wallet, anchor and domain gates; receipt", args.out)
