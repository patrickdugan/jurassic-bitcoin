#!/usr/bin/env python3
"""Require the fresh HBS03 observations and deterministic crypto hashes to match."""
import json
from pathlib import Path
import sys

NAMES = ("results.json", "cache-results.json", "compact-results.json",
         "reservation-results.json", "parameter-results.json", "bridge-results.json")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("provide directory containing fresh replay receipts")
    source, replay = Path(__file__).resolve().parent, Path(sys.argv[1])
    for name in NAMES:
        expected = json.loads((source / name).read_text())
        actual = json.loads((replay / name).read_text())
        expected.pop("runtime", None)
        actual.pop("runtime", None)
        if expected != actual:
            raise SystemExit("FAIL: replay differs: " + name)
        print("PASS: replay matches", name)
