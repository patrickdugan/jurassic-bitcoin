#!/usr/bin/env python3
"""Compare every deterministic HBS04 observation and receipt hash."""
import json
from pathlib import Path
import sys

NAMES = ("results.json", "compact-cache-results.json", "admission-results.json", "recovery-results.json")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("provide fresh replay directory")
    source, replay = Path(__file__).resolve().parent, Path(sys.argv[1])
    for name in NAMES:
        expected = json.loads((source / name).read_text())
        actual = json.loads((replay / name).read_text())
        expected.pop("runtime", None)
        actual.pop("runtime", None)
        if expected != actual:
            raise SystemExit("FAIL: replay differs: " + name)
        print("PASS: replay matches", name)
