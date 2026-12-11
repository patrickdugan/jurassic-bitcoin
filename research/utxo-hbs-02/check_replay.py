#!/usr/bin/env python3
"""Compare replay evidence with recorded results, ignoring runtime version metadata."""
import json
import sys
from pathlib import Path


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("provide lifecycle receipt and tree-comparison receipt")
    folder = Path(__file__).resolve().parent
    for name, path in zip(("results.json", "tree-comparison.json"), sys.argv[1:]):
        original = json.loads((folder / name).read_text())
        replay = json.loads(Path(path).read_text())
        original.pop("runtime", None)
        replay.pop("runtime", None)
        if original != replay:
            raise SystemExit("FAIL: stable replay differs for " + name)
        print("PASS: stable replay matches", name)
