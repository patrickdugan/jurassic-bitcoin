#!/usr/bin/env python3
"""Compare stable cryptographic results while allowing machine timings to vary."""
import json
import sys
from pathlib import Path


def stable(receipt):
    result = dict(receipt)
    for key in ("python", "platform"):
        result.pop(key, None)
    result["keygens"] = [{k: v for k, v in row.items() if k != "keygen_ms"}
                         for row in result["keygens"]]
    result["samples"] = [{k: v for k, v in row.items()
                          if k not in ("sign_ms", "verify_ms")}
                         for row in result["samples"]]
    return result


if __name__ == "__main__":
    expected = json.loads(Path(__file__).with_name("shrincs-benchmark.json").read_text())
    actual = json.loads(Path(sys.argv[1]).read_text())
    if stable(expected) != stable(actual):
        raise SystemExit("FAIL: stable SHRINCS replay differs")
    print("PASS: 17 signatures, 102 mutations, sizes and signature hashes match")
