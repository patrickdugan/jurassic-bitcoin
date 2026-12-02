"""Permit libm rounding differences when verifying the analytic scenario receipt."""
import json
import math
import sys
from pathlib import Path


def compare(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(compare(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(compare(x,y) for x,y in zip(a,b))
    if isinstance(a, float):
        return math.isclose(a, b, rel_tol=1e-12, abs_tol=1e-14)
    return a == b


if __name__ == "__main__":
    expected = Path(__file__).with_name("scenarios.json")
    if not compare(json.loads(expected.read_text()), json.loads(Path(sys.argv[1]).read_text())):
        raise SystemExit("Scenario receipt differs")
