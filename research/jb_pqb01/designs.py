"""Generate resource estimates using the pinned upstream L1 legacy layout model."""
import argparse
import itertools
import json
import subprocess
import sys
from pathlib import Path

PIN = "e99da3d2ed5d7e248bfdadb6f935ca837214572d"


def catalog(repo):
    if subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip() != PIN:
        raise ValueError("PQB source revision mismatch")
    sys.path.insert(0, str(repo / "pqb/src/pqb/_research"))
    import l1cost
    rows = []
    for k, n, t, width in itertools.product((2, 3, 4), (6, 9, 12), (1, 2), (1, 2, 4)):
        ops, size, stack, _ = l1cost.evaluate(k-1, [t]*(k-1), n, "stride3", True,
            ["sha256_der"]*k, [6]*k, [width]*k, [width > 1]*k, [("none", 0)]*k,
            der_only=[True]*k)
        rows.append(dict(stages=k, table=n, select=t, menu=width,
                         opcodes=ops, script_bytes=size, stack_items=stack))
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pqb_checkout", type=Path)
    print(json.dumps(catalog(ap.parse_args().pqb_checkout.resolve()), indent=2))
