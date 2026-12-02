"""Verify all three PQB fixture pairs and test the published Slipstream matcher."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

from designs import PIN
from gym import HERE


def replay(repo, verifier):
    if subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip() != PIN:
        raise ValueError("PQB source revision mismatch")
    mara = repo / "integrations/mara"
    sys.path.insert(0, str(mara))
    import pqb_match
    pairs = {"v1": (HERE/"fixtures/v1-lock.hex", HERE/"fixtures/v1-spend.hex")}
    for size in (4887, 4908):
        pairs[str(size)] = tuple(next((mara/"testdata").glob(f"legacy-{size}-{kind}-*.hex"))
                                 for kind in ("lock", "spend"))
    rows = []
    for name, (lock, spend) in pairs.items():
        lock_hex, spend_hex = [f.read_text().strip() for f in (lock, spend)]
        script = pqb_match.parse_tx(lock_hex)[1][0]
        flags = subprocess.check_output([verifier, lock, spend], text=True).splitlines()
        match = [pqb_match.match_tx(lock_hex), pqb_match.match_tx(spend_hex, [script])]
        if match != [name == "v1"]*2:
            raise ValueError(f"{name} allow-list result changed")
        rows.append(dict(format=name, script_bytes=len(script), allowlist_lock_spend=match,
                         core_script_results=flags))
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo", type=Path)
    ap.add_argument("verifier", type=Path)
    print(json.dumps(replay(**vars(ap.parse_args())), indent=2))
