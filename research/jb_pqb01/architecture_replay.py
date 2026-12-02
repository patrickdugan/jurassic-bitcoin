"""Replay the two published Lightinger reference models without services or wallets."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path


def rerun(repo, pin, script, golden):
    head = subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip()
    if head != pin:
        raise ValueError("Unexpected architecture source revision")
    output = subprocess.check_output(["node", "--max-old-space-size=400", repo/script])
    data = json.loads(output)
    if data != json.loads((repo/golden).read_text()):
        raise ValueError("Replay differs from published receipt")
    digest = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return dict(revision=head, script=script, canonical_json_sha256=digest), data


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("spiral", type=Path)
    ap.add_argument("shz", type=Path)
    args = ap.parse_args()
    cbm = "experiments/cbm-lightinger-01/"
    lgtr = "research/mnr05_bitvm3_ln_dlc/"
    reserve, r = rerun(args.spiral, "ee2449289b15366fd50d642c2d7b7bdc191d32ea",
        cbm+"run.mjs", cbm+"results.json")
    wire, w = rerun(args.shz, "593bd9dbb3ba3cb991e654c4e415c896ac841bf9",
        lgtr+"lightinger_reference.mjs", lgtr+"artifacts/lightinger_reference.json")
    print(json.dumps(dict(reserve=reserve, stale_root=r["stale_root_example"],
        ratios={row["regime"]:row["capital_time_ratio"] for row in r["pooling"]["rows"]
                if row["bond_pct_of_pool"] == 0 and row["extra_hold_ticks"] == 2},
        wire=wire, route_txid=w["txid"], route_fee=w["fees_sats"]), indent=2))
