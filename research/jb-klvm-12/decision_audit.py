"""Source and claim-scope audit. No Bitcoin execution or cryptography."""
from pathlib import Path
from urllib.request import urlopen
from urllib.parse import quote
import hashlib
import json
import re
import sys

HERE = Path(__file__).resolve().parent
LEDGER = HERE / "decision-ledger.json"
STATUSES = {"supported_for_scope", "fixture_only", "external_only", "refuted_for_fixture",
            "conditional", "open", "research_only", "outside_scope"}
FINAL_GATES = {"precise_application_relation","proof_provenance","actual_output_binding",
               "no_discretionary_reserve_key","public_constructibility",
               "complete_observation_correspondence","justified_history_kernels_or_simulator",
               "resource_and_liveness_analysis","deployment_rules_active"}


def git_blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def validate(d):
    if d["schema"] != "jb-klvm12-source-decision-v1" or set(d["gate_ids"]) != FINAL_GATES:
        raise ValueError("wrong evidence schema")
    ids = set()
    for s in d["sources"]:
        if s["id"] in ids or not all(re.fullmatch(r"[a-f0-9]{40}",s[k]) for k in ("ref","blob")):
            raise ValueError("duplicate source or unpinned identity")
        if not s["anchors"]:
            raise ValueError("missing source anchor")
        ids.add(s["id"])
    lane_ids = set()
    for lane in d["lanes"]:
        if lane["id"] in lane_ids or not lane["evidence"] or not set(lane["evidence"]) <= ids:
            raise ValueError("invalid lane/source reference")
        if set(lane["gates"]) != FINAL_GATES or not set(lane["gates"].values()) <= STATUSES:
            raise ValueError("incomplete or invalid gate classification")
        lane_ids.add(lane["id"])
    lanes = {x["id"]: x for x in d["lanes"]}
    if set(lanes) != {"stock_fad05","spiral_signet","spiral_circle_chain","native_nova"}:
        raise ValueError("required evidence lanes missing")
    if lanes["stock_fad05"]["gates"]["actual_output_binding"] != "refuted_for_fixture":
        raise ValueError("stock fixture evidence must retain negative binding verdict")
    for lane in d["lanes"]:
        if lane["gates"]["justified_history_kernels_or_simulator"] != "open":
            raise ValueError("this source audit supplies no concrete simulation reduction")
    for k,v in {"stock_keyless":"OPEN_NO_VALIDATED_CANDIDATE",
                "stock_universal_impossibility":"UNPROVED",
                "simulation_application":"BLOCKED_ON_CONCRETE_PREMISES",
                "abstract_track":"PARK","production":"DISABLED"}.items():
        if d["decision"][k] != v:
            raise ValueError("decision exceeds evidence")
    return True


def verify_bytes(s,data):
    if git_blob(data) != s["blob"]:
        raise ValueError("pinned blob mismatch: "+s["id"])
    text=data.decode("utf-8")
    for a in s["anchors"]:
        if a not in text:
            raise ValueError("missing anchor: "+s["id"])
    return {"id":s["id"],"git_blob":s["blob"],"anchors_checked":len(s["anchors"])}


def verify_sources(d):
    rows=[]
    for s in d["sources"]:
        url="https://raw.githubusercontent.com/"+s["repo"]+"/"+s["ref"]+"/"+quote(s["path"],safe="/")
        with urlopen(url,timeout=30) as f:
            data=f.read()
        rows.append(verify_bytes(s,data))
    return rows


def report(d,source_receipt=None):
    validate(d)
    return {"schema":"jb-klvm12-audit-receipt-v1",
            "source_pins":len(d["sources"]),
            "source_anchors":sum(len(x["anchors"]) for x in d["sources"]),
            "source_bytes_reverified":source_receipt is not None,
            "source_receipt":source_receipt or [],
            "prior_hosted_ci_runs_inspected":len(d["prior_ci"]),
            "lane_count":len(d["lanes"]),
            "gate_classifications":sum(len(x["gates"]) for x in d["lanes"]),
            "decision":d["decision"],
            "new_cryptographic_proof":False,"native_fixtures_rerun":False}


if __name__=="__main__":
    d=json.loads(LEDGER.read_text())
    validate(d)
    if sys.argv[1:]==["--verify-sources"]:
        print(json.dumps(report(d,verify_sources(d)),indent=2))
    elif not sys.argv[1:]:
        print(json.dumps(report(d),indent=2))
    else:
        raise SystemExit("usage: decision_audit.py [--verify-sources]")
