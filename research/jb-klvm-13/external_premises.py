"""Finite specification controls and verification of pinned public text.

No encryption, signing, real transactions, or cryptographic simulation.
The stopped-event check illustrates an exact subprobability identity,
not a reproduction of the external Praxis proof.
"""
from itertools import product
from pathlib import Path
from urllib.request import urlopen
from urllib.parse import quote
import hashlib
import json
import sys

LEDGER=Path(__file__).with_name("external-ledger.json")


def subsets(n):
    return tuple(frozenset(i for i in range(n) if mask>>i&1)
                 for mask in range(1<<n))


def release_audit(n=3):
    """Every proof has one allowed-output set. Ideal binary release
    activates an unrestricted capability exactly for nonempty rows."""
    universe=frozenset(range(n))
    exact=cases=0
    for policy in product(subsets(n),repeat=n):
        released=tuple(universe if row else frozenset() for row in policy)
        ok=released==policy
        assert ok==all(not row or row==universe for row in policy)
        exact+=ok
        cases+=1
    return {"policy_relations":cases,"exact_binary_release_relations":exact}


def persistence_audit(n=3):
    """Fixed-resource, no-revocation case: past available scopes persist."""
    cases=safe=0
    for current,old,new in product(subsets(n),repeat=3):
        actual=old|new
        ok=actual<=current
        assert ok==(old<=current and new<=current)
        cases+=1
        safe+=ok
    return {"scope_triples":cases,"safe_triples":safe}


def compositions(total,parts):
    if parts==1:
        yield (total,)
    else:
        for x in range(total+1):
            for rest in compositions(total-x,parts-1):
                yield (x,)+rest


def stopped_audit():
    # Four labels: no designated event/bit 0, no event/bit 1,
    # event/bit 0, event/bit 1. All integer masses sum to four.
    laws=tuple(compositions(4,4))
    checked=sharp=0
    for a,b in product(laws,repeat=2):
        if a[:2]!=b[:2]:
            continue
        hit_a=sum(a[2:])
        hit_b=sum(b[2:])
        assert hit_a==hit_b
        gap=abs((a[1]+a[3])-(b[1]+b[3]))
        tv=sum(max(x-y,0) for x,y in zip(a,b))
        assert gap<=tv<=hit_a
        sharp+=tv==hit_a
        checked+=1
    return {"laws":len(laws),"equal_outside_pairs":checked,
            "sharp_tv_pairs":sharp,"mismatches":0}


def linked_audit():
    # Perfect, ideal equality check; no actual cryptographic assumption tested.
    exact=0
    for permitted in subsets(3):
        for certified,actual in product(range(3),repeat=2):
            if certified in permitted and certified==actual:
                assert actual in permitted
                exact+=1
    return {"accepted_linked_cases":exact}


def verify_pins(ledger):
    receipts=[]
    for f in ledger["praxis"]["files"]:
        url="https://raw.githubusercontent.com/"+ledger["praxis"]["repo"]+"/"+ledger["praxis"]["commit"]+"/"+quote(f["path"],safe="/")
        with urlopen(url,timeout=30) as r:
            data=r.read()
        sha=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
        assert sha==f["sha"], f["path"]
        text=data.decode("utf-8")
        assert all(a in text for a in f["anchors"]), f["path"]
        receipts.append({"path":f["path"],"git_blob":sha,"anchors":len(f["anchors"])})
    return receipts


def report(verify=False):
    d=json.loads(LEDGER.read_text())
    return {"schema":"jb-klvm13-receipt-v1","release":release_audit(),
            "persistence":persistence_audit(),"stopped":stopped_audit(),
            "linked":linked_audit(),"source_receipts":verify_pins(d) if verify else [],
            "external_theorems_replayed":False,
            "stock_consensus_candidate_established":False,
            "actual_pq_security_established":False}


if __name__=="__main__":
    print(json.dumps(report("--verify-sources" in sys.argv),indent=2))
