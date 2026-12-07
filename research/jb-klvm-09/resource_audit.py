"""Resource-ceiling audit for a restricted deterministic observation model.

Only abstract labeled response trees, arithmetic counts and public source
inspection. No cryptographic primitives, transaction creation or signing.
"""
from functools import lru_cache
from itertools import product
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


@lru_cache(None)
def trees(depth):
    halts = (("halt", False), ("halt", True))
    if not depth:
        return halts
    children = trees(depth - 1)
    return halts + tuple(("ask", q, a, b)
                         for q in range(3) for a in children for b in children)


def traces(tree):
    if tree[0] == "halt":
        return ((),) if tree[1] else ()
    _, q, no, yes = tree
    return tuple(((q, bit),) + tail for bit, child in ((False,no),(True,yes))
                 for tail in traces(child))


def decode(tree, bits):
    tr = []
    for bit in bits:
        if tree[0] != "ask":
            return None
        _, q, no, yes = tree
        tr.append((q,bit))
        tree = yes if bit else no
    return tuple(tr) if tree == ("halt",True) else None


def response_words(n):
    return tuple(bits for k in range(n+1)
                 for bits in product((False,True), repeat=k))


def finite_tree_audit():
    cases=decoded=prefix_checks=0
    rows=[]
    for d in range(3):
        for t in trees(d):
            ts=traces(t)
            assert len(ts)<=2**d
            bs=[tuple(b for q,b in tr) for tr in ts]
            assert len(bs)==len(set(bs))
            for a,b in product(bs,repeat=2):
                if len(a)<len(b):
                    assert b[:len(a)]!=a
                    prefix_checks+=1
            for bits in response_words(d+1):
                out=decode(t,bits)
                expected=[tr for tr in ts if tuple(b for q,b in tr)==bits]
                assert (out is None and not expected) or expected==[out]
                decoded+=1
            cases+=1
        rows.append({"depth":d,"trees":len(trees(d))})
    return {"trees":cases,"response_sequences_checked":decoded,
            "strict_prefix_checks":prefix_checks,"depth_rows":rows,"mismatches":0}


def raw_words(alphabet,n):
    if type(alphabet) is not int or alphabet<2 or type(n) is not int or n<0:
        raise ValueError("alphabet >=2 and nonnegative maximum length required")
    return (alphabet**(n+1)-1)//(alphabet-1)


def byte_count_audit():
    cases=0
    for a,n in product(range(2,5),range(6)):
        total=sum(len(tuple(product(range(a),repeat=k))) for k in range(n+1))
        assert total==raw_words(a,n)
        assert a**n<=total<2*a**n
        cases+=1
    return {"enumeration_cases":cases,"mismatches":0}


def ceil_log2(n):
    if n<=0:
        raise ValueError("positive cardinality required")
    return (n-1).bit_length()


def resource_envelope():
    # These are source-grounded caps for two successful BASE evaluations;
    # the model assumes a fixed locking script, fixed local context, one
    # input's script validation, and every relevant output observation
    # exposed through a Boolean checker interface.
    n=10000
    W=raw_words(256,n)
    rows=[]
    for name,d in (("push_only_unlocking_script",201),
                   ("two_base_evaluations",402)):
        cap=W*(1<<d)
        rows.append({"class":name,"max_raw_unlocking_bytes":n,
                     "response_depth_upper_bound":d,
                     "ceil_log2_capacity_upper_bound":ceil_log2(cap),
                     "bound_excludes_256_bit_diagonal":cap<(1<<256)})
    return {"raw_unlocking_word_count_ceil_log2":ceil_log2(W),
            "profiles":rows,
            "scope":"single input, fixed bare legacy locking script, fixed local context",
            "actual_universal_consensus_resource_bound":False,
            "nontrivial_256_bit_obstruction_established":False}


def check_source(root):
    ledger=json.loads((HERE/"core-source-ledger.json").read_text())
    results=[]
    for f in ledger["files"]:
        data=(Path(root)/f["path"]).read_bytes()
        blob=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
        if blob!=f["git_blob_sha1"]:
            raise ValueError("source blob differs from pinned revision")
        lines=data.decode("utf-8").splitlines()
        for anchor in f["anchors"]:
            line=anchor["line"]
            if anchor["contains"] not in lines[line-1]:
                raise ValueError(f"source anchor mismatch: {f['path']}:{line}")
        results.append({"path":f["path"],"git_blob_sha1":blob,
                        "anchors_checked":len(f["anchors"])})
    return {"commit":ledger["commit"],"files":results}


def report():
    return {"schema":"jb-klvm09-legacy-resource-audit-v1",
            "scope":"fixed-input response trees and source-accounting envelope",
            "tree_audit":finite_tree_audit(),"byte_count_audit":byte_count_audit(),
            "resource_envelope":resource_envelope(),
            "actual_script_correspondence_mechanized":False,
            "computational_security_proved":False,
            "stock_consensus_candidate_established":False}


if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--verify-core-source":
        print(json.dumps(check_source(sys.argv[2]),indent=2))
    elif len(sys.argv)==1:
        print(json.dumps(report(),indent=2))
    else:
        raise SystemExit("usage: resource_audit.py [--verify-core-source SOURCE_DIR]")
