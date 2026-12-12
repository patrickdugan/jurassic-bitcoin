"""HBS14 proposed fixed-grant relation, semantic oracle ONLY.

Authentication is an external obligation: the caller must verify an actual
owner/device signature over the exact public statement. No proof is produced.
A completion records intent consumption; it does not attest signature egress.
"""
import hashlib
import json
import sys
from dataclasses import dataclass, replace
from pathlib import Path

H = lambda x: hashlib.sha256(x).digest()
Z = bytes(32)
IDLE, PENDING, USED, RETIRED = range(4)
RESERVE, COMPLETE, RETIRE = range(3)
DEVICE, OWNER = range(2)


def need(ok):
    if not ok:
        raise ValueError("relation rejected")


def u(x,n):
    need(type(x) is int and 0 <= x < 2**(8*n))
    return x.to_bytes(n,"big")


@dataclass(frozen=True)
class Scope:
    ids: tuple  # key, profile, network, grant, policy, owner, device, committee
    epoch: int
    capacity: int
    first: int
    end: int
    revoked: bool = False

    def wire(self):
        need(type(self.ids) is tuple and len(self.ids)==8 and
             all(type(x) is bytes and len(x)==32 for x in self.ids))
        need(type(self.revoked) is bool)
        need(type(self.capacity) is int and 1 <= self.capacity <= 8192)
        need(0 <= self.first < self.end <= self.capacity)
        return b"HBS14/scope/v1\0" + b"".join(self.ids) + u(self.epoch,8) + \
            u(self.capacity,4) + u(self.first,4) + u(self.end,4) + bytes([self.revoked])


def root(scope,state):
    prefix = scope.wire()
    need(type(state) is tuple and len(state)==scope.capacity)
    for i,(tag,digest) in enumerate(state):
        need(type(tag) is int and 0 <= tag <= RETIRED and type(digest) is bytes and len(digest)==32)
        need((tag!=IDLE or digest==Z) and
             (scope.first<=i<scope.end or (tag,digest)==(IDLE,Z)))
    return H(b"HBS14/state/v1\0"+prefix+b"".join(u(t,1)+d for t,d in state))


def batch_digest(events):
    need(type(events) is tuple and 1<=len(events)<=8192)
    parts = []
    for op,i,digest in events:
        need(type(op) is int and op in (RESERVE,COMPLETE,RETIRE))
        need(type(digest) is bytes and len(digest)==32)
        parts.append(u(op,1)+u(i,4)+digest)
    return H(b"HBS14/batch/v1\0"+u(len(parts),4)+b"".join(parts))


def transition(scope,state,events,actor):
    root(scope,state)
    batch_digest(events)
    need(type(actor) is int and actor in (DEVICE,OWNER))
    need(actor==OWNER or not scope.revoked)
    out = list(state)
    for op,i,d in events:
        need(scope.first <= i < scope.end)
        tag,prior = out[i]
        if op==RESERVE:
            need(actor==DEVICE and tag==IDLE)
            out[i] = (PENDING,d)
        elif op==COMPLETE:
            need(actor==DEVICE and tag==PENDING and d==prior)
            out[i] = (USED,d)
        else:
            need(actor==OWNER and tag in (IDLE,PENDING) and d==prior)
            out[i] = (RETIRED,d)
    return tuple(out)


def statement(scope,before,events,actor,after):
    """Exact statement to authenticate externally; bind all roots and context."""
    need(type(actor) is int and actor in (DEVICE,OWNER))
    return H(b"HBS14/statement/v1\0"+scope.wire()+u(actor,1)+root(scope,before)+
             batch_digest(events)+root(scope,after))


def verify_relation(scope,before,events,actor,expected):
    """Check pure relation and externally supplied expected statement digest."""
    try:
        after = transition(scope,before,events,actor)
        return statement(scope,before,events,actor,after)==expected
    except (ValueError,TypeError,IndexError,OverflowError):
        return False


def run():
    scope = Scope(tuple(H(bytes([i])) for i in range(8)),1,8,1,7)
    empty = ((IDLE,Z),)*scope.capacity
    a,b = H(b"public intent a"),H(b"public intent b")
    e1 = ((RESERVE,1,a),(RESERVE,2,b))
    mid = transition(scope,empty,e1,DEVICE)
    e2 = ((COMPLETE,1,a),)
    final = transition(scope,mid,e2,DEVICE)
    e3 = ((RETIRE,2,b),(RETIRE,3,Z))
    retired = transition(scope,final,e3,OWNER)
    s1 = statement(scope,empty,e1,DEVICE,mid)
    s2 = statement(scope,mid,e2,DEVICE,final)
    s3 = statement(scope,final,e3,OWNER,retired)
    assert all(verify_relation(scope,old,ev,role,st) for old,ev,role,st in
               [(empty,e1,DEVICE,s1),(mid,e2,DEVICE,s2),(final,e3,OWNER,s3)])
    bad = {
        "wrong_old_root": (empty,e2,DEVICE,s2),
        "old_statement_replay": (mid,e1,DEVICE,s1),
        "changed_intent": (mid,((COMPLETE,1,b),),DEVICE,s2),
        "changed_order": (empty,tuple(reversed(e1)),DEVICE,s1),
        "duplicate_reserve": (empty,e1+e1,DEVICE,s1),
        "used_leaf_reopen": (final,((RESERVE,1,b),),DEVICE,s2),
        "retired_leaf_reopen": (retired,((RESERVE,3,a),),DEVICE,s1),
        "outside_grant": (empty,((RESERVE,0,a),),DEVICE,s1),
        "device_burn": (final,e3,DEVICE,s3),
        "owner_reserve": (empty,e1,OWNER,s1),
        "wrong_after_root": (mid,e2,DEVICE,statement(scope,mid,e2,DEVICE,mid)),
        "bool_index": (empty,((RESERVE,True,a),),DEVICE,s1),
        "empty_batch": (empty,(),DEVICE,s1),
    }
    for name,args in bad.items():
        assert not verify_relation(scope,*args),name
    context_mutations = {"epoch":replace(scope,epoch=2),"revoked":replace(scope,revoked=True),
                         "grant_interval":replace(scope,end=8)}
    for j,name in enumerate(("key","profile_id","network","grant","policy","owner","device","committee")):
        ids=list(scope.ids)
        ids[j]=H(b"foreign "+name.encode())
        context_mutations[name]=replace(scope,ids=tuple(ids))
    for name,other in context_mutations.items():
        assert not verify_relation(other,empty,e1,DEVICE,s1),name
    rows = []
    for before,events,actor,after,st in [(empty,e1,DEVICE,mid,s1),(mid,e2,DEVICE,final,s2),
                                       (final,e3,OWNER,retired,s3)]:
        rows.append(dict(before=root(scope,before).hex(),after=root(scope,after).hex(),
                         events=[[op,i,d.hex()] for op,i,d in events],actor=actor,
                         batch=batch_digest(events).hex(),statement=st.hex()))
    return dict(status="PASS",scope_wire=scope.wire().hex(),positive=rows,
                rejected=sorted(list(bad)+list(context_mutations)),
                limits="Proposed fixed preleased scope; pure host oracle. Authentication, ordering, actual signature egress, hardware and proof circuit are external.")


if __name__=="__main__":
    assert __debug__
    data=json.dumps(run(),indent=2,sort_keys=True)+"\n"
    path=Path(__file__).with_name("relation-receipt.json")
    if sys.argv[1:]==["--write"]:
        path.write_bytes(data.encode())
    else:
        assert path.read_bytes()==data.encode()
    print(data,end="")
