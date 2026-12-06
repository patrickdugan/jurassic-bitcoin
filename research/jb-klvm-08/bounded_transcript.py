"""Finite word-transducer and resource certificate audit.

This is a generic language over short byte words, with a synthetic table
oracle. It implements no Bitcoin script, signature, hash, cryptographic
search, transaction serialization, or network protocol.
"""
from functools import lru_cache
from itertools import product
from collections import Counter
import json


def words(alphabet, maximum):
    return tuple(bytes(w) for n in range(maximum+1)
                 for w in product(alphabet, repeat=n))


WORDS = words((0,1),1)
EVENTS = tuple(product(WORDS, repeat=2))


def event_weight(q,a):
    # Declared toy encoding: one byte of length for each short word.
    return 2+len(q)+len(a)


def bounded_traces(alphabet,n,b):
    yield ()
    if n:
        for q,a in alphabet:
            cost=event_weight(q,a)
            if cost<=b:
                for tail in bounded_traces(alphabet,n-1,b-cost):
                    yield ((q,a),)+tail


def count_by_cost(hist,n,b):
    if n<0 or b<0:
        raise ValueError("nonnegative resource limits required")
    items=tuple(sorted(hist.items()))
    if any(c<=0 or m<0 for c,m in items):
        raise ValueError("positive charges and nonnegative multiplicities required")
    @lru_cache(None)
    def rec(k,remaining):
        if not k:
            return 1
        return 1+sum(m*rec(k-1,remaining-c) for c,m in items if c<=remaining)
    return rec(n,b)


def length_histogram(symbols,max_query,max_answer,overhead=2):
    if symbols<1 or min(max_query,max_answer)<0 or overhead<1:
        raise ValueError("invalid word alphabet or cost")
    hist=Counter()
    for qlen in range(max_query+1):
        for alen in range(max_answer+1):
            hist[overhead+qlen+alen]+=symbols**(qlen+alen)
    return hist


def counting_audit():
    hist=Counter(event_weight(q,a) for q,a in EVENTS)
    assert hist==length_histogram(2,1,1)
    cases=enumerated=0
    for n,b in product(range(5),range(9)):
        ts=tuple(bounded_traces(EVENTS,n,b))
        assert len(ts)==len(set(ts))==count_by_cost(hist,n,b)
        assert all(len(t)<=n and sum(event_weight(*e) for e in t)<=b for t in ts)
        # Independent brute force, not a replay of the recurrence.
        brute={t for k in range(min(n,b//2)+1)
               for t in product(EVENTS,repeat=k)
               if sum(event_weight(*e) for e in t)<=b}
        assert set(ts)==brute
        cases+=1
        enumerated+=len(ts)
    # Byte-alphabet examples are aggregate mathematical counts only.
    # No strings of these sizes are enumerated.
    examples=[]
    h=length_histogram(256,2,1)
    for n,b in ((1,3),(1,5),(2,6),(2,10),(3,12)):
        c=count_by_cost(h,n,b)
        examples.append({"query_limit":n,"encoded_event_byte_budget":b,
                         "transcripts_including_empty":str(c),
                         "ceil_log2_capacity":(c-1).bit_length()})
    return {"small_budget_cases":cases,"transcripts_enumerated":enumerated,
            "mismatches":0,"aggregate_byte_alphabet_examples":examples}


# Abstract fixed programs. Tuples encode a finite tree of instructions;
# program state is (remaining instruction tree, immutable stack).
HALT=("halt",)
FAIL=("fail",)
def node(op,tail):
    return (op,tail)
def load(which,tail):
    return ("load",which,tail)

# These fixtures use only words over {0,1}; empty means false in the
# terminal predicate, not an oracle failure. No cryptographic semantics.
def bounded_stack(stack,cap):
    return len(stack)<=cap and all(w in WORDS for w in stack) and sum(map(len,stack))<=cap


def step(state,p,w,cap):
    prog,stack=state
    if not bounded_stack(stack,cap):
        return ("halt",False)
    op=prog[0]
    if op=="halt":
        return ("halt",bool(stack and stack[0]))
    if op=="fail":
        return ("halt",False)
    if op=="load":
        v=p if prog[1]=="p" else w
        return ("advance",(prog[2],(v,)+stack))
    if op=="const":
        return ("advance",(prog[2],(prog[1],)+stack))
    if not stack:
        return ("halt",False)
    a,rest=stack[0],stack[1:]
    if op=="dup":
        return ("advance",(prog[1],(a,)+stack))
    if op=="drop":
        return ("advance",(prog[1],rest))
    if op=="guard":
        return ("advance",(prog[1],rest)) if a else ("halt",False)
    if op=="branch":
        return ("advance",(prog[1] if a else prog[2],rest))
    if op=="eq":
        if not rest:
            return ("halt",False)
        value=b"\x01" if a==rest[0] else b""
        return ("advance",(prog[1],(value,)+rest[1:]))
    if op=="ask":
        return ("ask",a,prog[1],rest)
    raise ValueError("unknown instruction")


def resume(instruction,reply):
    if reply not in WORDS:
        return None
    return instruction[2],(reply,)+instruction[3]


def observe(table,o,q):
    return table[WORDS.index(o)*len(WORDS)+WORDS.index(q)]


def record(prog,p,w,o,table,fuel,budget,cap):
    state=(prog,())
    tr=[]
    for _ in range(fuel):
        instruction=step(state,p,w,cap)
        kind=instruction[0]
        if kind=="halt":
            return tuple(tr) if instruction[1] else None
        if kind=="advance":
            state=instruction[1]
            continue
        q=instruction[1]
        a=observe(table,o,q)
        if a is None or event_weight(q,a)>budget:
            return None
        state=resume(instruction,a)
        if state is None:
            return None
        budget-=event_weight(q,a)
        tr.append((q,a))
    return None


def replay(prog,p,w,trace,fuel,budget,cap):
    state=(prog,())
    cursor=0
    for _ in range(fuel):
        instruction=step(state,p,w,cap)
        kind=instruction[0]
        if kind=="halt":
            return instruction[1] and cursor==len(trace)
        if kind=="advance":
            state=instruction[1]
            continue
        if cursor>=len(trace):
            return False
        q,a=trace[cursor]
        if q!=instruction[1] or event_weight(q,a)>budget:
            return False
        state=resume(instruction,a)
        if state is None:
            return False
        budget-=event_weight(q,a)
        cursor+=1
    return False


def consistent(table,o,trace):
    return all(observe(table,o,q)==a for q,a in trace)


def programs():
    true=("const",b"\x01",HALT)
    return (
        HALT, FAIL, true,
        load("p",HALT), load("w",HALT),
        load("p",node("ask",HALT)),
        load("w",node("ask",node("ask",HALT))),
        load("p",node("ask",node("drop",true))),
        load("w",node("dup",node("eq",node("guard",true)))),
        load("p",("branch",load("w",node("ask",HALT)),FAIL)),
        load("w",node("ask",("branch",load("p",node("ask",HALT)),true))),
    )


def tables():
    # Complete fixed tables, no data-dependent code or external service.
    return (
        tuple(None for _ in range(9)),
        tuple(b"" for _ in range(9)),
        tuple(b"\x01" for _ in range(9)),
        tuple(q for o,q in EVENTS),
        tuple(o for o,q in EVENTS),
        tuple(None if o==q else b"\x01" for o,q in EVENTS),
        tuple(b"\x01" if o==q else b"" for o,q in EVENTS),
    )


def transducer_audit():
    cases=accepts=rejects=rectangles=0
    for fuel,budget,cap in product((3,6,10),(0,4,8),(1,3)):
        # All potentially feasible complete transcripts. The local
        # resource replay checks the actual number of machine steps.
        ts=tuple(bounded_traces(EVENTS,fuel,budget))
        tsset=set(ts)
        for prog in programs():
            left={}
            for p in WORDS:
                for w in WORDS:
                    left[p,w]={t for t in ts if replay(prog,p,w,t,fuel,budget,cap)}
            for table in tables():
                right={o:{t for t in ts if consistent(table,o,t)} for o in WORDS}
                for p,w,o in product(WORDS,repeat=3):
                    observed=record(prog,p,w,o,table,fuel,budget,cap)
                    projected=left[p,w]&right[o]
                    assert bool(projected)==(observed is not None)
                    if observed is not None:
                        assert observed in tsset and projected=={observed}
                        accepts+=1
                    else:
                        rejects+=1
                    cases+=1
                # Independent existential-witness projection and rectangle union.
                direct={(p,o) for p,o in product(WORDS,repeat=2)
                        if any(record(prog,p,w,o,table,fuel,budget,cap) is not None
                               for w in WORDS)}
                union=set()
                for t in ts:
                    rows=[p for p in WORDS if any(t in left[p,w] for w in WORDS)]
                    cols=[o for o in WORDS if t in right[o]]
                    union.update(product(rows,cols))
                assert direct==union
                rectangles+=1
    return {"programs":len(programs()),"oracle_tables":len(tables()),
            "resource_configurations":18,"run_replay_cases":cases,
            "accepted":accepts,"rejected":rejects,
            "existential_rectangle_checks":rectangles,"mismatches":0}


def report():
    return {"schema":"jb-klvm08-bounded-word-transcript-v1",
            "scope":"abstract finite word transducer with explicit resource charges",
            "counting":counting_audit(),"transducer":transducer_audit(),
            "actual_script_correspondence_proved":False,
            "actual_script_capacity_bound_proved":False,
            "computational_security_proved":False,
            "stock_consensus_candidate_established":False}


if __name__=="__main__":
    print(json.dumps(report(),indent=2))
