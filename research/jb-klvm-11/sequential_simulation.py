"""Exact finite sequential simulation audit.

The objects are small probability laws on abstract labels. This module
contains no cryptographic operations, spend construction, or search.
"""
from fractions import Fraction as F
from itertools import product
import json


def probability_law(rows):
    out={k:F(v) for k,v in rows.items() if v}
    if any(v<0 for v in out.values()) or sum(out.values())!=1:
        raise ValueError("expected a normalized nonnegative law")
    return out


def overlap(a,b):
    return sum((min(a.get(x,0),b.get(x,0)) for x in a.keys() & b.keys()),F(0))


def tv(a,b):
    return 1-overlap(a,b)


def extend(prefix,kernel):
    out={}
    for h,mass in prefix.items():
        row=probability_law(kernel(h))
        for x,p in row.items():
            out[h+(x,)]=mass*p
    return probability_law(out)


def step_bound(a,b,ka,kb):
    """Compute the exact lower bound on next overlap by shared prefixes."""
    old=overlap(a,b)
    local=[]
    for h in a.keys() & b.keys():
        left,right=probability_law(ka(h)),probability_law(kb(h))
        local.append((min(a[h],b[h]),tv(left,right)))
    weighted=sum((w*d for w,d in local),F(0))
    worst=max((d for _,d in local),default=F(0))
    aa,bb=extend(a,ka),extend(b,kb)
    actual=overlap(aa,bb)
    assert actual>=old-weighted
    assert old-weighted>=old*(1-worst)
    return aa,bb,{"old_overlap":old,"weighted_loss":weighted,
                  "worst_local_tv":worst,"new_overlap":actual}


def bernoulli(p):
    return {0:1-p,1:p}


PREFIXES=((),(0,),(1,))
VALUES=(F(0),F(1,2),F(1))
LAWS=tuple(dict(zip(PREFIXES,x)) for x in product(VALUES,repeat=len(PREFIXES)))


def exhaustive():
    pairs=steps=tests=sharp=weighted_strict=product_strict=0
    for g,b in product(LAWS,repeat=2):
        a=c={():F(1)}
        retained=F(1)
        for _ in range(2):
            a,c,receipt=step_bound(a,c,lambda h:bernoulli(g[h]),
                                      lambda h:bernoulli(b[h]))
            retained*=1-receipt["worst_local_tv"]
            assert overlap(a,c)>=retained
            sharp+=receipt["new_overlap"]==receipt["old_overlap"]-receipt["weighted_loss"]
            weighted_strict+=receipt["weighted_loss"] < receipt["old_overlap"]*receipt["worst_local_tv"]
            steps+=1
        product_strict+=overlap(a,c)>retained
        # Independent terminal acceptance predicates on the four histories.
        labels=tuple(product((0,1),repeat=2))
        for mask in range(1<<len(labels)):
            ga=sum(a.get(x,0) for i,x in enumerate(labels) if mask>>i&1)
            ba=sum(c.get(x,0) for i,x in enumerate(labels) if mask>>i&1)
            assert abs(ga-ba)<=tv(a,c)<=1-retained
            tests+=1
        pairs+=1
    return {"adaptive_laws":len(LAWS),"law_pairs":pairs,"transition_checks":steps,
            "terminal_test_checks":tests,"sharp_weighted_steps":sharp,
            "weighted_bound_strictly_tighter_steps":weighted_strict,
            "product_bound_strictly_loose_pairs":product_strict,"mismatches":0}


def sharp_example():
    # One deterministic law and a second abstract history law.
    # The discrepancy cap is attained on the surviving common prefix.
    a=b={():F(1)}
    eps=F(1,4)
    for _ in range(4):
        a,b,_=step_bound(a,b,lambda _:bernoulli(F(0)),lambda _:bernoulli(eps))
    result=tv(a,b)
    assert result==1-(1-eps)**4
    return {"steps":4,"uniform_conditional_tv":str(eps),
            "actual_tv":str(result),"product_upper_bound":str(1-(1-eps)**4)}


def marginal_control():
    # Same individual marginals; different history-conditioned kernels.
    correlated={(0,0):F(1,2),(1,1):F(1,2)}
    independent={h:F(1,4) for h in product((0,1),repeat=2)}
    for i in range(2):
        assert sum(w for h,w in correlated.items() if h[i])==F(1,2)
        assert sum(w for h,w in independent.items() if h[i])==F(1,2)
    return {"marginal_tv_each_step":"0","full_history_tv":str(tv(correlated,independent)),
            "interpretation":"individual marginals do not certify sequential simulation"}


def public_context_control():
    # The context is observable. Removing it loses a joint distinction.
    good={(0,0):F(1,2),(1,1):F(1,2)}
    bad={(0,1):F(1,2),(1,0):F(1,2)}
    def proj(a):
        return {(x,):sum(v for h,v in a.items() if h[-1]==x) for x in (0,1)}
    assert tv(proj(good),proj(bad))==0
    assert tv(good,bad)==1
    return {"projected_tv":"0","joint_context_view_tv":"1"}


def terminal_control():
    # A fixed finite horizon uses separate terminal symbols and absorbing
    # padding; a normal stop must not be identified with an abort.
    normal={("value","stop","stop"):F(1)}
    abort={("value","abort","abort"):F(1)}
    projected={("value","end","end"):F(1)}
    assert tv(normal,abort)==1 and tv(projected,projected)==0
    return {"complete_terminal_view_tv":"1","merged_terminal_view_tv":"0"}


def common_simulator_audit():
    from itertools import combinations
    laws=tuple({(0,):F(k,4),(1,):1-F(k,4)} for k in range(5))
    checks=0
    for a,b,s in product(laws,repeat=3):
        assert tv(a,b)<=tv(a,s)+tv(s,b)
        checks+=1
    return {"law_triples":checks,"mismatches":0}


def report():
    return {"schema":"jb-klvm11-sequential-simulation-v1",
            "scope":"abstract finite history laws with full observable prefixes",
            "exhaustive":exhaustive(),"sharp_example":sharp_example(),
            "marginal_control":marginal_control(),
            "public_context_control":public_context_control(),
            "terminal_control":terminal_control(),
            "common_simulator_audit":common_simulator_audit(),
            "actual_script_correspondence_mechanized":False,
            "actual_cryptographic_kernel_bound_established":False,
            "computational_security_proved":False,
            "stock_consensus_candidate_established":False}


if __name__=="__main__":
    print(json.dumps(report(),indent=2))
