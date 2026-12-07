"""Finite observation-distribution and conditional-risk audit.

All inputs are small abstract probability distributions and Boolean
histories. This is an evaluation of security claims, not a cryptographic
algorithm, transaction generator, signing method, or search implementation.
"""
from itertools import product
from fractions import Fraction
import json


def compositions(total, parts):
    if parts == 1:
        yield (total,)
    else:
        for a in range(total+1):
            for tail in compositions(total-a,parts-1):
                yield (a,)+tail


def tv_numerator(good,bad):
    if len(good)!=len(bad) or sum(good)!=sum(bad):
        raise ValueError("common normalized mass required")
    return sum(max(a-b,0) for a,b in zip(good,bad))


def accept_mass(weights,mask):
    return sum(x for i,x in enumerate(weights) if mask>>i&1)


def project(weights,view):
    ans=[0]*(max(view)+1)
    for a,v in zip(weights,view):
        ans[v]+=a
    return tuple(ans)


def coupling(good,bad):
    """Explicit integer coupling of equal finite mass for audit only."""
    n=len(good)
    if n!=len(bad) or sum(good)!=sum(bad):
        raise ValueError("equal mass required")
    diag=[min(a,b) for a,b in zip(good,bad)]
    a=[x-z for x,z in zip(good,diag)]
    b=[x-z for x,z in zip(bad,diag)]
    result=[[0]*n for _ in range(n)]
    for i in range(n):
        result[i][i]=diag[i]
    for i in range(n):
        for j in range(n):
            c=min(a[i],b[j])
            result[i][j]+=c
            a[i]-=c
            b[j]-=c
    assert not any(a) and not any(b)
    return result


def distribution_audit():
    distributions=tuple(compositions(4,4))
    pair_count=test_count=projection_count=coupling_count=0
    for good,bad in product(distributions,repeat=2):
        delta=tv_numerator(good,bad)
        assert delta==tv_numerator(bad,good)
        assert max(accept_mass(good,m)-accept_mass(bad,m)
                   for m in range(16))==delta
        c=coupling(good,bad)
        assert tuple(map(sum,c))==good
        assert tuple(sum(c[i][j] for i in range(4)) for j in range(4))==bad
        mismatch=sum(c[i][j] for i in range(4) for j in range(4) if i!=j)
        assert mismatch==delta
        coupling_count+=1
        for mask in range(16):
            gap=abs(accept_mass(good,mask)-accept_mass(bad,mask))
            assert gap<=mismatch
            test_count+=1
        for view in product((0,1),repeat=4):
            assert tv_numerator(project(good,view),project(bad,view))<=delta
            projection_count+=1
        pair_count+=1
    return {"distributions":len(distributions),"pairs":pair_count,
            "bounded_test_checks":test_count,"projection_checks":projection_count,
            "couplings_checked":coupling_count,"mismatches":0}


HISTORIES=tuple(product((False,True),repeat=3))


def survival(weights,i):
    return sum(w for h,w in zip(HISTORIES,weights) if not any(h[:i]))


def conditional_audit():
    count=qualified=additive_qualified=0
    total=4
    # Every integer distribution of total mass four over eight histories.
    # A per-survival hazard cap of 1/2 requires 2*S_{i+1} >= S_i.
    for weights in compositions(total,len(HISTORIES)):
        s=[survival(weights,i) for i in range(4)]
        assert s[0]==total and all(a>=b for a,b in zip(s,s[1:]))
        if all(2*s[i+1]>=s[i] for i in range(3)):
            assert all((2**i)*s[i]>=s[0] for i in range(4))
            qualified+=1
        hit=[total-x for x in s]
        if all(hit[i+1]<=hit[i]+1 for i in range(3)):
            assert all(hit[i]<=i for i in range(4))
            additive_qualified+=1
        count+=1
    # Same marginal per-step rate, different joint event probability.
    correlated=(4,0,0,0,0,0,0,4)
    independent=(1,)*8
    disjoint=(0,0,0,4,4,0,0,0)
    examples=[]
    for name,weights in (("perfect_correlation",correlated),
                         ("independent",independent),("complementary_events",disjoint)):
        mass=sum(weights)
        marginals=[Fraction(sum(w for h,w in zip(HISTORIES,weights) if h[i]),mass)
                   for i in range(3)]
        assert marginals==[Fraction(1,2)]*3
        hit=1-Fraction(survival(weights,3),mass)
        examples.append({"law":name,"per_stage_event_probability":"1/2",
                         "any_event_probability":str(hit)})
    return {"history_distributions":count,"conditional_hazard_qualified":qualified,
            "additive_increment_qualified":additive_qualified,
            "equal_marginal_examples":examples,"mismatches":0}


def public_conditioning_audit():
    # Abstract quantifier control: a public context and four fixed tests.
    # Average fixed-test risk is not a bound on context-conditioned risk.
    n=4
    rows=tuple(tuple(int(s==j) for j in range(n)) for s in range(n))
    fixed=[Fraction(sum(row[j] for row in rows),n) for j in range(n)]
    conditioned=Fraction(sum(max(row) for row in rows),n)
    assert max(fixed)==Fraction(1,n)
    assert conditioned==1
    return {"contexts":n,"fixed_test_max_average":str(max(fixed)),
            "mean_contextwise_max":str(conditioned),
            "interpretation":"different quantifier order; no real protocol or attack model"}


def report():
    return {"schema":"jb-klvm10-observation-risk-v1",
            "scope":"abstract finite probability and conditional risk",
            "distribution_audit":distribution_audit(),
            "conditional_audit":conditional_audit(),
            "public_conditioning":public_conditioning_audit(),
            "actual_script_correspondence_mechanized":False,
            "actual_cryptographic_distribution_established":False,
            "computational_security_proved":False,
            "stock_consensus_candidate_established":False}


if __name__=="__main__":
    print(json.dumps(report(),indent=2))
