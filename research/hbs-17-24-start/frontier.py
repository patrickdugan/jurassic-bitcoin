"""HBS17: exact chain capacity and conditional parameter screen, stateful only.

The ROM/QROM expressions are the HBS12 paper's analytical model, not a proof
for this module or a security qualification. No stateless fallback included.
"""
import json
from decimal import Decimal as D, localcontext
from functools import lru_cache
from math import comb
from pathlib import Path

U, Q = 2**32, 2**40
MAX_V = 6000


def caps(n, t):
    a, r = divmod(t, n)
    return (a,)*(n-r)+(a+1,)*r


@lru_cache(maxsize=4096)
def count(n, t, v):
    a, k = divmod(t, n)
    m = min(v, t-v)
    return sum((-1)**(i+j)*comb(n-k,i)*comb(k,j)*comb(m-i*(a+1)-j*(a+2)+n-1,n-1)
               for i in range(min(n-k,m//(a+1))+1)
               for j in range(min(k,(m-i*(a+1))//(a+2))+1))


def minimum(n, bits):
    target = 1 << bits
    lo, hi = 0, 2*MAX_V+1
    if count(n,hi,hi//2)<target:
        return None
    while hi-lo>1:
        mid=(hi+lo)//2
        if count(n,mid,mid//2)>=target:
            hi=mid
        else:
            lo=mid
    assert count(n,hi,hi//2)>=target>count(n,hi-1,(hi-1)//2)
    return hi


def wire(b,n,h):
    return 1+b+(h+7)//8+b*(n+h)


def model(b, seed, cap):
    """Recompute HBS12 stateful-only, strict-multiplicity MW figures.

    n_B=n_R=n_sk=b, label=8b, md=32, U=2^32, Q_tot=2^40.
    The chosen SHA256 overlap term is taken from HBS12; this is numerical
    screening under that model, with no transfer to new hash domains.
    """
    with localcontext() as ctx:
        ctx.prec=110
        inv=D(2)**(-8*b)
        md=D(2)**-256
        overlap=min(64,2*b+seed)-max(b,seed)
        if overlap<32:
            raise ValueError('outside parent overlap assumptions')
        kg=D(U*(U-1))/2*D(2)**(-8*seed)+D(5*U)*D(2)**(-8*overlap)
        cl=kg+D(Q)*inv*md+D(3)*inv+2*(D(cap+4)*inv+md)
        g=(D(40)*inv+D(8)*md).sqrt()
        a=g+2*inv.sqrt()+2*(cap-1)*inv.sqrt()
        beta=2*(D(Q)*inv).sqrt()
        # Stable positive root of a*u^2+beta*u+g=sqrt(1-kg).
        rhs=(1-kg).sqrt()-g
        u=2*rhs/(beta+(beta*beta+4*a*rhs).sqrt())
        q1=u*u
        f1=kg+(a+beta+g)**2
        bits=min(-f1.ln()/D(2).ln(),q1.ln()/D(2).ln())
        # Evaluate threshold at exact powers, without rounding displayed bits.
        q=D(2)**96
        meets=(f1<=1/q and kg+(a*q+beta*q.sqrt()+g)**2<=1)
        return dict(cl_mod_strict=round(float(-cl.ln()/D(2).ln()),4),
                    qrom_mod_strict=round(float(bits),4),meets96=meets)


def row(b,n):
    t=minimum(n,8*b)
    if t is None:
        return None
    v=t//2
    seed=24 if b==20 else 32
    cs=caps(n,t)
    return dict(node_bytes=b,seed_bytes=seed,label_bits=8*b,chains=n,
                sign=t-v,verify=v,max_cap=max(cs),capacity=str(count(n,t,v)),
                prior_capacity=str(count(n,t-1,(t-1)//2)),
                wire_h4=wire(b,n,4),wire_h6=wire(b,n,6),wire_h10=wire(b,n,10),
                **model(b,seed,max(cs)))


def run():
    rows=[r for b in (20,*range(24,33)) for n in range(16,49) if (r:=row(b,n))]
    # Compare exact known parameter controls from HBS12.
    by={(r['node_bytes'],r['chains']):r for r in rows}
    for k,s,v,w in [((20,20),3638,3638,502),((20,24),1564,1563,582),
                      ((32,32),5111,5111,1186),((32,40),1948,1948,1442)]:
        r=by[k]; assert (r['sign'],r['verify'],r['wire_h4'])==(s,v,w)
    eligible=[r for r in rows if r['meets96']]
    pareto=[r for r in eligible if not any(
        x['wire_h10']<=r['wire_h10'] and x['verify']<=r['verify'] and
        (x['wire_h10']<r['wire_h10'] or x['verify']<r['verify']) for x in eligible)]
    return dict(status='PASS',model='HBS12 strict modular stateful-only; conditional arithmetic',
                exposure={'users':U,'total_signatures':Q,'max_per_user':1024},
                verify_budget=MAX_V,grid_cases=330,feasible=len(rows),eligible=len(eligible),
                pareto=sorted(pareto,key=lambda r:(r['wire_h10'],r['verify'])),rows=rows)


if __name__=='__main__':
    print(json.dumps(run(),sort_keys=True,indent=2))
