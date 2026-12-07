"""PQSB-06D: exact selection-prefix counts and conditional probability arithmetic."""
from fractions import Fraction as F
from functools import lru_cache
from itertools import permutations
from math import perm, prod, log2
from random import Random
from statistics import median
import json, time
N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
LEVELS={64:(79,9,4,[58]+[59]*8),72:(79,9,4,[57]+[59]*8),80:(79,9,4,[56]+[59]*8),87:(88,8,6,[55]+[59]*7),88:(79,9,4,[55]+[59]*8),95:(88,8,6,[55,58]+[59]*6)}

def witness(n,k,order):
    pool=list(range(n)); tags=[]
    for i,g in enumerate(order):
        if g not in pool:return None
        d=pool.index(g);pool.pop(d)
        if i<k:
            if d+i>=len(pool):return None
            tags.append(pool.pop(d+i))
    return frozenset(order),frozenset(tags)

def prefixes(n,h,k,opens,tags):
    opens=frozenset(opens);tags=frozenset(tags)|opens
    @lru_cache(None)
    def go(i,gone):
        if i==k:
            m=len(opens-gone)
            return tuple(perm(m,j) for j in range(h-k+1)) if m>=h-k else (0,)*(h-k+1)
        totals=[0]*(h-i+1)
        for g in opens-gone:
            at,skip=g+1,i
            while at<n and (at in gone or skip):
                if at not in gone:skip-=1
                at+=1
            if at<n and at in tags-gone:
                child=go(i+1,gone|{g,at})
                for j,v in enumerate(child,1):totals[j]+=v
        totals[0]=int(totals[-1]>0)
        return tuple(totals)
    return go(0,frozenset())

def brute(n,h,k,opens,tags):
    ok=[]
    for order in permutations(opens,h):
        w=witness(n,k,order)
        if w is not None and w[1]<=tags|opens:ok.append(order)
    return tuple(len({o[:i] for o in ok}) for i in range(h+1))

def count_len(l,limit=N-1):
    lo=1 if l==1 else 1<<(8*l-9)
    hi=min((1<<(8*l-1))-1,limit)
    return max(0,hi-lo+1)
def ordinary(d):return F(4*((1<<(8*(d-28)-1))-1),N)

@lru_cache(None)
def delta(d):
    c=d-7-33; lc=(1<<(8*c-1))-1 if c>=1 else 0
    kd=jd=0
    for lx in range(1,34):
        for lt in range(1,34):
            if lx+lt<=d-7:
                kd+=count_len(lx)*count_len(lt)
                jd+=count_len(lx,P-N-1)*count_len(lt)
    return F(4*lc,N)+F(256*(16*kd+48*jd),N*N)

def bound(ds,pref):
    p=[ordinary(d) for d in ds]
    main=pref[-1]*prod(p)
    exc=sum((pref[i]*prod(p[:i-1])*delta(ds[i-1]) for i in range(1,len(ds)+1)),F(0))
    return main,exc

def bits(x):return -log2(x) if x else None

def run():
    t=time.perf_counter();rng=Random(20261207)
    w=[w for o in permutations(range(8),3) if (w:=witness(8,2,o)) is not None]
    checked=0
    for a,b in w:
        p=prefixes(8,3,2,a,b);assert p==brute(8,3,2,a,b);checked+=1
        for c,d in w:
            q=prefixes(8,3,2,a|c,b|d)
            assert q==brute(8,3,2,a|c,b|d) and all(x<=y for x,y in zip(p,q));checked+=1
    results={'toy_prefix_vector_checks':checked,'delta_bits':{str(d):bits(delta(d)) for d in range(55,60)},'profiles':{}}
    samples={}
    for n,h,k in [(79,9,4),(88,8,6)]:
        cutoff=perm(h-k,h-k);rows=[]
        for _ in range(32):
            o,tags=frozenset(),frozenset();states=[]
            for step in range(2):
                while True:
                    w=witness(n,k,rng.sample(range(n),h))
                    if w and prefixes(n,h,k,*w)[-1]==cutoff:break
                o|=w[0];tags|=w[1];q=prefixes(n,h,k,o,tags)
                assert all(q[i]<=perm(len(o),i) for i in range(h+1))
                states.append((len(o),q))
            rows.append(states)
        samples[n,h,k]=rows
    for level,(n,h,k,ds) in LEVELS.items():
        cutoff=perm(h-k,h-k)
        orig_main=cutoff*prod(ordinary(d) for d in ds)
        orig_exc=bound(ds,[perm(h,i) for i in range(h+1)])[1]
        def row(m,q):
            main,exc=bound(ds,q)
            loose_exc=bound(ds,[perm(m,i) for i in range(h+1)])[1]
            assert exc<=loose_exc
            return {'openings':m,'prefixes':q,'bits':bits(main+exc),'loose_bits':bits(main+loose_exc),'main_bits':bits(main),'exception_bits':bits(exc),'exception_fraction':float(exc/(main+exc))}
        a=[row(*s[0]) for s in samples[n,h,k]];b=[row(*s[1]) for s in samples[n,h,k]]
        assert all(x['bits']>=bits(orig_main+orig_exc)-1e-10 for x in a)
        def summarize(rows):
            return {key:[min(v),median(v),max(v)] for key in ['bits','loose_bits','main_bits','exception_bits','exception_fraction'] if (v:=[x[key] for x in rows])}
        results['profiles'][str(level)]={'upstream_bits':bits(orig_main+orig_exc),'one':summarize(a),'two':summarize(b),'rows':list(zip(a,b))}
    results['wall_seconds']=time.perf_counter()-t
    return results
if __name__=='__main__':print(json.dumps(run(),indent=2))
