"""Synthetic, stateful-only direct-rank signature experiment.

New research encoding, NOT wire compatible with SHRINCS and NOT covered by
HBS12's security reduction. Public deterministic fixture seeds only. No wallet,
network, production key import, stateless branch, or rollback assurance.
"""
import hashlib
import hmac
import json
from functools import lru_cache
from frontier import caps, minimum, count, wire


def H(domain,*parts):
    return hashlib.sha256(b'HBS17/fixture/v1\0'+domain+b'\0'+b''.join(
        len(p).to_bytes(4,'big')+p for p in parts)).digest()


def num(i):
    return i.to_bytes(4,'big')


@lru_cache(maxsize=12)
def tables(cs,v):
    rows=[None]*(len(cs)+1)
    rows[-1]=(1,)+(0,)*v
    for i in reversed(range(len(cs))):
        window=0; out=[]; prev=rows[i+1]
        for j in range(v+1):
            window+=prev[j]
            if j>cs[i]: window-=prev[j-cs[i]-1]
            out.append(window)
        rows[i]=tuple(out)
    return tuple(rows)


def unrank(cs,v,label):
    tab=tables(cs,v)
    if not 0<=label<tab[0][v]: raise ValueError('label range')
    rem=v; word=[]
    for i,c in enumerate(cs):
        for x in range(min(c,rem)+1):
            k=tab[i+1][rem-x]
            if label<k:
                word.append(x); rem-=x; break
            label-=k
        else: raise AssertionError('rank table incomplete')
    assert rem==label==0
    return tuple(word)


def rank(cs,v,word):
    tab=tables(cs,v); rem=v; label=0
    assert len(cs)==len(word)
    for i,x in enumerate(word):
        assert 0<=x<=min(cs[i],rem)
        label+=sum(tab[i+1][rem-y] for y in range(x))
        rem-=x
    assert rem==0
    return label


class Profile:
    def __init__(self,b,n,h):
        assert 1<=h<=6 and 20<=b<=32
        self.b,self.n,self.h=b,n,h
        self.seed_bytes=24 if b==20 else 32
        t=minimum(n,8*b)
        assert t is not None
        self.v=t//2; self.s=t-self.v; self.cs=caps(n,t)
        self.width=(h+7)//8
        manifest=dict(version=1,b=b,n=n,h=h,seed_bytes=self.seed_bytes,
                      caps=self.cs,verify=self.v,hash='SHA256-length-framed')
        self.id=H(b'profile',json.dumps(manifest,sort_keys=True,separators=(',',':')).encode())
        assert tables(self.cs,self.v)[0][self.v]==count(n,t,self.v)>=1<<(8*b)

    def link(self,seed,i,j,k,x):
        return H(b'chain',self.id,seed,num(i),num(j),num(k),x)[:self.b]

    def walk(self,seed,i,j,start,end,x):
        for k in range(start,end): x=self.link(seed,i,j,k,x)
        return x

    def endpoint(self,seed,i,points):
        return H(b'endpoint',self.id,seed,num(i),b''.join(points))[:self.b]

    def parent(self,seed,level,i,a,b):
        return H(b'tree',self.id,seed,num(level),num(i),a,b)[:self.b]

    def digits(self,seed,root,i,r,ctx,msg):
        d=H(b'label',self.id,seed,root,num(i),r,ctx,msg)[:self.b]
        return unrank(self.cs,self.v,int.from_bytes(d,'big'))

    def verify(self,pk,ctx,msg,sig):
        if type(ctx) is not bytes or type(msg) is not bytes: return False
        if type(sig) is not bytes or len(sig)!=wire(self.b,self.n,self.h): return False
        if type(pk) is not bytes or len(pk)!=self.seed_bytes+self.b or sig[0]!=self.h: return False
        seed,root=pk[:self.seed_bytes],pk[self.seed_bytes:]
        off=1+self.b; r=sig[1:off]
        i=int.from_bytes(sig[off:off+self.width],'big'); off+=self.width
        if i>=1<<self.h: return False
        word=self.digits(seed,root,i,r,ctx,msg)
        pts=[]
        for j,c in enumerate(self.cs):
            pts.append(self.walk(seed,i,j,c-word[j],c,sig[off:off+self.b])); off+=self.b
        x=self.endpoint(seed,i,pts)
        for level in range(self.h):
            other=sig[off:off+self.b]; off+=self.b
            x=self.parent(seed,level,i//2,other,x) if i&1 else self.parent(seed,level,i//2,x,other)
            i//=2
        return off==len(sig) and hmac.compare_digest(x,root)


class Fixture:
    """One cooperating fixture signer; immutable profile and one fresh leaf per call."""
    def __init__(self,p,label):
        self.p=p
        master=H(b'PUBLIC-fixture-master',p.id,label)
        self.seed=H(b'PUBLIC-fixture-seed',p.id,label)[:p.seed_bytes]
        self.leaves=[]; endpoints=[]
        for i in range(1<<p.h):
            lk=hmac.digest(master,H(b'leaf-key',p.id,self.seed,num(i)),'sha256')
            starts=tuple(hmac.digest(lk,H(b'chain-start',p.id,self.seed,num(i),num(j)),'sha256')[:p.b] for j in range(p.n))
            rk=hmac.digest(lk,H(b'leaf-randomizer-key',p.id,self.seed,num(i)),'sha256')
            self.leaves.append((starts,rk))
            endpoints.append(p.endpoint(self.seed,i,[p.walk(self.seed,i,j,0,c,x) for j,(c,x) in enumerate(zip(p.cs,starts))]))
        self.levels=[endpoints]
        for level in range(p.h):
            row=self.levels[-1]
            self.levels.append([p.parent(self.seed,level,j//2,row[j],row[j+1]) for j in range(0,len(row),2)])
        self.root=self.levels[-1][0]; self.pk=self.seed+self.root
        self.used=set()

    def sign(self,i,ctx,msg):
        if type(i) is not int or not 0<=i<len(self.leaves) or i in self.used:
            raise ValueError('unavailable fixture leaf')
        self.used.add(i)
        p=self.p; starts,rk=self.leaves[i]
        r=hmac.digest(rk,H(b'randomizer',p.id,self.seed,self.root,num(i),ctx,msg),'sha256')[:p.b]
        word=p.digits(self.seed,self.root,i,r,ctx,msg)
        points=[p.walk(self.seed,i,j,0,c-word[j],x) for j,(c,x) in enumerate(zip(p.cs,starts))]
        path=[row[(i>>level)^1] for level,row in enumerate(self.levels[:-1])]
        sig=bytes([p.h])+r+i.to_bytes(p.width,'big')+b''.join(points+path)
        assert len(sig)==wire(p.b,p.n,p.h)
        return sig


def run():
    rows=[]; public_keys=set(); profiles=set()
    for b,n,h in [(20,20,4),(27,26,4),(26,32,4),(32,32,4),(27,26,6),(26,32,6)]:
        p=Profile(b,n,h); f=Fixture(p,b'public-campaign-A')
        assert f.pk not in public_keys and p.id not in profiles
        public_keys.add(f.pk); profiles.add(p.id)
        # Enumerative capacity establishes coverage for every label. Boundary
        # samples check exact invertibility, not all 2^(8b) possible labels.
        target=1<<(8*b)
        for label in (0,1,target//2,target-2,target-1):
            assert rank(p.cs,p.v,unrank(p.cs,p.v,label))==label
        transcript=hashlib.sha256(); verified=0; rejected=0
        for i in range(1<<h):
            msg=H(b'public-message',p.id,num(i)); ctx=b'public-fixture'
            sig=f.sign(i,ctx,msg)
            assert p.verify(f.pk,ctx,msg,sig); verified+=1
            for c,m,s in [(ctx,msg+b'x',sig),(ctx+b'x',msg,sig),(ctx,msg,sig[:-1]),
                          (ctx,msg,sig[:-1]+bytes([sig[-1]^1])),(ctx,msg,sig+b'\0'),
                          (ctx,msg,bytes([p.h+1])+sig[1:]),
                          (ctx,msg,sig[:1+p.b]+bytes([1<<p.h])+sig[2+p.b:]),
                          (ctx,msg,sig[:1]+bytes([sig[1]^1])+sig[2:]),
                          (None,msg,sig),(ctx,None,sig)]:
                assert not p.verify(f.pk,c,m,s); rejected+=1
            try: f.sign(i,ctx,msg)
            except ValueError: rejected+=1
            else: raise AssertionError('fixture reused leaf')
            transcript.update(H(b'public-transcript',sig))
        rows.append(dict(b=b,n=n,h=h,wire=wire(b,n,h),key_bytes=len(f.pk),
                         sign_links=p.s,verify_links=p.v,verified=verified,rejected=rejected,
                         transcript=transcript.hexdigest()))
    return dict(status='PASS',rows=rows,distinct_public_keys=len(public_keys),scope='New synthetic fixture format; no transferred security reduction or durable signing-state claim.')


if __name__=='__main__':
    print(json.dumps(run(),indent=2,sort_keys=True))
