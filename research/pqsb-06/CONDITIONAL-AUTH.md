# PQSB-06B: conditional authorization, disclosure and symmetry

Status: abstract finite model, exhaustive enumeration executed in a JavaScript runtime. No Bitcoin Script implementation, Lean kernel run, native Core test or cryptographic-size security claim in this tranche.

Baseline: JB-PQVM-04 a63ec2836182142522e5ea1b12ff392534a9e69a; Espresso PQSB d021ad902931f606430276268941856df11f1415, docs/pins.md, p2wsh.md, security.md.

## Research question

Can a public proof outcome restrict the opening set AND bind the authorized destination without a trusted signer? Keep three separate notions: eligibility of opening, transaction binding, and signing-work asymmetry. The ordinary co-signature of Espresso and private opening pool remain part of the original construction.

Audit: JB-PQVM-04 KeylessSymmetry.lean assumes digestUniform, an equality of expected work for all outputs. Its trapdoor theorem also assumes noTrapdoorImpliesEqual. These are conditional implications, not derivations from stock Script. Do not interpret them as universal Bitcoin impossibility results.

A conditional theorem in a random-oracle model: fix public state s, history H, and identical public candidate domains for two destinations. If the verifier applies the same predicate to independent identically distributed digest tuples at both destinations, and its remaining checks and feasible nonce domains have identical distributions, then the success probability and distribution of first-success work are equal. This follows by coupling the digest sequences. If the state changes the predicate, nonce domain, or available witnesses in an output-dependent way, the theorem is inapplicable. A verified state-to-transaction-output relation would also escape the premise; existence under stock consensus is open.

## Toy disclosure enumeration

8 ordered commitment identities, 3 opening slots, pins at slots 0 and 1 with offsets 0 and 1. Removing a selected opening then its pinned neighbor follows the selection-only abstraction of upstream pins. Tags of all disclosed openings are known. Any known opening or exposed tag is reusable in later witness selection, but each commitment identity can be removed only once in a witness. All openings and tags are opaque unique identifiers, not hashes or secrets. No distance gates, actual Bitcoin stack, digest collisions, exceptional signatures or co-signatures are modeled.

Exhaustive result:
- 112 valid ordered witnesses.
- One disclosed witness: 1 to 2 eligible orders.
- Two distinct ordered witness disclosures from the same pool: 2 to 63 eligible orders.
- 12424 of 12432 ordered distinct-witness pairs increased the eligible order count relative to the first disclosure.
- A disjoint state pool is invariant to disclosures of unrelated commitment identities, under the model's identity separation assumption. This is a bookkeeping property, not a hash-security proof.

This is evidence that the one-disclosure combinatorial bound cannot simply be carried over to arbitrary replacement or refund signing. Counts do not directly measure forgery probabilities. In a concrete proof one must recompute the assignment-dependent probability union and separately bound exceptional signatures and preimage attacks.

## Reproduce (Node.js, no dependencies)

```js
function perms(pool,h) {
  if (!h) return [[]];
  return pool.flatMap((x,i)=>perms(pool.filter((_,j)=>j!==i),h-1).map(p=>[x,...p]));
}
const P=[0,1,2,3,4,5,6,7], h=3;
function witness(pool,order) {
  let p=[...pool],tags=[];
  for(let i=0;i<order.length;i++) {
    let k=p.indexOf(order[i]); if(k<0)return null;
    p.splice(k,1);
    if(i<2) {
      let j=k+i; if(j>=p.length)return null;
      tags.push(p.splice(j,1)[0]);
    }
  }
  return tags;
}
const W=perms(P,h).map(o=>({o,t:witness(P,o)})).filter(w=>w.t);
function count(pool,opens,tags) {
  return perms([...opens].filter(x=>pool.includes(x)),h).filter(o=>{
    let t=witness(pool,o);
    return t&&t.every(x=>tags.has(x)||opens.has(x));
  }).length;
}
let min=Infinity,max=0,min2=Infinity,max2=0,growing=0,pairs=0;
for(let a of W) {
  let x=new Set(a.o),t=new Set(a.t),c=count(P,x,t);
  min=Math.min(min,c);max=Math.max(max,c);
  for(let b of W) {
    if(a.o.join()==b.o.join())continue;
    let c2=count(P,new Set([...a.o,...b.o]),new Set([...a.t,...b.t]));
    min2=Math.min(min2,c2);max2=Math.max(max2,c2);
    growing+=c2>c;pairs++;
  }
}
console.log({validWitnessOrders:W.length,singleRange:[min,max],
 twoRange:[min2,max2],growing,pairs});
```

## Registered next arms

A: same pool, state only changes public label. Under the symmetry premises no state-dependent destination authorization follows.
B: disjoint private pools, state selects one pool. Prove cumulative disclosure isolation, with separate tests for repeated disclosure within that pool. Still private authorization.
C: state and destination bound through an independently verified relation. Before proposing native implementation, identify an actual stock-consensus predicate that reads or binds the required transaction fields and validates the public proof. Treat this as an open design obligation.
D: compare to precommitted finite outcome graph with explicit trusted setup assumptions. No claim of arbitrary dynamic outputs.

Gate: establish a real transaction-binding predicate beyond private-pool reuse or show why the candidate falls within the conditional symmetry theorem. For B, require a formal history-dependent upper bound and actual script resources under 201 counted ops, including inactive branches. For C, require native isolated-regtest proof of intended output enforcement and independent security audit. No mainnet funds.

Novelty relative to Espresso is a possible lifecycle/composition theorem or public proof-to-output binding primitive. Simply selecting state-labeled private pools, or replacing the holding output, is an application of existing primitives.
