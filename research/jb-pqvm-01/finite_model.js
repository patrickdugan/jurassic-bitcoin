"use strict";
// Illustrative countermodel, not a PQSB implementation.
function finiteModel() {
  const eq=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
  const domain=[];
  for(let p=0;p<4;p++) for(let f=0;f<4;f++) for(let n=0;n<4;n++) domain.push({p,f,n});
  const challenge=t=>[(t.p+t.n)%4,(t.f+2*t.n)%4];
  const policy=t=>t.p===0&&t.f===0;
  const ownerSign=t=>challenge(t);
  const verify=(t,w)=>eq(challenge(t),w);
  const honest={p:0,f:0,n:0}, opening=ownerSign(honest);
  const fixed=domain.filter(t=>verify(t,opening));
  const bad=domain.filter(t=>!policy(t));
  const marginal=[0,1].map(i=>domain.filter(t=>challenge(t)[i]===opening[i]).length);
  const gated=domain.filter(t=>policy(t)&&verify(t,ownerSign(t)));
  const checks=[
    ["honest_accepted",verify(honest,opening)],
    ["fresh_openings_accept_all_invalid_statements",bad.every(t=>verify(t,ownerSign(t)))],
    ["fixed_openings_bind_more_than_marginals",fixed.length===4&&marginal.every(x=>x===16)],
    ["fixed_openings_do_not_create_policy_authorization",fixed.some(t=>!policy(t))],
    ["independent_policy_gate_rejects_every_invalid_statement",gated.every(policy)&&gated.length===4],
  ];
  if(checks.some(x=>!x[1])) throw Error("finite model failed");
  return {schema:"jb-pqvm-01-idealized-countermodel-v1",scope:"Deterministic finite abstraction only; no cryptographic, Script, Core, or quantum implementation tested.",transactions:domain.length,invalid_statements:bad.length,invalid_accepted_with_owner_fresh_openings:bad.filter(t=>verify(t,ownerSign(t))).length,fixed_disclosure_accepted:fixed.length,fixed_disclosure_invalid:fixed.filter(t=>!policy(t)).length,marginal_accepted:marginal,ideal_policy_gate_accepted:gated.length,checks:Object.fromEntries(checks)};
}
console.log(JSON.stringify(finiteModel(), null, 2));
