// PQSB-06H: ideal-finality deterministic registry model, synthetic identifiers only.
function assert(ok,msg){if(!ok)throw Error(msg);}

function initial(){return {pools:new Map(), scopes:new Map(), owners:new Map()};}

function canon(s){const sorted=m=>[...m].sort(([a],[b])=>a<b?-1:a>b?1:0);return JSON.stringify([sorted(s.pools),sorted(s.scopes),sorted(s.owners)]);}

function hex(s,n){return typeof s==="string"&&s.length===n&&/^[0-9a-f]+$/.test(s);}

function poolKey(scope,cs){return JSON.stringify([scope,cs]);}

function apply(s,c){
 if(!Array.isArray(c))return "invalid";
 const [op,p,x]=c;
 if(op==="register"){
  if(c.length!==3||typeof p!=="string"||!p.length||p.length>512||!Array.isArray(x)||!x.length||x.length>1000||!x.every(v=>hex(v,40))||new Set(x).size!==x.length)return "invalid";
  const id=poolKey(p,x);
  if(s.scopes.has(p))return s.scopes.get(p)===id?"registered-replay":"scope-conflict";
  if(x.some(v=>s.owners.has(v)))return "commitment-conflict";
  s.scopes.set(p,id);for(const v of x)s.owners.set(v,id);s.pools.set(id,[null,false]);return "registered";
 }
 if(!["reserve","observe","chain"].includes(op)||c.length!==3||typeof p!=="string")return "invalid";
 if(op==="chain"?!["confirmed","reorg","aborted"].includes(x):!hex(x,64))return "invalid";
 if(!s.pools.has(p))return "unknown-pool";
 const [d,bad]=s.pools.get(p);
 if(op==="chain")return "chain-recorded";
 if(op==="observe"){
  if(bad||d!==x){s.pools.set(p,[d,true]);return "quarantined";}
  return "matched";
 }
 if(bad)return "quarantined";
 if(d===x)return "reserved-replay";
 if(d!==null)return "digest-conflict";
 s.pools.set(p,[x,false]);return "reserved";
}

function copy(s){return {pools:new Map([...s.pools].map(([k,v])=>[k,[...v]])),scopes:new Map(s.scopes),owners:new Map(s.owners)};}

function execute(s,cmds){const next=copy(s);const receipts=cmds.map(c=>apply(next,c));return {next,receipts};}

function oracle(context){
 // Ideal ordered finality: exactly one append-only log, authenticated by object identity.
 // Deliberate invalid-finality injection is available only for negative tests.
 const domain=JSON.stringify(context);const issued=new WeakSet(),log=[];let state=initial();let online=true,withheld=new Set();
 function append(cmds,corrupt=null){
  assert(Array.isArray(cmds)&&cmds.length>0&&cmds.length<=256,"batch bounds");
  const commands=JSON.parse(JSON.stringify(cmds)),height=log.length+1;
  const {next,receipts}=execute(state,commands);
  const body=JSON.stringify({domain,height,parent:height-1,commands,pre:canon(state),post:corrupt==="post"?"wrong":canon(next),receipts:corrupt==="receipt"?receipts.map(()=>"reserved"):receipts});
  const token=Object.freeze({body});issued.add(token);log.push(token);state=next;return token;
 }
 function requireOnline(){if(!online)throw Error("finality unavailable");}
 return {domain,append,preview:commands=>Object.freeze({body:JSON.stringify({domain,commands})}),
  verify:t=>issued.has(t),head:()=>{requireOnline();return log.length;},
  block:h=>{requireOnline();if(withheld.has(h)||!log[h-1])throw Error("finalized data unavailable");return log[h-1];},
  setOnline:v=>online=v,withhold:h=>withheld.add(h),restore:h=>withheld.delete(h)};
}

function replica(provider){
 let state=initial(),height=0,frozen=false,last=null;
 function ingest(token){
  if(frozen)throw Error("frozen");
  if(!provider.verify(token))throw Error("unverified finality");
  const b=JSON.parse(token.body);
  try{
   assert(b.domain===provider.domain,"domain");assert(b.height===height+1&&b.parent===height,"non-contiguous");
   assert(b.pre===canon(state),"pre-state");const {next,receipts}=execute(state,b.commands);
   assert(b.post===canon(next),"post-state");assert(JSON.stringify(b.receipts)===JSON.stringify(receipts),"receipt");
   state=next;height=b.height;last=token;
  }catch(e){frozen=true;throw e;}
 }
 function sync(){
  if(frozen)throw Error("frozen");
  const target=provider.head();if(target<height){frozen=true;throw Error("authority rollback");}
  if(height&&provider.block(height)!==last){frozen=true;throw Error("finality fork");}
  while(height<target)ingest(provider.block(height+1));
  return height;
 }
 function permit(p,d){
  // Fresh linearizable head is an oracle assumption; no atomicity with external egress.
  sync();const v=state.pools.get(p);return !!v&&v[0]===d&&!v[1]&&hex(d,64);
 }
 return {ingest,sync,permit,state:()=>canon(state),height:()=>height,frozen:()=>frozen};
}

function run(){
 const A="a".repeat(64),B="b".repeat(64),C="c".repeat(64),c1="1".repeat(40),c2="2".repeat(40),c3="3".repeat(40),c4="4".repeat(40);
 const ra=["register","A",[c1,c2]],rb=["register","B",[c2,c3]],rd=["register","D",[c3,c4]];
 const pa=poolKey(ra[1],ra[2]),pb=poolKey(rb[1],rb[2]),pd=poolKey(rd[1],rd[2]);
 const ctx=["regtest","pqsb06h","epoch1"],cases={};let seq=0;
 function test(n,fn){fn();cases[n]="PASS";}
 function denied(fn){let thrown=false;try{fn();}catch{thrown=true;}assert(thrown,"expected refusal");}
 function setup(){const o=oracle(ctx);o.append([ra]);return {o,r:replica(o)};}
 test("provisional_never_authorizes",()=>{let {o,r}=setup();let p=o.preview([["reserve",pa,A]]);denied(()=>r.ingest(p));assert(!r.permit(pa,A),"preview authorized");});
 test("ordered_same_pool_race",()=>{let {o,r}=setup();let t=o.append([["reserve",pa,A],["reserve",pa,B]]);assert(JSON.parse(t.body).receipts.join()==="reserved,digest-conflict","race");assert(r.permit(pa,A)&&!r.permit(pa,B),"gate");});
 test("reverse_order",()=>{let {o,r}=setup();o.append([["reserve",pa,B],["reserve",pa,A]]);assert(r.permit(pa,B)&&!r.permit(pa,A),"reverse");});
 test("atomic_overlap_registration",()=>{let o=oracle(ctx),r=replica(o);let t=o.append([ra,rb,rd]);assert(JSON.parse(t.body).receipts.join()==="registered,commitment-conflict,registered","atomic");o.append([["reserve",pa,A],["reserve",pb,B],["reserve",pd,C]]);assert(r.permit(pa,A)&&!r.permit(pb,B)&&r.permit(pd,C),"pools");});
 test("duplicate_scope",()=>{let {o,r}=setup();let t=o.append([["register","A",[c3]],["register","A",[c2,c1]],ra]);assert(JSON.parse(t.body).receipts.join()==="scope-conflict,scope-conflict,registered-replay","scope");r.sync();});
 test("unknown_pool",()=>{let o=oracle(ctx),r=replica(o);o.append([["reserve",pa,A]]);assert(!r.permit(pa,A),"unregistered");});
 test("exact_replay",()=>{let {o,r}=setup();let t=o.append([["reserve",pa,A],["reserve",pa,A]]);assert(JSON.parse(t.body).receipts.join()==="reserved,reserved-replay"&&r.permit(pa,A),"replay");});
 test("reorg_no_unlock",()=>{let {o,r}=setup();o.append([["reserve",pa,A],["chain",pa,"confirmed"],["chain",pa,"reorg"],["chain",pa,"aborted"],["reserve",pa,B]]);assert(r.permit(pa,A)&&!r.permit(pa,B),"reorg");});
 test("withheld_data_fails_closed",()=>{let {o,r}=setup();o.append([["reserve",pa,A]]);o.withhold(2);denied(()=>r.permit(pa,A));o.restore(2);assert(r.permit(pa,A),"recovered");});
 test("offline_even_after_permit",()=>{let {o,r}=setup();o.append([["reserve",pa,A]]);assert(r.permit(pa,A),"first");o.setOnline(false);denied(()=>r.permit(pa,A));o.setOnline(true);assert(r.permit(pa,A),"retry");});
 test("rollback_local_catchup",()=>{let {o,r}=setup();r.sync();o.append([["reserve",pa,A]]);assert(r.permit(pa,A),"initial");let stale=replica(o);assert(!stale.permit(pa,B)&&stale.permit(pa,A),"catchup");assert(stale.height()===2&&stale.state()===r.state(),"state");});
 test("global_quarantine_on_fresh_read",()=>{let {o,r}=setup();o.append([["reserve",pa,A]]);assert(r.permit(pa,A),"grant");o.append([["observe",pa,B]]);assert(!r.permit(pa,A)&&!r.permit(pa,B),"quarantine");});
 test("unreserved_observation",()=>{let {o,r}=setup();o.append([["observe",pa,A],["reserve",pa,A]]);assert(!r.permit(pa,A),"quarantine");});
 test("matching_observation",()=>{let {o,r}=setup();o.append([["reserve",pa,A],["observe",pa,A]]);assert(r.permit(pa,A),"same");});
 test("unissued_finality",()=>{let {o,r}=setup();let t=o.append([["reserve",pa,A]]);denied(()=>r.ingest({...t}));assert(r.permit(pa,A),"authentic recovery");});
 test("gap_frozen",()=>{let {o,r}=setup();let t=o.append([["reserve",pa,A]]);denied(()=>r.ingest(t));assert(r.frozen(),"freeze");denied(()=>r.permit(pa,A));});
 test("bad_finalized_post_state",()=>{let {o,r}=setup();o.append([["reserve",pa,A]],"post");denied(()=>r.permit(pa,A));assert(r.frozen(),"freeze");});
 test("bad_finalized_receipt",()=>{let {o,r}=setup();o.append([["reserve",pa,A],["reserve",pa,B]],"receipt");denied(()=>r.permit(pa,A));assert(r.frozen(),"freeze");});
 test("wrong_epoch_token",()=>{let {o,r}=setup();let other=oracle(["regtest","pqsb06h","epoch2"]);let t=other.append([ra]);denied(()=>r.ingest(t));assert(!r.permit(pa,A),"old context");});
 test("independent_registry_negative_control",()=>{let {o,r}=setup();let other=oracle(ctx);other.append([ra,["reserve",pa,B]]);o.append([["reserve",pa,A]]);assert(r.permit(pa,A)&&replica(other).permit(pa,B),"independent finality histories permit conflicts");});
 test("invalid_registration_atomic",()=>{let o=oracle(ctx),r=replica(o);let t=o.append([["register","bad",[c1,c1]],ra]);assert(JSON.parse(t.body).receipts.join()==="invalid,registered","no partial");r.sync();});
 test("deterministic_batch_partition",()=>{let a=oracle(ctx),b=oracle(ctx),cmd=[ra,rb,rd,["reserve",pa,A],["reserve",pa,B],["chain",pa,"reorg"],["observe",pa,B]];a.append(cmd);for(const x of cmd)b.append([x]);let x=replica(a),y=replica(b);x.sync();y.sync();assert(x.state()===y.state(),"determinism");});
 const cmds=[ra,rb,["reserve",pa,A],["reserve",pa,B],["reserve",pb,C],["observe",pa,B],["chain",pa,"reorg"]];
 let permutations=0,transitions=0,releaseViolations=0,overlapViolations=0,determinismFailures=0;
 function walk(prefix,left){
  if(left.length){for(let i=0;i<left.length;i++)walk([...prefix,left[i]],left.filter((_,j)=>j!==i));return;}
  permutations++;let s=initial(),historical=new Map(),ever=new Set();
  for(const c of prefix){const before=canon(s);let {next,receipts}=execute(s,[c]);const again=execute(s,[c]);if(canon(next)!==canon(again.next)||JSON.stringify(receipts)!==JSON.stringify(again.receipts))determinismFailures++;
   s=next;transitions++;
   for(const [p,[d,bad]] of s.pools){if(d!==null&&!bad){if(historical.has(p)&&historical.get(p)!==d)releaseViolations++;historical.set(p,d);}if(ever.has(p)&&!bad)releaseViolations++;if(bad)ever.add(p);}
   if(s.pools.has(pa)&&s.pools.has(pb))overlapViolations++;
  }
  // Exact state reconstruction from the finalized command order.
  const all=execute(initial(),prefix);if(canon(all.next)!==canon(s))determinismFailures++;
 }
 walk([],cmds);
 assert(!releaseViolations&&!overlapViolations&&!determinismFailures,"exhaustive invariants");
 return {scenarioTests:Object.keys(cases).length,cases,permutations,transitions,releaseViolations,overlapViolations,determinismFailures};
}
console.log(JSON.stringify(run(),null,2));
