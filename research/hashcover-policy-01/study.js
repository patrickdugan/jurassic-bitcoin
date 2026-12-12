// Hashcover compatibility study; synthetic lengths and abstract compromise/availability only.
// Reproduce: node study.js > replay.json
"use strict";
function run() {
  let tests = 0;
  const check=(x,m)=>{if(!x) throw Error(m); tests++};
  const atoms=["E","As","Al","Bs","Bl","Cs","Cl","Rs","Rl","Ss","Sl"];
  const OR=(...v)=>v.some(Boolean), AND=(...v)=>v.every(Boolean);
  const pq=(x,k)=>OR(x[k+"s"],x[k+"l"]);
  const two=(x)=>[pq(x,"A"),pq(x,"B"),pq(x,"C")].filter(Boolean).length>=2;
  const policies={
    ecc_or_pq:x=>OR(x.E,pq(x,"A")),
    hybrid:x=>AND(x.E,pq(x,"A")),
    hybrid_cold:x=>OR(AND(x.E,pq(x,"A")),x.Rl),
    dual_hybrid_cold:x=>OR(AND(x.E,pq(x,"A"),pq(x,"B")),x.Rl),
    dual_pq_cold:x=>OR(AND(pq(x,"A"),pq(x,"B")),x.Rl),
    threshold_hybrid_dual_cold:x=>OR(AND(x.E,two(x)),AND(x.Rl,x.Sl)),
    threshold_pq_dual_cold:x=>OR(two(x),AND(x.Rl,x.Sl)),
    guarded_cold:x=>x.Rl
  };
  const bits=m=>Object.fromEntries(atoms.map((a,i)=>[a,!!(m&(1<<i))]));
  const mask=names=>names.reduce((m,a)=>m|(1<<atoms.indexOf(a)),0);
  const names=m=>atoms.filter((a,i)=>m&(1<<i));
  const all=(1<<atoms.length)-1;
  const situations={
    ecc_break:["E"], one_hot_state:["As"], ecc_and_one_hot_state:["E","As"],
    ecc_and_two_hot_states:["E","As","Bs"], ecc_and_all_hot_states:["E","As","Bs","Cs"],
    one_hot_full_key:["As","Al"], ecc_and_one_hot_full_key:["E","As","Al"],
    cold_state_only:["Rs"], one_cold_full_key:["Rs","Rl"], two_cold_stateless:["Rl","Sl"]
  };
  const losses={
    ecc_unavailable:["E"], one_hot_key_unavailable:["As","Al"],
    all_hot_keys_unavailable:["As","Al","Bs","Bl","Cs","Cl"],
    all_hot_state_uncertain:["As","Bs","Cs"],
    hot_and_one_cold_key_unavailable:["As","Al","Bs","Bl","Cs","Cl","Rs","Rl"],
    ecc_and_one_hot_key_unavailable:["E","As","Al"]
  };
  const security={};
  for(const [id,p] of Object.entries(policies)){
    const truth=Array.from({length:all+1},(_,i)=>!!p(bits(i)));
    const cuts=[];
    for(let m=0;m<=all;m++){
      if(truth[m] && atoms.every((_,i)=>!(m&(1<<i))||!truth[m^(1<<i)])) cuts.push(names(m));
      for(let i=0;i<atoms.length;i++) if(!(m&(1<<i))) check(!truth[m]||truth[m|(1<<i)],id+" monotonic");
    }
    security[id]={minimal_forgery_sets:cuts,unsafe:Object.fromEntries(Object.entries(situations).map(([k,v])=>[k,truth[mask(v)]])),can_spend_after_loss:Object.fromEntries(Object.entries(losses).map(([k,v])=>[k,truth[all^mask(v)]]))};
  }
  check(security.ecc_or_pq.unsafe.ecc_break,"OR bypass");
  check(!security.hybrid_cold.unsafe.ecc_break,"hybrid");
  check(security.hybrid_cold.unsafe.ecc_and_one_hot_state,"single hybrid compound failure");
  check(!security.dual_hybrid_cold.unsafe.ecc_and_one_hot_state,"dual hot");
  check(security.dual_hybrid_cold.unsafe.ecc_and_two_hot_states,"common mode");
  check(!security.threshold_hybrid_dual_cold.unsafe.one_cold_full_key,"dual cold");
  check(!security.guarded_cold.unsafe.cold_state_only,"length guard");
  check(security.threshold_hybrid_dual_cold.can_spend_after_loss.one_hot_key_unavailable,"threshold availability");
  check(!security.threshold_pq_dual_cold.can_spend_after_loss.hot_and_one_cold_key_unavailable,"cold loss boundary");
  // Hashcover draft 1ad271a: 0xd2 CHECKSHRINCS, 0xd3 VERIFY, 0xd4 ADD.
  const push=(n)=>[n,...Array(n).fill(0x11)];
  const E=[...push(32),0xad], A=push(48);
  const sigcheck=[...A,0xd2], verify=[...A,0xd3], add=[...A,0xd4];
  const guard=[0x82,0x02,0x91,0x16,0x88]; // SIZE, push 5777 (ScriptNum LE), EQUALVERIFY.
  const threshold=[...sigcheck,...add,...add,0x52,0x9c];
  const scripts={
    single:sigcheck,
    ecc_only:[...push(32),0xac],
    hybrid:[...E,...sigcheck],
    dual_hybrid:[...E,...verify,...sigcheck],
    dual_pq:[...verify,...sigcheck],
    threshold_hybrid:[...E,...threshold],
    threshold_pq:threshold,
    cold:[...guard,...sigcheck],
    dual_cold:[...guard,...verify,...guard,...sigcheck]
  };
  const cs=n=>n<253?[n]:n<=65535?[253,n&255,n>>8]:[254,n&255,(n>>>8)&255,(n>>>16)&255,(n>>>24)&255];
  const serialize=(parts)=>[...cs(parts.length),...parts.flatMap(p=>[...cs(p.length),...p])];
  const stateful=d=>1+16+Math.ceil(Math.min(d,64)/8)+2+512+16*d;
  const statefulMax=stateful(255);
  check(stateful(1)===548&&stateful(4)===596&&stateful(6)===628&&statefulMax===4619,"BIP lengths");
  check(guard[2]+256*guard[3]===5777,"length encoding");
  check(Array.from({length:255},(_,i)=>stateful(i+1)).every(n=>n+1<5777),"no stateful length aliases");
  // Guard assumes SIGHASH_DEFAULT; a length match never substitutes for signature verification.
  const coldGate=(length,valid)=>length===5777&&valid;
  for(const length of [0,64,388,548,596,628,4619,4620,5776,5777,5778,6000]) for(const valid of [false,true])check(coldGate(length,valid)===(length===5777&&valid),"cold length guard");
  // 94 stripped bytes: version, one input (41 B), one P2MR output (43 B), locktime, counts.
  const stripped=94;
  const witness=(script,sizes,depth)=>{
    const stack=sizes.map(n=>Array(n).fill(0));
    const ctrl=[0xc1,...Array(32*depth).fill(0)];
    const w=serialize([...stack,script,ctrl]).length;
    const weight=4*stripped+2+w;
    const validation_charge=sizes.reduce((s,n)=>s+(n===0?0:n===64?50:n===5777?750:75),0);
    check(validation_charge<=50+w,"validation budget");
    return {script_bytes:script.length,depth,signature_sizes:sizes,witness_bytes:w,weight,vbytes:Math.ceil(weight/4),validation_charge,validation_budget:50+w};
  };
  const rows={};
  for(const d of [1,2,3,4,6]){
    const n=stateful(d);
    rows[d]={
      single:witness(scripts.single,[n],0),
      hybrid:witness(scripts.hybrid,[n,64],0),
      hybrid_with_cold:witness(scripts.hybrid,[n,64],1),
      dual_hybrid_with_cold:witness(scripts.dual_hybrid,[n,n,64],1),
      dual_pq_with_cold:witness(scripts.dual_pq,[n,n],1),
      threshold_hybrid_dual_cold:witness(scripts.threshold_hybrid,[n,0,n,64],1),
      threshold_pq_dual_cold:witness(scripts.threshold_pq,[n,0,n],1)
    };
  }
  const cold={single:witness(scripts.cold,[5777],1),dual:witness(scripts.dual_cold,[5777,5777],1),unguarded_single_leaf:witness(scripts.single,[5777],0)};
  check(witness(scripts.ecc_only,[64],0).witness_bytes===103,"BIP360 control");
  check(rows[1].single.witness_bytes===605,"single witness");
  check(rows[4].threshold_hybrid_dual_cold.script_bytes===186,"threshold script");
  check(cold.dual.script_bytes===110,"dual guard");
  return {status:"ABSTRACT_MODEL_AND_SERIALIZATION_ONLY",assumptions:"Independent ideal capability bits; common hash-function failure, actual cryptography, actual consensus and signer hardware excluded. All payloads are synthetic, not valid Bitcoin signatures or keys.",atoms,states_per_policy:all+1,policies:security,rows,cold,tests};
}
if(typeof module!=="undefined"&&typeof require!=="undefined"&&require.main===module) console.log(JSON.stringify(run(),null,2));
