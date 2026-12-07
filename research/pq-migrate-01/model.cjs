"use strict";
// Dependency-free bounded research model. No signing or consensus implementation.
function migrate(){
  const fail=(ok,msg)=>{if(!ok)throw Error(msg)};
  const arms=[
    {id:"A_espresso_abstract",slots:2,stateless:false,ecc:false},
    {id:"B_shrincs_preferred_stateful",slots:2,stateless:true,ecc:false},
    {id:"C_shrincs_stateless",slots:0,stateless:true,ecc:false},
    {id:"D_p521_with_independent_shrincs",slots:2,stateless:true,ecc:true},
    {id:"control_ecc_only",slots:0,stateless:false,ecc:true},
    {id:"control_stateful_without_fallback",slots:2,stateless:false,ecc:false}
  ];
  // state: ready, disabled, mempool code, settled code, then [remaining,lost,pq-cache,ecc-cache] per party.
  // code 1/2 = PQ low/high fee, 3/4 = ECC low/high fee.
  const key=s=>s.join(",");
  const isECC=c=>c>=3;
  const fee=c=>(c-1)%2;
  function initial(a){return [0,0,0,0,a.slots,0,0,0,a.slots,0,0,0]}
  function edges(a,s){
    const out=[];
    function emit(name,actor,progress,edit){const t=s.slice();edit(t);if(key(t)!==key(s))out.push({name,actor,progress,t})}
    if(!s[0])emit("oracle_or_timeout_ready",-1,true,t=>{t[0]=1});
    if(!s[1])emit("disable_ecc_leaf",-1,false,t=>{t[1]=1;if(isECC(t[2]))t[2]=0});
    if(s[2]){emit("evict",-1,true,t=>{t[2]=0});emit("confirm",-1,true,t=>{t[3]=t[2];t[2]=0})}
    if(s[3])emit("settlement_reorg",-1,false,t=>{t[3]=0;t[2]=0});
    for(let p=0;p<2;p++){
      const i=4+4*p;
      if(!s[i+1])emit("restore_lost_state_and_cache",p,false,t=>{t[i]=0;t[i+1]=1;t[i+2]=0;t[i+3]=0});
      if(s[i]&&!s[i+1])emit("crash_burn_reservation",p,false,t=>{t[i]--});
      if(!s[0]||s[3])continue;
      for(let f=0;f<2;f++){
        const bit=1<<f;
        if(s[i]&&!s[i+1])emit("stateful_sign_"+f,p,true,t=>{t[i]--;t[i+2]|=bit});
        if(a.stateless&&!(s[i+2]&bit))emit("stateless_sign_"+f,p,true,t=>{t[i+2]|=bit});
        if(a.ecc&&!s[1]&&!(s[i+3]&bit))emit("ecc_sign_"+f,p,true,t=>{t[i+3]|=bit});
        for(let e=0;e<2;e++){
          const c=1+f+2*e;
          if(e&&s[1])continue;
          if(!(s[i+2+e]&bit))continue;
          if(s[2]&&fee(s[2])>=f)continue;
          emit("broadcast_"+c,p,true,t=>{t[2]=c});
        }
      }
    }
    return out;
  }
  function check(a){
    const states=[initial(a)],idx=new Map([[key(states[0]),0]]),prev=[null],rev=[[],[]];
    let transitions=0;
    for(let j=0;j<states.length;j++){
      const s=states[j];
      fail(!(s[2]&&s[3]),"pending and confirmed");
      fail(!s[2]||s[0],"premature spend");
      fail(!(s[1]&&isECC(s[2])),"disabled ECC in mempool");
      for(let p=0;p<2;p++){const i=4+4*p;fail(s[i]>=0&&s[i]<=a.slots,"slot bounds");fail(!s[i+1]||!s[i],"lost state still usable")}
      for(const e of edges(a,s)){
        transitions++;
        fail(e.name!=="confirm"||(!s[1]||!isECC(s[2])),"post-disable ECC confirmation");
        const k=key(e.t);let n=idx.get(k);
        if(n===undefined){n=states.length;idx.set(k,n);states.push(e.t);prev.push([j,e.name,e.actor])}
        if(e.progress)for(let p=0;p<2;p++)if(e.actor===-1||e.actor===p){(rev[p][n]??=[]).push(j)}
      }
    }
    const counts=[0,0],before=[0,0],examples=[null,null];let disabledUnspent=0,preUnspent=0;
    function trace(j){const path=[];while(prev[j]){const [i,name,actor]=prev[j];path.push({event:name,actor});j=i}return path.reverse()}
    for(let p=0;p<2;p++){
      const reachable=new Uint8Array(states.length),queue=[];
      for(let j=0;j<states.length;j++)if(states[j][3]){reachable[j]=1;queue.push(j)}
      for(let k=0;k<queue.length;k++)for(const j of rev[p][queue[k]]??[])if(!reachable[j]){reachable[j]=1;queue.push(j)}
      for(let j=0;j<states.length;j++){
        const s=states[j];if(s[3])continue;
        if(p===0){if(s[1])disabledUnspent++;else preUnspent++}
        if(!reachable[j]){if(s[1]){counts[p]++;if(!examples[p])examples[p]={state:s,trace:trace(j)}}else before[p]++}
      }
    }
    return {id:a.id,states:states.length,transitions,unspent_after_disable:disabledUnspent,unspent_before_disable:preUnspent,unrecoverable_after_disable_by_party:counts,unrecoverable_before_disable_by_party:before,shortest_counterexample_by_party:examples};
  }
  // Independent shared-signer micro-model. Ghost history persists across a stale restore.
  // State [next,lost,pending0,pending1,history0,history1], pending = 1+2*slot+message.
  function reservation(unsafe){
    const start=[0,0,0,0,0,0],states=[start],seen=new Map([[key(start),0]]),prev=[null];let transitions=0,violation=null;
    for(let j=0;j<states.length;j++){
      const s=states[j],out=[];
      function emit(name,edit){const t=s.slice();edit(t);if(key(t)!==key(s))out.push({name,t})}
      for(let p=0;p<2;p++){
        const q=2+p;
        if(!s[1]&&!s[q]&&s[0]<2)for(let m=0;m<2;m++)emit("reserve_client_"+p+"_message_"+m,t=>{t[q]=1+2*t[0]+m;t[0]++});
        if(s[q]){
          const slot=Math.floor((s[q]-1)/2),m=(s[q]-1)%2+1;
          emit("complete_client_"+p,t=>{const h=t[4+slot];t[4+slot]=(h===0||h===m)?m:3;t[q]=0});
          emit("crash_client_"+p,t=>{t[q]=0});
        }
      }
      if(unsafe)emit("unsafe_restore_stale_counter",t=>{t[0]=0;t[2]=0;t[3]=0});
      else emit("safe_loss_disable_stateful",t=>{t[1]=1;t[2]=0;t[3]=0});
      for(const {name,t} of out){
        transitions++;const k=key(t);if(seen.has(k))continue;
        const n=states.length;seen.set(k,n);states.push(t);prev.push([j,name]);
        if((t[4]===3||t[5]===3)&&!violation){const trace=[];let z=n;while(prev[z]){const [i,event]=prev[z];trace.push(event);z=i}violation={state:t,trace:trace.reverse()}}
      }
    }
    return {states:states.length,transitions,violation};
  }
  // Abstract contract binding fixtures, not Script or signature verification.
  const payouts={oracle_a:[80000,20000],oracle_b:[20000,80000],timeout:[50000,50000]};
  const exact=(o,f)=>({contract:"fixture-1",outpoint:"funding:0",outcome:o,attestation:o==="timeout"?"none":o,height:o==="timeout"?120:100,fee:f,outputs:payouts[o].map(v=>v-f/2)});
  function authorized(o,tx){
    if(!Object.hasOwn(payouts,o)||![1000,2000].includes(tx.fee))return false;
    const e=exact(o,tx.fee);
    return tx.contract===e.contract&&tx.outpoint===e.outpoint&&tx.outcome===e.outcome&&tx.attestation===e.attestation&&Number.isInteger(tx.height)&&tx.height>=e.height&&Array.isArray(tx.outputs)&&tx.outputs.length===2&&tx.outputs.every((v,i)=>v===e.outputs[i]);
  }
  let accepted=0,rejected=0;
  for(const o of Object.keys(payouts))for(const f of [1000,2000]){
    const tx=exact(o,f);fail(authorized(o,tx),"valid template");accepted++;
    const mutations=[{contract:"wrong"},{outpoint:"wrong:0"},{outcome:"wrong"},{attestation:"wrong"},{height:tx.height-1},{fee:f+1},{outputs:[tx.outputs[0]+1,tx.outputs[1]-1]},{outputs:[...tx.outputs,0]}];
    for(const m of mutations){fail(!authorized(o,{...tx,...m}),"mutant accepted");rejected++}
  }
  const rows=arms.map(check),safe=reservation(false),unsafe=reservation(true);
  for(const id of ["B_shrincs_preferred_stateful","C_shrincs_stateless","D_p521_with_independent_shrincs"]){const r=rows.find(x=>x.id===id);fail(r.unrecoverable_after_disable_by_party.every(x=>x===0),"fallback liveness failure "+id)}
  for(const id of ["A_espresso_abstract","control_ecc_only","control_stateful_without_fallback"]){const r=rows.find(x=>x.id===id);fail(r.unrecoverable_after_disable_by_party.every(x=>x>0),"negative control failed "+id)}
  fail(!safe.violation,"safe allocator reuse");fail(!!unsafe.violation,"rollback control failed");
  return {schema:"PQ-MIGRATE-01/v1",tests:"PASS",scope:"finite abstract lifecycle; fixed correct oracle outcome or matured timeout; no cryptographic implementation",arms:rows,template_checks:{accepted,rejected},reservation:{safe,unsafe},payload_only:{shrincs_stateful_bytes:548,shrincs_stateless_bytes:5777,p521_fixed_width_illustrative_bytes:132,shrincs_stateful_witness_weight:548,shrincs_stateless_witness_weight:5777},unmeasured:["real transaction weight","signing latency","verification cost","durable storage bytes","Core relay/consensus","Lean compilation"]};
}
console.log(JSON.stringify(migrate(),null,2));
