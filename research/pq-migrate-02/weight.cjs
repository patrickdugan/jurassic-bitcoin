"use strict";
function model(f){
 const assert=(x,m)=>{if(!x)throw Error(m)};
 const cs=n=>n<253?1:n<=65535?3:n<=4294967295?5:9;
 const witness=items=>cs(items.length)+items.reduce((a,n)=>a+cs(n)+n,0);
 const stripped=(ins,outs)=>8+cs(ins.length)+ins.reduce((a,n)=>a+40+cs(n)+n,0)+cs(outs.length)+outs.reduce((a,o)=>a+8+cs(o.len)+o.len,0);
 const d=f.decoded,u=f.unsigned;
 assert(d.base===stripped(d.ins,d.outs),"base mismatch");
 assert(u.base===stripped(u.ins,u.outs),"template mismatch");
 assert(d.total===d.base+2+d.witness_item_lengths.reduce((s,w)=>s+witness(w),0),"witness mismatch");
 assert(d.weight===f.observed.weight&&Math.ceil(d.weight/4)===f.observed.vsize,"weight mismatch");
 assert(f.observed.funding_sats-d.outs.reduce((a,o)=>a+o.sats,0)===f.observed.fee_sats,"value conservation");
 assert(d.outs.length===3&&u.outs.length===2&&d.outs[2].sats===0&&d.outs[2].prefix==="6a20","nonce output mismatch");
 assert(d.outs.slice(0,2).every((o,i)=>o.sats===u.outs[i].sats&&o.len===u.outs[i].len),"template output mismatch");
 assert(f.observed.parent_rbf_rejected&&f.observed.reorg_replayed_identical_bytes&&f.observed.signer_calls===1,"disclosure fixture");
 const specs=[["p521_only", [132],69],["shrincs_stateful_min",[548],50],["shrincs_stateful_depth_8",[660],50],["shrincs_stateless",[5777],50],["hybrid_stateful_min",[548,132],119],["hybrid_stateless",[5777,132],119]];
 const rows=[];
 for(const [id,sigs,script] of specs)for(const depth of [1,3,8]){
   const items=[...sigs,script,1+32*depth],w=witness(items),weight=4*u.base+2+w;
   rows.push({id,depth,signature_bytes:sigs,leaf_script_bytes:script,control_bytes:1+32*depth,witness_serialized_bytes:w,base_bytes:u.base,weight,vsize:Math.ceil(weight/4),fee_sats_at_2_sat_vb:2*Math.ceil(weight/4)});
 }
 // RBF/reorg policy: fixed authorized digest is immutable after exposure; fee child is separate.
 function allowed(s,action){if(action==="replay")return s.exposed;if(action==="new_parent")return !s.exposed;if(action==="cpfp_child")return s.exposed&&s.anchor;return false}
 let policyChecks=0;for(const exposed of [false,true])for(const anchor of [false,true]){
  const s={exposed,anchor};
  assert(allowed(s,"new_parent")===!exposed,"second disclosure");policyChecks++;
  assert(allowed(s,"replay")===exposed,"replay");policyChecks++;
  assert(allowed(s,"cpfp_child")===(exposed&&anchor),"child gate");policyChecks++;
 }
 return {schema:"PQ-MIGRATE-02/weight-v1",status:"PASS",source:f.source,archived_espresso:{level:f.observed.parameters.level,weight:d.weight,vsize:Math.ceil(d.weight/4),base:d.base,total:d.total,witness_items:d.witness_item_lengths[0].length,fee:f.observed.fee_sats},native_estimates:rows,policy_checks:policyChecks,limits:"serialization shape only; no actual native script, signature, sighash, consensus validation, or matched security target; CPFP requires actual independent spendable output and policy testing"};
}
console.log(JSON.stringify(model(require("./fixture.json")),null,2));
