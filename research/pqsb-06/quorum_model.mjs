// PQSB-06G ideal-authenticated fixed-membership model. No real cryptographic or BFT protocol.
function check(x,msg){if(!x)throw Error(msg);}

function subsets(n,k){const out=[];function rec(a,start){if(a.length===k){out.push(a);return;}for(let i=start;i<n;i++)rec([...a,i],i+1);}rec([],0);return out;}

function enumerate(n,q,f){
 let states=0,conflicts=0,example=null;
 for(const bad of subsets(n,f)){
  const b=new Set(bad),v=Array(n).fill(0);
  function go(i,a,c){
   if(i===n){states++;if(a>=q&&c>=q){conflicts++;if(!example)example={faulty:bad,votes:[...v]};}return;}
   for(let s=0;s<=(b.has(i)?3:2);s++){v[i]=s;go(i+1,a+Number(!!(s&1)),c+Number(!!(s&2)));}
  }go(0,0,0);
 }return {n,q,f,states,conflicts,example};
}

function fullyVoted(n,q,online){
 let assignments=0,deadlocks=0;
 for(let a=0;a<2**online;a++){let votes=0;for(let i=0;i<online;i++)votes+=(a>>i)&1;assignments++;if(votes<q&&online-votes<q)deadlocks++;}
 return {n,q,online,assignments,deadlocks};
}

function makeSystem(epoch="e1",network="regtest"){
 const members=["a","b","c","d"],q=3;
 const issued=new WeakSet();
 const reg=Object.fromEntries(members.map(x=>[x,[]]));
 const grants=Object.fromEntries(members.map(x=>[x,new Map()]));
 // Model-only canonical claim, not real Bitcoin transaction serialization.
 const registration=(scope,cs)=>JSON.stringify(["register",network,epoch,scope,[...cs]]);
 const release=(r,d)=>JSON.stringify(["release",network,epoch,r,d]);
 const overlaps=(a,b)=>a[3]===b[3]||a[4].some(c=>b[4].includes(c));
 function emit(id,claim){const t=Object.freeze({id,claim,epoch,network});issued.add(t);return t;}
 function cert(claim,votes){
  const ids=new Set();
  for(const t of votes){if(!issued.has(t)||t.claim!==claim||t.epoch!==epoch||t.network!==network||!members.includes(t.id))return false;ids.add(t.id);}
  return ids.size>=q;
 }
 function register(id,claim){
  const c=JSON.parse(claim);if(c[0]!=="register"||c[1]!==network||c[2]!==epoch||typeof c[3]!=="string"||!c[3]||!Array.isArray(c[4])||!c[4].length||new Set(c[4]).size!==c[4].length)return null;
  if(reg[id].some(r=>r!==claim&&overlaps(JSON.parse(r),c)))return null;
  if(!reg[id].includes(claim))reg[id].push(claim);
  return emit(id,claim);
 }
 function grant(id,r,rc,d){
  if(!cert(r,rc))return null;
  // Install the certified registration, rejecting any incompatible local registration.
  if(!register(id,r))return null;
  const old=grants[id].get(r);if(old!==undefined&&old!==d)return null;
  grants[id].set(r,d);return emit(id,release(r,d));
 }
 function rollback(id){reg[id]=[];grants[id]=new Map();}
 return {members,registration,release,register,grant,cert,rollback};
}

function run(){
 const rows=[enumerate(4,3,0),enumerate(4,3,1),enumerate(4,3,2),enumerate(7,5,2),enumerate(7,5,3)];
 for(const r of rows)check((2*r.q-r.n>r.f)===(r.conflicts===0),"intersection enumeration");
 const liveness=[fullyVoted(4,3,4),fullyVoted(4,3,3),fullyVoted(7,5,7),fullyVoted(7,5,5)];
 const tests={};function test(name,fn){fn();tests[name]="PASS";}
 function fixture(){let s=makeSystem(),r=s.registration("A",["c1","c2"]);return [s,r,s.members.map(x=>s.register(x,r))];}
 test("exact_replay",()=>{let [s,r,rc]=fixture();let a=s.members.slice(0,3).map(x=>s.grant(x,r,rc,"A"));check(s.cert(s.release(r,"A"),a),"first");check(s.cert(s.release(r,"A"),s.members.slice(0,3).map(x=>s.grant(x,r,rc,"A"))),"replay");});
 test("duplicate_voter",()=>{let [s,r,rc]=fixture();let a=s.grant("a",r,rc,"A");check(!s.cert(s.release(r,"A"),[a,a,a]),"duplicate");});
 test("forged_token",()=>{let [s,r,rc]=fixture();let a=s.grant("a",r,rc,"A");check(!s.cert(s.release(r,"A"),[a,{...a,id:"b"},{...a,id:"c"}]),"forged");});
 test("cross_claim_replay",()=>{let [s,r,rc]=fixture();let a=s.members.slice(0,3).map(x=>s.grant(x,r,rc,"A"));check(!s.cert(s.release(r,"B"),a),"wrong digest");});
 test("registration_required",()=>{let [s,r,rc]=fixture();check(s.grant("a",r,rc.slice(0,2),"A")===null,"partial registration");});
 test("overlap",()=>{let [s,r,rc]=fixture();let b=s.registration("B",["c2","c3"]);check(s.members.every(x=>s.register(x,b)===null),"overlap");});
 test("same_scope",()=>{let [s]=fixture();check(s.register("a",s.registration("A",["other"]))===null,"scope");});
 test("disjoint",()=>{let [s,r,rc]=fixture();let b=s.registration("B",["c3","c4"]);let br=s.members.map(x=>s.register(x,b));check(s.cert(b,br),"disjoint");check(s.cert(s.release(b,"B"),s.members.slice(0,3).map(x=>s.grant(x,b,br,"B"))),"grant");});
 test("one_rollback",()=>{let [s,r,rc]=fixture();let a=["a","b","c"].map(x=>s.grant(x,r,rc,"A"));check(s.cert(s.release(r,"A"),a),"first");s.rollback("a");let b=s.members.map(x=>s.grant(x,r,rc,"B")).filter(Boolean);check(b.length===2&&!s.cert(s.release(r,"B"),b),"one rollback");});
 test("two_rollbacks_negative_control",()=>{let [s,r,rc]=fixture();let a=["a","b","c"].map(x=>s.grant(x,r,rc,"A"));s.rollback("a");s.rollback("b");let b=["a","b","d"].map(x=>s.grant(x,r,rc,"B"));check(s.cert(s.release(r,"A"),a)&&s.cert(s.release(r,"B"),b),"expected double cert");});
 test("mobile_rollback_negative_control",()=>{let [s,r,rc]=fixture();let a=["a","b","c"].map(x=>s.grant(x,r,rc,"A"));s.rollback("a");let b1=s.grant("a",r,rc,"B");s.rollback("b");let b2=s.grant("b",r,rc,"B");let b3=s.grant("d",r,rc,"B");check(s.cert(s.release(r,"A"),a)&&s.cert(s.release(r,"B"),[b1,b2,b3]),"cumulative faults");});
 test("partition_deadlock",()=>{let [s,r,rc]=fixture();let a=["a","b"].map(x=>s.grant(x,r,rc,"A")),b=["c","d"].map(x=>s.grant(x,r,rc,"B"));check(!s.cert(s.release(r,"A"),a)&&!s.cert(s.release(r,"B"),b),"2-2");check(s.grant("c",r,rc,"A")===null&&s.grant("a",r,rc,"B")===null,"permanent lock");});
 test("one_unavailable",()=>{let [s,r,rc]=fixture();check(s.cert(s.release(r,"A"),["a","b","c"].map(x=>s.grant(x,r,rc,"A"))),"3 online");});
 test("overlap_race_one_rollback",()=>{let s=makeSystem(),a=s.registration("A",["c1","c2"]),b=s.registration("B",["c2","c3"]);let av=["a","b","c"].map(x=>s.register(x,a));s.rollback("a");let bv=s.members.map(x=>s.register(x,b)).filter(Boolean);check(s.cert(a,av)&&bv.length===2&&!s.cert(b,bv),"overlap safety");});
 test("overlap_two_rollback_negative_control",()=>{let s=makeSystem(),a=s.registration("A",["c1","c2"]),b=s.registration("B",["c2","c3"]);let av=["a","b","c"].map(x=>s.register(x,a));s.rollback("a");s.rollback("b");let bv=["a","b","d"].map(x=>s.register(x,b));check(s.cert(a,av)&&s.cert(b,bv),"expected double registration");});
 test("stale_epoch",()=>{let [s,r,rc]=fixture(),t=makeSystem("e2");check(!t.cert(r,rc),"stale");});
 test("cross_epoch_negative_control",()=>{let [s,r,rc]=fixture(),t=makeSystem("e2"),r2=t.registration("A",["c1","c2"]),rc2=t.members.map(x=>t.register(x,r2));let a=s.members.slice(0,3).map(x=>s.grant(x,r,rc,"A")),b=t.members.slice(0,3).map(x=>t.grant(x,r2,rc2,"B"));check(s.cert(s.release(r,"A"),a)&&t.cert(t.release(r2,"B"),b),"uncoordinated epoch");});
 test("cross_network",()=>{let [s,r,rc]=fixture(),t=makeSystem("e1","other");check(!t.cert(r,rc),"wrong network");});
 return {rows,liveness,tests,passed:Object.keys(tests).length};
}
console.log(JSON.stringify(run(),null,2));
