#!/usr/bin/env python3
"""Two-branch P2WSH PQSB with a shared verification suffix.
Synthetic stock-Core regtest only. All-59 test layout, no security claim.
The hash gate is a stand-in for a fraud predicate, not an implemented BitVM.
"""
import copy
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
from qsb2 import check, p2wsh_pins as pins
from qsb2.script import push, num, count_ops, separators_after
from qsb2.tx import Tx, Input, parse_tx, p2wsh_address

OUT = Path(sys.argv[2])
N, H, K = 65, 9, 4
LIMITS = (59,) * H
AMOUNT, PAYOUT = 100000, 95000

def sha(x):
    return hashlib.sha256(x).digest()

def make_shared(a, b, fraud_hash):
    assert a.n == b.n and a.D == b.D and a.k == b.k and a.pub == b.pub
    assert len(set(a.coms + b.coms)) == 2*a.n
    pa = b"".join(push(x) for x in reversed(a.coms))
    pb = b"".join(push(x) for x in reversed(b.coms))
    assert a.script.startswith(pa) and b.script.startswith(pb)
    suffix = a.script[len(pa):]
    assert suffix == b.script[len(pb):]
    # IF SHA256 <H(fraud)> EQUALVERIFY <A commitments>
    # ELSE 12 CSV DROP <B commitments> ENDIF [shared suffix]
    script = b"\x63\xa8" + push(fraud_hash) + b"\x88" + pa
    script += b"\x67" + num(12) + b"\xb2\x75" + pb + b"\x68" + suffix
    for lock in (a, b):
        lock.script = script
        lock.codes = [0] + separators_after(script)
        lock.check_setup()
    return script

def main():
    result = {"schema":"jb-pqvm-shared-branch-v1",
              "scope":"isolated regtest, upstream test limits, synthetic static hash gate only",
              "checks": {}, "transactions": {}}
    node = None
    def ck(name, condition):
        result["checks"][name] = bool(condition)
        if not condition:
            raise AssertionError(name)
    try:
        a = pins.PinLock.generate(LIMITS, N, K)
        b0 = pins.PinLock.generate(LIMITS, N, K)
        b = pins.PinLock(b0.s, a.key, LIMITS, K)
        fraud = sha(b"jb-pqvm synthetic known opening")
        script = make_shared(a, b, sha(fraud))
        result["layout"] = dict(commitments_per_pool=N, positions=H, pins=K, opcount=count_ops(script),
                                script_bytes=len(script), gate="SHA256 preimage", csv_blocks=12,
                                shared_separators=len(a.codes)-1)
        ck("exact_201_counted_ops", count_ops(script)==201)
        ck("standard_p2wsh_script_size", len(script)<=3600)
        ck("both_pools_independent_commitments", not set(a.coms).intersection(b.coms))
        node = check.Node(port=18772, extra=("-acceptnonstdtxn=0","-connect=0"))
        ck("regtest", node.call("getblockchaininfo")["chain"] == "regtest")
        result["core"] = node.call("getnetworkinfo")["subversion"]
        result["policy"] = "explicit -acceptnonstdtxn=0"
        spk = b"\x00\x20" + sha(script)
        ft = node.call("sendtoaddress", p2wsh_address("regtest",script), AMOUNT/1e8)
        fb = node.call("generatetoaddress",1,node.addr)[0]
        f = parse_tx(bytes.fromhex(node.call("getrawtransaction",ft,False,fb)))
        fi, = [i for i,o in enumerate(f.outputs) if o == (AMOUNT,spk)]
        result["funding"] = {"txid":ft,"vout":fi,"block":fb}
        good = node.spk(node.call("getnewaddress","challenge","bech32"))
        other = node.spk(node.call("getnewaddress","release","bech32"))
        def sign(lock, dest, seq, is_challenge):
            tx = Tx(2, 500000000)
            tx.inputs = [Input(ft,fi,seq)]
            tx.outputs = [(PAYOUT,dest)]
            # Preserve CSV sequence; use locktime values in the past as the test nonce.
            for i in range(200000):
                tx.locktime = 500000000 + i
                sol = lock.try_tx(tx, AMOUNT)
                if sol and lock.items_ok(tx, AMOUNT, sol):
                    wit = lock.witness(tx,AMOUNT,sol)
                    tx.inputs[0].witness = wit[:-1] + ([fraud,b"\x01"] if is_challenge else [b""]) + [script]
                    return tx,i+1
            raise RuntimeError("bounded test-profile signing search exhausted")
        dispute, ta = sign(a, good, 0xfffffffd, True)
        release, tb = sign(b, other, 12, False)
        result["trials"] = {"dispute":ta,"release":tb}
        for name,tx in (("dispute",dispute),("release",release)):
            w=tx.inputs[0].witness
            ck(name+"_standard_witness_shape",len(w)-1<=100 and max(map(len,w[:-1]))<=80)
            result["transactions"][name]=dict(txid=tx.txid(),vsize=tx.vsize(),weight=tx.weight(),
                witness_items=len(w)-1, max_item_bytes=max(map(len,w[:-1])))
        def relay(tx):
            return node.call("testmempoolaccept",[tx.serialize().hex()])[0]
        def mine(tx):
            tip=node.call("getbestblockhash")
            try:
                return node.call("generateblock",node.addr,[tx.serialize().hex()])["hash"]
            except RuntimeError:
                assert node.call("getbestblockhash")==tip
                return None
        rd = relay(dispute)
        result["dispute_policy"]=rd
        ck("dispute_standard_relay",rd["allowed"])
        rr = relay(release)
        result["early_release_policy"]=rr
        ck("early_release_policy_reject",not rr["allowed"])
        ck("early_release_consensus_reject",mine(release) is None)
        wrong=copy.deepcopy(dispute)
        wrong.inputs[0].witness[-3]=sha(b"wrong preimage")
        ck("wrong_hash_gate_relay_reject",not relay(wrong)["allowed"])
        ck("wrong_hash_gate_consensus_reject",mine(wrong) is None)
        db=mine(dispute)
        ck("dispute_consensus_accept",bool(db))
        ck("release_conflict_reject",mine(release) is None)
        node.call("invalidateblock",db)
        ck("reorg_restores_contested_outpoint",node.call("gettxout",ft,fi,False) is not None)
        # Empty blocks do not mine the resurrected conflicting witness.
        for _ in range(11):
            node.call("generateblock",node.addr,[])
        # Same tx and same PQSB signature contexts, correct fraud hash, wrong pool.
        switched=copy.deepcopy(release)
        switched.inputs[0].witness=release.inputs[0].witness[:-2]+[fraud,b"\x01",script]
        ck("selector_switch_preserves_txid",switched.txid()==release.txid())
        ck("cross_pool_switch_consensus_reject",mine(switched) is None)
        rb=mine(release)
        ck("mature_release_consensus_accept",bool(rb))
        ck("late_dispute_conflict_reject",mine(dispute) is None)
        result["transactions"]["dispute"]["block"]=db
        result["transactions"]["release"]["block"]=rb
        # Two otherwise independent pools and a common verifier can fit,
        # but no claim that the owner cannot choose an unauthorized output.
    finally:
        OUT.parent.mkdir(parents=True,exist_ok=True)
        OUT.write_text(json.dumps(result,indent=2)+"\n")
        if node is not None:
            node.stop()
        print("::notice title=JB-PQVM shared branch::"+json.dumps(result))
if __name__=="__main__":
    main()
