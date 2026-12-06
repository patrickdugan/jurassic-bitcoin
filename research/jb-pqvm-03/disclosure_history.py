#!/usr/bin/env python3
"""Synthetic regtest regression of witness equivocation in JB-PQVM-02.
No external coins or live-network transactions. Native test of a claim-identity
boundary, not a cryptographic forgery or a production security estimate.
"""
import copy
import hashlib
import json
import sys
from pathlib import Path

UPSTREAM=Path(sys.argv[1]).resolve()
OUT=Path(sys.argv[2]).resolve()
sys.path[:0]=[str(UPSTREAM),str(Path(__file__).resolve().parents[1]/"jb-pqvm-02")]
from core_node import CoreNode
from dispute_graph import (
    setup_dispute_graph_instance, attach_operator_assertion,
    extract_assertion_from_onchain_assert_tx, build_disprove_from_extracted,
)
from qsb2 import ecc, p2wsh_pins as pins, predicate as pr, script as sc
from qsb2.tx import Tx, Input, parse_tx, p2wsh_address

def wtxid(tx):
    return hashlib.sha256(hashlib.sha256(tx.serialize()).digest()).digest()[::-1].hex()

def run():
    receipt={"schema":"jb-pqvm03-disclosure-history-v1",
             "scope":"synthetic local regtest; real-length (58,59*7) test graph; no full PQ security claim",
             "checks":{},"scenarios":{}}
    node=None
    def ck(name,condition):
        receipt["checks"][name]=bool(condition)
        if not condition:
            raise AssertionError(name)
    try:
        node=CoreNode(port=18873,acceptnonstdtxn=0,extra=("-connect=0",))
        receipt["node"]=node.metadata()
        ck("standardness_explicit",node.verify_standardness_enforced()["nonstd_probe_rejected"])
        _,good=node.new_spk("reimburse")
        _,safe=node.new_spk("recovery")
        def instance(tag):
            return setup_dispute_graph_instance(
                node=node,pins_mod=pins,pr_mod=pr,ecc_mod=ecc,sc_mod=sc,
                Tx_cls=Tx,Input_cls=Input,p2wsh_address_fn=p2wsh_address,parse_tx_fn=parse_tx,
                seed=("JB-PQVM03/synthetic/"+tag).encode(),
                reserve_amount=200000,assert_amount=195000,reimburse_amount=190000,
                recovery_amount=190000,reimburse_spk=good,recovery_spk=safe,delta=6,
                limits=(58,)+(59,)*7)
        # Both scenarios use independent instances and the original setup.
        # Each assertion is genuinely signed by the synthetic Lamport owner.
        for label, old_bits, new_bits in [
            ("orphan_invalid",(0,0),(0,1)),
            ("mixed_locally_valid",(0,1),(1,0)),
        ]:
            inst=instance(label)
            first=attach_operator_assertion(inst,*old_bits)
            second=attach_operator_assertion(inst,*new_bits)
            ck(label+"_same_txid",first.txid()==second.txid())
            ck(label+"_different_wtxid",wtxid(first)!=wtxid(second))
            ck(label+"_first_relay",node.relay(first)["allowed"])
            b1=node.mine(first)
            ck(label+"_first_mined",b1 is not None)
            raw1=bytes.fromhex(node.call("getrawtransaction",first.txid(),False,b1))
            x1,px1,y1,py1=extract_assertion_from_onchain_assert_tx(raw1,inst["pk_op"])
            ck(label+"_first_bits_authenticated",(x1,y1)==old_bits)
            node.invalidate(b1)
            ck(label+"_orphaned",node.call("getblockheader",b1)["confirmations"]==-1)
            # Use explicit raw-block inclusion to avoid depending on which same-txid
            # witness is kept by the mempool.
            b2=node.mine(second)
            ck(label+"_second_mined",b2 is not None and b1!=b2)
            raw2=bytes.fromhex(node.call("getrawtransaction",second.txid(),False,b2))
            x2,px2,y2,py2=extract_assertion_from_onchain_assert_tx(raw2,inst["pk_op"])
            ck(label+"_active_claim_locally_valid",(x2,y2)==new_bits and x2!=y2)
            ck(label+"_active_wtxid",wtxid(parse_tx(raw2))==wtxid(second))
            # Fresh watcher having only the active witness cannot disprove.
            for i in (0,1):
                fake=copy.deepcopy(inst["disprove_tx_template"])
                fake.inputs[0].witness=inst["wit_dis_pqsb"]+[b"\x01" if i else b"",px2,py2,b"\x01",inst["assert_script"]]
                ck(label+"_fresh_only_reject_"+str(i),node.mine(fake) is None)
            if label=="orphan_invalid":
                fraud=build_disprove_from_extracted(inst,x1,px1,y1,py1)
            else:
                ck(label+"_both_claims_locally_valid",x1!=y1 and x2!=y2)
                # The two coordinate openings came from different disclosed
                # claims, neither of which locally violates y = NOT x.
                fraud=build_disprove_from_extracted(inst,0,px1,0,py2)
            relay=node.relay(fraud)
            ck(label+"_historical_openings_relay",relay["allowed"])
            fb=node.mine(fraud)
            ck(label+"_historical_openings_mined",fb is not None)
            node.mine_empty(6)
            ck(label+"_release_conflicts",node.mine(inst["take_tx"]) is None)
            receipt["scenarios"][label]={
                "old_bits":old_bits,"active_bits":new_bits,
                "assert_txid":first.txid(),"orphan_wtxid":wtxid(first),
                "active_wtxid":wtxid(second),"orphan_block":b1,"active_block":b2,
                "recovery_block":fb,"recovery_txid":fraud.txid(),
                "recovery_vsize":fraud.vsize(),"relay_allowed":relay["allowed"],
                "meaning":"accepted disproof from cumulative historical openings; active-witness-only anti-framing is false"
            }
    finally:
        OUT.parent.mkdir(parents=True,exist_ok=True)
        OUT.write_text(json.dumps(receipt,indent=2)+"\n")
        if node is not None:
            node.stop()
        print("::notice title=PQVM03 claim history::"+json.dumps(receipt))
if __name__=="__main__":
    run()
