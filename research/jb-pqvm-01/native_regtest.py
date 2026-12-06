#!/usr/bin/env python3
"""Stock-Core regtest only. Tests reduced upstream PQSB, historical inclusion and a hashlock dispute boundary.
No real funds, no secret export, no assertion of quantum security or completed BitVM.
"""
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

UPSTREAM = Path(sys.argv[1]).resolve()
OUT = Path(sys.argv[2]).resolve()
sys.path.insert(0, str(UPSTREAM))
from qsb2 import check, model, p2wsh_pins as pins
from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

def h(x):
    return hashlib.sha256(x).digest()

def h2(x):
    return h(h(x))

def cs(n):
    if n < 253:
        return bytes([n])
    if n <= 65535:
        return b'\xfd' + struct.pack('<H', n)
    return b'\xfe' + struct.pack('<I', n)

def field(x):
    return cs(len(x)) + x

def outbytes(o):
    return struct.pack('<Q', o[0]) + field(o[1])

def independent_all(tx, script, amount):
    """Independent BIP143 SIGHASH_ALL for input 0, exact executed script suffix."""
    ins = tx.inputs
    prev = b''.join(bytes.fromhex(i.txid)[::-1] + struct.pack('<I', i.vout) for i in ins)
    seq = b''.join(struct.pack('<I', i.sequence) for i in ins)
    return h2(struct.pack('<i', tx.version) + h2(prev) + h2(seq) + prev[:36] +
              field(script) + struct.pack('<QI', amount, ins[0].sequence) +
              h2(b''.join(map(outbytes, tx.outputs))) + struct.pack('<II', tx.locktime, 1))

def statement(tx, amount, spk, program, old, new, genesis):
    """Illustrative canonical one-input state/payout statement; chain context must be authenticated."""
    assert len(tx.inputs) == 1
    i = tx.inputs[0]
    return h(b'JB-PQVM/statement/v1' + b''.join(map(field, [
        bytes.fromhex(genesis), bytes.fromhex(i.txid)[::-1] + struct.pack('<I', i.vout),
        struct.pack('<Q', amount), spk, program, old, new,
        tx.serialize(False), struct.pack('<Q', amount - sum(o[0] for o in tx.outputs))]))).hex()

def main():
    result = {"schema": "jb-pqvm-01-native-v1", "upstream_commit": "944bc932151ea61bfd4774b6855a36a2b96b62bb",
              "scope": "isolated regtest; reduced all-59 puzzle lengths; no post-quantum security estimate",
              "checks": {}, "transactions": {}, "limitations": [
                  "Core rejection of reused full witness also checks ordinary ECDSA signature; it is not a DLP-break adversary test.",
                  "Fresh alternate authorizations use the setup holder in a synthetic test.",
                  "Historical proof is checked with Core's active chain as trusted anchor.",
                  "Hashlock fixture has no actual proof-conditioned secret release or output covenant."]}
    node = check.Node(port=18771)
    try:
        assert node.call("getblockchaininfo")["chain"] == "regtest"
        result["core"] = node.call("getnetworkinfo")["subversion"]
        genesis = node.call("getblockhash", 0)
        good = node.spk(node.call("getnewaddress", "good", "bech32"))
        bad = node.spk(node.call("getnewaddress", "bad", "bech32"))
        amount, payout = 100000, 97000
        def ck(name, ok):
            result["checks"][name] = bool(ok)
            if not ok:
                raise AssertionError(name)
        def fund(script):
            spk = b'\x00\x20' + h(script)
            txid = node.call("sendtoaddress", p2wsh_address("regtest", script), amount / 1e8)
            block = node.call("generatetoaddress", 1, node.addr)[0]
            raw = node.call("getrawtransaction", txid, False, block)
            tx = parse_tx(bytes.fromhex(raw))
            idx, = [j for j,o in enumerate(tx.outputs) if o == (amount,spk)]
            return txid, idx, spk
        def unsigned(txid, idx, dest, value=payout, seq=0xfffffffd):
            tx = Tx(2, 0)
            tx.inputs.append(Input(txid, idx, seq))
            tx.outputs = [(value,dest)]
            return tx
        def raw(tx):
            return tx.serialize().hex()
        def relay(tx):
            return node.call("testmempoolaccept", [raw(tx)])[0]
        def mine(tx):
            tip = node.call("getbestblockhash")
            try:
                return node.call("generateblock", node.addr, [raw(tx)])["hash"]
            except RuntimeError:
                assert node.call("getbestblockhash") == tip
                return None
        def save(name, tx, block=None):
            result["transactions"][name] = dict(txid=tx.txid(), wtxid=h2(tx.serialize())[::-1].hex(),
                vsize=tx.vsize(), block=block)
        # Actual Espresso implementation. The all-59 profile is intentionally weak.
        lock = pins.PinLock.level(64, test=True)
        result["pqsb_layout"] = dict(script_bytes=len(lock.script), opcount=lock.ops(), positions=lock.h,
            pins=lock.k, commitments=lock.n, limits=list(lock.D))
        ck("upstream_layout_201_ops", lock.ops() == 201)
        ft, fi, spk = fund(lock.script)
        def signed(dest):
            tx = unsigned(ft, fi, dest)
            sol, tries = lock.search(tx, amount, limit=2_000_000)
            if sol is None:
                raise RuntimeError("reduced upstream signer hit explicit trial limit")
            tx.inputs[0].witness = lock.witness(tx, amount, sol)
            ck("digest_contexts_match_" + dest.hex(), all(
                int.from_bytes(independent_all(tx, lock.script[at:], amount), "big") ==
                tx.bip143_digest(0, lock.script[at:], amount) for at in lock.codes))
            return tx, tries
        honest, tries = signed(good)
        fresh, other_tries = signed(bad)
        result["solve_trials"] = {"honest": tries, "fresh_invalid": other_tries}
        ck("honest_output_policy", honest.outputs == [(payout,good)])
        ck("fresh_owner_policy_invalid", fresh.outputs != [(payout,good)])
        for name, tx in [("honest",honest),("fresh_invalid",fresh)]:
            ck(name+"_upstream_model_accept", model.run(lock.script, tx.inputs[0].witness[:-1], tx, 0, amount, legacy=False)[0])
            r = relay(tx); result[name+"_relay"] = r
            ck(name+"_relay_accept", r["allowed"])
        # Reuse the complete disclosed witness. Classical ECDSA is still checked.
        for name, mutate in [
            ("recipient",lambda t: t.outputs.__setitem__(0,(payout,bad))),
            ("one_sat",lambda t: t.outputs.__setitem__(0,(payout-1,good))),
            ("locktime",lambda t: setattr(t,"locktime",t.locktime+1)),
            ("sequence",lambda t: setattr(t.inputs[0],"sequence",t.inputs[0].sequence+1))]:
            twin = copy.deepcopy(honest); mutate(twin)
            ck("fixed_witness_"+name+"_relay_reject", not relay(twin)["allowed"])
            ck("fixed_witness_"+name+"_block_reject", mine(twin) is None)
        program, old, new = h(b"synthetic-program"), h(b"old"), h(b"new")
        result["statement_honest"] = statement(honest, amount, spk, program, old, new, genesis)
        ck("statement_changes_for_false_output", result["statement_honest"] != statement(fresh, amount, spk, program, old, new, genesis))
        ck("statement_changes_for_state", result["statement_honest"] != statement(honest, amount, spk, program, old, h(b"wrong"), genesis))
        block = mine(honest); ck("honest_block_accept", bool(block)); save("honest",honest,block)
        # A real historical inclusion proof; exact outputs checked from fetched canonical bytes.
        proof = node.call("gettxoutproof", [honest.txid()], block)
        ck("historical_inclusion", node.call("verifytxoutproof", proof) == [honest.txid()])
        mined = parse_tx(bytes.fromhex(node.call("getrawtransaction", honest.txid(), False, block)))
        ck("historical_output", mined.txid() == honest.txid() and mined.outputs == [(payout,good)])
        mutated_proof = bytearray.fromhex(proof); mutated_proof[36] ^= 1
        try:
            valid = node.call("verifytxoutproof", mutated_proof.hex())
        except RuntimeError:
            valid = []
        ck("historical_corrupt_proof_reject", honest.txid() not in valid)
        node.call("invalidateblock", block)
        ck("reorg_restores_funding", node.call("gettxout",ft,fi,False) is not None)
        try:
            old_valid = node.call("verifytxoutproof", proof)
        except RuntimeError:
            old_valid = []
        ck("historical_stale_anchor_reject", honest.txid() not in old_valid)
        other_block = mine(fresh); ck("fresh_invalid_block_accept", bool(other_block)); save("fresh_invalid",fresh,other_block)
        # Separate current-consensus hash-only same-outpoint contest.
        # This enforces eligibility/timing, not the destination of a transaction.
        fraud, release = h(b"synthetic-fraud-opening"), h(b"synthetic-release-opening")
        # IF SHA256 <hash> EQUAL ELSE 12 CSV DROP SHA256 <hash> EQUAL ENDIF.
        script = b'\x63\xa8\x20'+h(fraud)+b'\x87\x67\x5c\xb2\x75\xa8\x20'+h(release)+b'\x87\x68'
        ct, ci, _ = fund(script)
        def claim(secret, branch, dest, seq):
            tx = unsigned(ct, ci, dest, seq=seq)
            tx.inputs[0].witness = [secret, branch, script]
            return tx
        challenge = claim(fraud,b'\x01',good,0xfffffffd)
        redirected = claim(fraud,b'\x01',bad,0xfffffffd)
        wrong = claim(h(b"wrong"),b'\x01',good,0xfffffffd)
        delayed = claim(release,b'',good,12)
        ck("wrong_hash_opening_rejected", not relay(wrong)["allowed"] and mine(wrong) is None)
        ck("premature_release_rejected", not relay(delayed)["allowed"] and mine(delayed) is None)
        ck("same_opening_two_destinations_relay", relay(challenge)["allowed"] and relay(redirected)["allowed"])
        b = mine(challenge); ck("challenge_block_accept", bool(b)); save("challenge",challenge,b)
        ck("competing_spend_excluded", mine(redirected) is None)
        node.call("invalidateblock", b)
        b = mine(redirected); ck("redirected_challenge_block_accept_after_rollback", bool(b)); save("redirected_challenge",redirected,b)
        node.call("invalidateblock", b)
        # A reorg can resurrect the previous challenge in the mempool; explicit block list still tests consensus.
        # Empty blocks avoid accidentally mining the resurrected conflicting transaction.
        for _ in range(11):
            node.call("generateblock",node.addr,[])
        b = mine(delayed); ck("mature_release_block_accept", bool(b)); save("delayed_release",delayed,b)
        ck("contest_excludes_late_challenge", mine(challenge) is None)
    finally:
        OUT.parent.mkdir(parents=True,exist_ok=True)
        OUT.write_text(json.dumps(result,indent=2)+"\n")
        node.stop()
        print("::notice title=JB-PQVM native::"+json.dumps({"core":result.get("core"),"checks":result["checks"]}))
if __name__ == "__main__":
    main()
