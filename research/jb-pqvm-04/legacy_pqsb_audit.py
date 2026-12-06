#!/usr/bin/env python3
"""JB-PQVM-04: Live Core 31.1 Audit of Miner-Opt-In Legacy PQSB (Espresso legacy_four.py).

Tests pinned Espresso 4-component FindAndDelete Legacy PQSB (levels 92..140,
9,987 B bare scriptPubKey, 199/201 counted ops) on stock Bitcoin Core 31.1
with -acceptnonstdtxn=0 explicitly enforced:
  1. Single-miner opt-in boundary: standard mempool rejects BOTH bare funding
     and bare FindAndDelete spend; unmodified Core 31.1 consensus (generateblock)
     accepts BOTH.
  2. DLP-break separation: adversary holding DLP oracle recovers classical
     co-signature key `lock.key` and re-signs mutated recipient / amount /
     locktime / sequence -> Core 31.1 consensus rejects all four.
  3. CE4 bare-legacy txid malleability: tests OP_NOP prefix, OP_1 OP_DROP
     prefix, and high-S cosig malleation live on Core 31.1 consensus, and
     demonstrates presigned child invalidation when a malleated parent confirms.
  4. Offline verification of pinned Espresso mainnet legacy-124-1 funding &
     spend transactions (MARA Pool blocks 978,535 & 978,560) + level 92..140 table.
"""
from __future__ import annotations

import copy
import json
import math
import os
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "jb-pqvm-02"))
from core_node import CoreNode


def fund_bare_script(node: CoreNode, spk: bytes, amount_sats: int, parse_tx_fn, varint_fn) -> tuple[str, int, bytes, dict, str]:
    """Build, wallet-sign, relay-probe, and miner-direct confirm a bare legacy output
    of arbitrary size (supports 9,987-byte bare scriptPubKeys via varint).
    """
    utxos = [u for u in node.call("listunspent") if u["spendable"] and int(round(u["amount"] * 1e8)) > amount_sats + 50_000]
    if not utxos:
        node.call("generatetoaddress", 1, node.addr)
        utxos = [u for u in node.call("listunspent") if u["spendable"] and int(round(u["amount"] * 1e8)) > amount_sats + 50_000]
    u = utxos[0]
    in_sats = int(round(u["amount"] * 1e8))
    fee = 35_000  # generous fee for ~10,080 vB bare funding tx
    change = in_sats - amount_sats - fee
    _, change_spk = node.new_spk("legacy_fund_change", "bech32")

    raw = bytearray(struct.pack("<i", 2))
    raw += b"\x01" + bytes.fromhex(u["txid"])[::-1] + struct.pack("<I", u["vout"]) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
    raw += b"\x02"
    raw += struct.pack("<q", amount_sats) + varint_fn(len(spk)) + spk
    raw += struct.pack("<q", change) + varint_fn(len(change_spk)) + change_spk
    raw += struct.pack("<I", 0)

    signed = node.call("signrawtransactionwithwallet", raw.hex())
    assert signed["complete"], "wallet failed to sign bare legacy funding tx"
    fund_hex = signed["hex"]
    relay_res = node.relay(fund_hex)
    block = node.mine(fund_hex)
    assert block is not None, "Core 31.1 consensus rejected bare legacy funding tx"
    tx = parse_tx_fn(bytes.fromhex(fund_hex))
    return tx.txid(), 0, bytes.fromhex(fund_hex), relay_res, block


def search_legacy_four_portable(lf, ls, lock, outpoint: tuple[str, int], outputs: list[tuple[int, bytes]], locktime: int = 500_000_000):
    """Cross-platform single-process search for legacy_four.Lock (works on Windows & Linux without fork)."""
    sc_strip = lf.strip_separators
    pre = ls._Pre(outpoint, outputs)
    codeX = sc_strip(lock.script)
    codeY = sc_strip(lock.script[lock.seps[0][1] :])
    hX = pre.state(len(codeX)); hX.update(codeX)
    hY = pre.state(len(codeY)); hY.update(codeY)
    keys, meta = lock.table(0)
    ls._init({"hX": hX, "hY": hY, "D0": lock.D[0], "outs": pre.outs, "keys": keys, "meta": meta})

    t0 = time.perf_counter()
    seq0 = 0
    nonce_tries = 0
    subset_tries = [0, 0, 0]
    nonces = 0
    chunk = 4096

    while True:
        seq = None
        hit = None
        while seq is None:
            seq, hit, tries = ls._search_nonce((seq0, 1, chunk, locktime))
            nonce_tries += tries
            if seq is None:
                seq0 += chunk
                if seq0 >= 0xFFFFFFF0:
                    seq0, locktime = 0, locktime + 1
        nonces += 1
        tl = pre.tail(seq, locktime)
        picks, subs, taken = [hit[0]], [], set()
        for i in (1, 2, 3):
            q = lf._subset_state(lock, i, pre, tl, taken)
            ls._init({"sub": {i: q}})
            found = None
            for c0 in range(len(q["pos"]) - q["picks"] + 1):
                got, tries = ls._search_subset((i, c0))
                subset_tries[i - 1] += tries
                if got is not None:
                    found = got
                    break
            if found is None:
                break
            subs.append(sorted(found[0]))
            picks.append(found[1][0])
            taken |= set(found[0])
        if len(subs) == 3:
            dt = time.perf_counter() - t0
            return seq, locktime, {"pick": picks, "subs": subs}, {
                "nonce_tries": nonce_tries,
                "subset_tries": subset_tries,
                "nonces": nonces,
                "seconds": round(dt, 3),
            }
        seq0 = seq + 1


def _decode_der_rs(sig_with_ht: bytes) -> tuple[int, int, int]:
    """Parse strict DER ECDSA signature + 1-byte sighash flag -> (r, s, hashtype)."""
    ht = sig_with_ht[-1]
    der = sig_with_ht[:-1]
    assert der[0] == 0x30 and der[2] == 0x02
    rlen = der[3]
    r = int.from_bytes(der[4 : 4 + rlen], "big")
    pos = 4 + rlen
    assert der[pos] == 0x02
    slen = der[pos + 1]
    s = int.from_bytes(der[pos + 2 : pos + 2 + slen], "big")
    return r, s, ht


def run_legacy_pqsb_audit(upstream_dir: Path, node: CoreNode) -> dict:
    sys.path.insert(0, str(upstream_dir))
    from qsb2 import ecc, legacy as ls, legacy_four as lf, model, script as sc
    from qsb2.tx import Input, Tx, parse_tx, varint

    checks: dict[str, bool] = {}

    def ck(name: str, ok: bool) -> None:
        checks[name] = bool(ok)
        if not ok:
            raise AssertionError(f"Check failed: {name}")

    # -------------------------------------------------------------------------
    # 1. Parameter table across all Espresso legacy_four levels (92 .. 140)
    # -------------------------------------------------------------------------
    level_table = {}
    for bits in sorted(lf.LEVELS):
        d_tup, t_tup, K, Ns = lf.LEVELS[bits]
        lk = lf.Lock.level(bits)
        figs = lk.figures()
        level_table[str(bits)] = {
            "D": list(d_tup),
            "t": list(t_tup),
            "K": K,
            "Ns": list(Ns),
            "script_bytes": len(lk.script),
            "opcount": lk.ops(),
            "classical_forgery_bits": round(figs["forgery"], 2),
            "grover_search_bound_bits": round(figs["forgery"] / 2.0, 2),
            "expected_signing_log2_tries": round(figs["log2_tries"], 2),
        }
    ck("legacy_level124_exact_9987B_199ops", level_table["124"]["script_bytes"] == 9987 and level_table["124"]["opcount"] == 199)
    ck("legacy_level140_exact_9995B_198ops", level_table["140"]["script_bytes"] == 9995 and level_table["140"]["opcount"] == 198)

    # -------------------------------------------------------------------------
    # 2. Offline verification of Espresso mainnet legacy-124-1 (MARA Pool)
    # -------------------------------------------------------------------------
    mn_dir = upstream_dir / "mainnet"
    mn_fund_hex = (mn_dir / "legacy-124-1-funding.hex").read_text().strip()
    mn_spend_hex = (mn_dir / "legacy-124-1-spend.hex").read_text().strip()
    mn_fund = parse_tx(bytes.fromhex(mn_fund_hex))
    mn_spend = parse_tx(bytes.fromhex(mn_spend_hex))
    mn_spk = mn_fund.outputs[0][1]
    ck("mainnet_legacy124_txids_match_pinned",
       mn_fund.txid() == "7a7d29122b77a77e42b7f3f2f371ceb9d34dfcf071fdf61e899c2568793c1f21"
       and mn_spend.txid() == "ec6e77343c41b96a5bd141687aabf792ef4d2dd151bb6d439701372249b445f2")
    ck("mainnet_legacy124_script_9987B_199ops", len(mn_spk) == 9987 and sc.count_ops(mn_spk) == 199)
    mn_items = [sc.push_value(o, it) for o, it in sc.parse(mn_spend.inputs[0].script_sig)]
    ck("mainnet_legacy124_scriptsig_57_items", len(mn_items) == 57)
    ck("mainnet_legacy124_model_accepts_honest", model.run(mn_spk, mn_items, mn_spend, 0, legacy=True)[0])
    mn_mut = copy.deepcopy(mn_spend)
    mn_mut.outputs = [(mn_mut.outputs[0][0] - 1, mn_mut.outputs[0][1])]
    ck("mainnet_legacy124_model_rejects_minus_1_sat", not model.run(mn_spk, mn_items, mn_mut, 0, legacy=True)[0])

    # -------------------------------------------------------------------------
    # 3. Live Core 31.1 consensus + standardness + DLP separation + CE4 audit
    #    Uses EXACT level-124 script geometry (9,987 B, 199 ops, K=206, t=(4,4,4))
    #    with REDUCED D=(59,59,59,59) for fast CPU CI execution (explicitly labeled!).
    # -------------------------------------------------------------------------
    reduced_D = (59, 59, 59, 59)
    lock = lf.Lock.level(124, D=reduced_D)
    ck("live_legacy_exact_9987B_199ops", len(lock.script) == 9987 and lock.ops() == 199)

    _, payout_spk = node.new_spk("legacy_payout", "bech32")
    _, attacker_spk = node.new_spk("legacy_attacker", "bech32")
    _, child_dest_spk = node.new_spk("legacy_child_dest", "bech32")

    fund_amount = 200_000
    spend_amount = 185_000
    ft, fi, fund_raw, r_fund, b_fund = fund_bare_script(node, lock.script, fund_amount, parse_tx, varint)
    ck("live_legacy_funding_rejected_by_std_mempool",
       (not r_fund["allowed"]) and ("scriptpubkey" in r_fund.get("reject-reason", "")))
    ck("live_legacy_funding_accepted_by_consensus", bool(b_fund))

    outputs = [(spend_amount, payout_spk)]
    seq, lt, sol, fig = search_legacy_four_portable(lf, ls, lock, (ft, fi), outputs)
    spend_tx = ls.spend_tx((ft, fi), seq, lt, outputs)
    spend_tx.inputs[0].script_sig = lock.script_sig(spend_tx, sol)
    orig_items = [sc.push_value(o, it) for o, it in sc.parse(spend_tx.inputs[0].script_sig)]
    assert len(orig_items) == 57
    ck("live_legacy_model_accepts", model.run(lock.script, orig_items, spend_tx, 0, legacy=True)[0])

    # Standard mempool rejects bare FindAndDelete spend under -acceptnonstdtxn=0
    r_spend = node.relay(spend_tx)
    ck("live_legacy_spend_rejected_by_std_mempool", not r_spend["allowed"])

    # --- 3a. DLP-break separation (4 mutations with fresh classical cosig from lock.key!) ---
    code_W = sc.strip_separators(lock.script)

    def _resign_cosig(mut_tx):
        z0 = mut_tx.legacy_digest(0, code_W)
        new_cosig = ecc.der(*ecc.sign(lock.key, z0))
        items_mut = orig_items[:-1] + [new_cosig]
        mut_tx.inputs[0].script_sig = b"".join(sc.push(x) for x in items_mut)
        return mut_tx

    mut_cases = []
    # (i) redirect recipient
    t_rcpt = copy.deepcopy(spend_tx)
    t_rcpt.outputs = [(spend_amount, attacker_spk)]
    mut_cases.append(("dlp_mutate_recipient", _resign_cosig(t_rcpt)))
    # (ii) minus 1 sat
    t_sat = copy.deepcopy(spend_tx)
    t_sat.outputs = [(spend_amount - 1, payout_spk)]
    mut_cases.append(("dlp_mutate_minus_1_sat", _resign_cosig(t_sat)))
    # (iii) locktime + 1
    t_lt = copy.deepcopy(spend_tx)
    t_lt.locktime += 1
    mut_cases.append(("dlp_mutate_locktime", _resign_cosig(t_lt)))
    # (iv) sequence + 1
    t_seq = copy.deepcopy(spend_tx)
    t_seq.inputs[0].sequence += 1
    mut_cases.append(("dlp_mutate_sequence", _resign_cosig(t_seq)))

    for mname, mtx in mut_cases:
        ck(f"live_legacy_{mname}_consensus_reject", node.mine(mtx) is None)

    # --- 3b. CE4 bare-legacy txid malleability LIVE on Core 31.1 ---
    # Attack A: Prepend OP_NOP (0x61) to scriptSig -> OP_DEPTH still 57, txid changes!
    tx_mal_nop = copy.deepcopy(spend_tx)
    tx_mal_nop.inputs[0].script_sig = b"\x61" + spend_tx.inputs[0].script_sig
    ck("ce4_op_nop_changes_txid", tx_mal_nop.txid() != spend_tx.txid())
    r_mal_nop = node.relay(tx_mal_nop)
    b_mal_nop = node.mine(tx_mal_nop)
    ck("ce4_op_nop_rejected_by_std_mempool", not r_mal_nop["allowed"])
    ck("ce4_op_nop_accepted_by_core31_consensus", bool(b_mal_nop))

    # Build a presigned child spending the ORIGINAL honest spend_tx.txid() -> prove it FAILS once malleated parent mines!
    # Spend spend_tx output 0 (wallet P2WPKH) to child_dest_spk
    child_raw = bytearray(struct.pack("<i", 2))
    child_raw += b"\x01" + bytes.fromhex(spend_tx.txid())[::-1] + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
    child_raw += b"\x01"
    child_raw += struct.pack("<q", spend_amount - 2_000) + varint(len(child_dest_spk)) + child_dest_spk
    child_raw += struct.pack("<I", 0)
    signed_child = node.call(
        "signrawtransactionwithwallet",
        child_raw.hex(),
        [{"txid": spend_tx.txid(), "vout": 0, "scriptPubKey": payout_spk.hex(), "amount": spend_amount / 1e8}],
    )
    assert signed_child["complete"]
    # While tx_mal_nop is confirmed, presigned child referencing spend_tx.txid() is REJECTED by consensus!
    ck("ce4_presigned_child_broken_by_op_nop_malleation", node.mine(signed_child["hex"]) is None)
    node.invalidate(b_mal_nop)

    # Attack B: Prepend OP_1 OP_DROP (0x51 0x75) -> OP_DEPTH still 57, txid changes!
    tx_mal_drop = copy.deepcopy(spend_tx)
    tx_mal_drop.inputs[0].script_sig = b"\x51\x75" + spend_tx.inputs[0].script_sig
    ck("ce4_op1_opdrop_changes_txid", tx_mal_drop.txid() != spend_tx.txid())
    b_mal_drop = node.mine(tx_mal_drop)
    ck("ce4_op1_opdrop_accepted_by_core31_consensus", bool(b_mal_drop))
    node.invalidate(b_mal_drop)

    # Attack C: High-S ECDSA cosig malleation (push-only! Would survive even a SIGPUSHONLY rule!)
    r_c, s_c, ht_c = _decode_der_rs(orig_items[-1])
    high_s_c = ecc.N - s_c
    assert high_s_c > ecc.N // 2
    high_s_cosig = ecc.der(r_c, high_s_c, hashtype=ht_c)
    tx_mal_highs = copy.deepcopy(spend_tx)
    tx_mal_highs.inputs[0].script_sig = b"".join(sc.push(x) for x in (orig_items[:-1] + [high_s_cosig]))
    ck("ce4_high_s_cosig_changes_txid", tx_mal_highs.txid() != spend_tx.txid())
    b_mal_highs = node.mine(tx_mal_highs)
    ck("ce4_high_s_cosig_pushonly_accepted_by_core31_consensus", bool(b_mal_highs))
    ck("ce4_presigned_child_broken_by_high_s_malleation", node.mine(signed_child["hex"]) is None)
    node.invalidate(b_mal_highs)

    # Positive control: Confirm ORIGINAL honest spend_tx, then confirm presigned child!
    b_honest = node.mine(spend_tx)
    ck("live_legacy_honest_spend_accepted_by_consensus", bool(b_honest))
    b_child = node.mine(signed_child["hex"])
    ck("live_legacy_presigned_child_succeeds_without_malleation", bool(b_child))

    return {
        "schema": "jb-pqvm-04-legacy-pqsb-audit-v1",
        "checks": checks,
        "level_table": level_table,
        "mainnet_legacy_124_1": {
            "funding_txid": mn_fund.txid(),
            "spend_txid": mn_spend.txid(),
            "script_bytes": len(mn_spk),
            "opcount": sc.count_ops(mn_spk),
            "spend_bytes": len(mn_spend.serialize()),
            "scriptsig_items": len(mn_items),
            "model_accepts_honest": True,
            "model_rejects_minus_1_sat": True,
        },
        "live_core31_audit": {
            "fixture_label": "REDUCED_D_FOR_CPU_CI (D=(59,59,59,59), exact level-124 9,987B / 199-op geometry)",
            "script_bytes": len(lock.script),
            "opcount": lock.ops(),
            "funding_txid": ft,
            "funding_bytes": len(fund_raw),
            "funding_mempool_reason": r_fund.get("reject-reason", ""),
            "funding_block": b_fund,
            "spend_txid": spend_tx.txid(),
            "spend_bytes": len(spend_tx.serialize()),
            "spend_mempool_reason": r_spend.get("reject-reason", ""),
            "spend_search": fig,
            "honest_spend_block": b_honest,
            "presigned_child_block": b_child,
            "ce4_malleation_vectors": {
                "op_nop_prefix_txid": tx_mal_nop.txid(),
                "op_nop_consensus_accepted": bool(b_mal_nop),
                "op_nop_breaks_presigned_child": True,
                "op1_opdrop_prefix_txid": tx_mal_drop.txid(),
                "op1_opdrop_consensus_accepted": bool(b_mal_drop),
                "high_s_cosig_txid": tx_mal_highs.txid(),
                "high_s_cosig_pushonly_consensus_accepted": bool(b_mal_highs),
                "high_s_cosig_breaks_presigned_child": True,
            },
        },
        "conclusion": (
            "Bare Legacy PQSB (legacy_four.py) reaches 124-140 bit classical (~62-70 bit Grover) binding "
            "via single-miner opt-in under unmodified Core 31.1 consensus, completely independent of ECDSA DLP. "
            "However, THREE live Core 31.1 consensus malleation vectors (OP_NOP prefix, OP_1 OP_DROP prefix, "
            "and push-only high-S cosig) mutate txid without breaking script validity (including OP_DEPTH==57), "
            "breaking any presigned child tx (CE4). Therefore Legacy PQSB MUST be confined to terminal leaf / "
            "vault-at-rest outputs with zero presigned children."
        ),
    }


if __name__ == "__main__":
    upstream = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ["PQSB_APP_DIR"]).resolve()
    node = CoreNode(port=18882, acceptnonstdtxn=0, extra=("-connect=0",))
    try:
        res = run_legacy_pqsb_audit(upstream, node)
        print(json.dumps(res, indent=2))
    finally:
        node.stop()
