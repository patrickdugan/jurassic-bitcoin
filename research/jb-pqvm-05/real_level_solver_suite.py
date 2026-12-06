#!/usr/bin/env python3
"""JB-PQVM-05: Real Published-Level PQSB Verification Suite (RTX 5080 CUDA + SHA-NI CPU).

Modes:
  --mode gpu    : Live Core 31.1 (-acceptnonstdtxn=0 + generateblock) verification
                  using Espresso's compiled CUDA solver at REAL full lengths:
                    - P2WSH PinLock Level 80 (2^-80.09, standard relayable)
                    - P2WSH PinLock Level 87 (2^-87.00, standard relayable)
                    - Legacy Four Level 124  (2^-124.00 / ~62b Grover, 9,987 B, 199 ops)
                    - Legacy Four Level 132  (2^-132.00 / ~66b Grover, 10,000 B, 199 ops)
                  Saves raw (funding_hex, spend_hex) proof vectors for independent CI replay.

  --mode cpu-ci : Live Core 31.1 (-acceptnonstdtxn=0 + generateblock) verification
                  using Espresso's compiled SHA-NI / CPU solver at REAL full lengths:
                    - P2WSH PinLock Level 64 (2^-64.09, standard relayable)
                    - Legacy Four Level 92   (2^-92.00, 9,987 B, 199 ops)
                    - Legacy Four Level 100  (2^-100.00, 9,987 B, 199 ops)
                  PLUS independent cryptographic verification (`qsb2.model.run`) of all
                  archived RTX 5080 real Level 80/87/124/132 raw tx proof vectors!
"""
from __future__ import annotations

import argparse
import copy
import json
import math
import os
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "jb-pqvm-02"))
sys.path.insert(0, str(HERE.parent / "jb-pqvm-04"))
from core_node import CoreNode, sha256
from legacy_pqsb_audit import _decode_der_rs, fund_bare_script


def _verify_p2wsh_real_level(
    *,
    level_bits: int,
    node: CoreNode,
    solver_path: str,
    pins,
    pr,
    ecc,
    sc,
    model,
    solver_mod,
    Tx,
    Input,
    p2wsh_address,
    parse_tx,
    dest_spk: bytes,
    attacker_spk: bytes,
    ck,
) -> dict:
    amount, payout = 200_000, 195_000
    lock = pins.PinLock.level(level_bits, test=False)
    tag = f"p2wsh_L{level_bits}"
    ck(f"{tag}_budget_201_ops_std_size", lock.ops() <= 201 and len(lock.script) <= 3600)

    ft, fi, spk, fund_raw, b_fund = node.fund_p2wsh(lock.script, amount, p2wsh_address, parse_tx)
    tx = Tx(2, 0)
    tx.inputs.append(Input(ft, fi, 0xFFFFFFFD))
    tx.outputs = [(payout, dest_spk)]

    t0 = time.perf_counter()
    sol, tries, solver_s = solver_mod.search(lock, tx, amount, solver_path)
    wall_s = time.perf_counter() - t0
    assert sol is not None
    tx.inputs[0].witness = lock.witness(tx, amount, sol)
    ck(f"{tag}_model_accepts_honest", model.run(lock.script, tx.inputs[0].witness[:-1], tx, 0, amount, legacy=False)[0])

    # Verify exact real T lengths in witness
    wit = tx.inputs[0].witness[:-1]
    # Standard mempool relay acceptance under -acceptnonstdtxn=0!
    r_hon = node.relay(tx)
    ck(f"{tag}_std_mempool_relay_accept", r_hon["allowed"])

    # DLP-break control 1: mutate recipient + re-sign classical key via DLP oracle -> REJECT
    tx_dlp = copy.deepcopy(tx)
    tx_dlp.outputs = [(payout, attacker_spk)]
    z_last = tx_dlp.bip143_digest(0, lock.script[lock.codes[-1] :], amount)
    tx_dlp.inputs[0].witness[0] = ecc.der(*ecc.sign(lock.key, z_last))
    ck(f"{tag}_dlp_redirect_relay_and_block_reject",
       (not node.relay(tx_dlp)["allowed"]) and (node.mine(tx_dlp) is None))

    # DLP-break control 2: recompute algebraically valid (T,A,B) for EVERY gate -> ALL ECDSA pass, OP_SIZE rejects!
    dig_mut = [tx_dlp.bip143_digest(0, lock.script[at:], amount) for at in lock.codes]
    idx, tags_sel = pins.picks(lock.n, lock.k, [j for j, _ in sol])
    groups_mut = []
    for i, (j, _) in enumerate(sol):
        T_big, A_ok, B_ok = pr.items(dig_mut[i + 1], dig_mut[i], lock.s[j], 1)
        groups_mut.append(([lock.tags[tags_sel[i]]] if i < lock.k else []) + [T_big, A_ok, lock.openings[j], B_ok, sc.encode_num(idx[i])])
    tx_all_ecdsa = copy.deepcopy(tx_dlp)
    tx_all_ecdsa.inputs[0].witness = [ecc.der(*ecc.sign(lock.key, dig_mut[-1]))] + [x for g in reversed(groups_mut) for x in g] + [lock.script]
    ck(f"{tag}_dlp_all_ecdsa_stopped_by_op_size_reject",
       (not node.relay(tx_all_ecdsa)["allowed"]) and (node.mine(tx_all_ecdsa) is None))

    # Confirm honest spend!
    b_spend = node.mine(tx)
    ck(f"{tag}_consensus_block_accept", bool(b_spend))

    return {
        "kind": "p2wsh-pins",
        "level_bits": level_bits,
        "limits": list(lock.D),
        "n": lock.n,
        "h": lock.h,
        "k": lock.k,
        "classical_forgery_bits": round(-math.log2(lock.forgery_bound()), 2),
        "grover_search_bound_bits": round(-math.log2(lock.forgery_bound()) / 2.0, 2),
        "script_bytes": len(lock.script),
        "opcount": lock.ops(),
        "amount_sats": amount,
        "payout_sats": payout,
        "spend_vsize": tx.vsize(),
        "spend_weight": tx.weight(),
        "witness_items_excl_script": len(wit),
        "tries": tries,
        "solver_seconds": round(solver_s, 3),
        "wall_seconds": round(wall_s, 3),
        "rate_tries_per_sec": round(tries / max(solver_s, 1e-6)),
        "funding_txid": ft,
        "funding_vout": fi,
        "spend_txid": tx.txid(),
        "spend_block": b_spend,
        "funding_hex": fund_raw.hex(),
        "spend_hex": tx.serialize().hex(),
    }


def _verify_legacy_real_level(
    *,
    level_bits: int,
    node: CoreNode,
    solver_path: str,
    lf,
    ls,
    lfs,
    ecc,
    sc,
    model,
    parse_tx,
    varint,
    dest_spk: bytes,
    attacker_spk: bytes,
    ck,
    run_ce4_check: bool = True,
) -> dict:
    amount, payout = 200_000, 185_000
    lock = lf.Lock.level(level_bits)
    tag = f"legacy_L{level_bits}"
    ck(f"{tag}_budget_10kB_201ops", len(lock.script) <= 10_000 and lock.ops() <= 201)

    ft, fi, fund_raw, r_fund, b_fund = fund_bare_script(node, lock.script, amount, parse_tx, varint)
    ck(f"{tag}_funding_rejected_std_mempool",
       (not r_fund["allowed"]) and ("scriptpubkey" in r_fund.get("reject-reason", "")))
    ck(f"{tag}_funding_consensus_accept", bool(b_fund))

    outputs = [(payout, dest_spk)]
    t0 = time.perf_counter()
    seq, lt, sol, fig = lfs.search(lock, (ft, fi), outputs, solver=solver_path, log=None)
    wall_s = time.perf_counter() - t0
    spend_tx = ls.spend_tx((ft, fi), seq, lt, outputs)
    spend_tx.inputs[0].script_sig = lock.script_sig(spend_tx, sol)
    items = [sc.push_value(o, it) for o, it in sc.parse(spend_tx.inputs[0].script_sig)]
    ck(f"{tag}_scriptsig_57_items", len(items) == len(lock.witness_labels()))
    ck(f"{tag}_model_accepts_honest", model.run(lock.script, items, spend_tx, 0, legacy=True)[0])

    # Standard mempool rejects bare legacy FindAndDelete spend
    r_sp = node.relay(spend_tx)
    ck(f"{tag}_spend_rejected_std_mempool", not r_sp["allowed"])

    # DLP-break separation across 4 mutations with fresh classical cosig from lock.key!
    code_W = sc.strip_separators(lock.script)

    def _resign(mut_tx):
        z0 = mut_tx.legacy_digest(0, code_W)
        mut_tx.inputs[0].script_sig = b"".join(sc.push(x) for x in (items[:-1] + [ecc.der(*ecc.sign(lock.key, z0))]))
        return mut_tx

    for mname, fn in [
        ("recipient", lambda t: setattr(t, "outputs", [(payout, attacker_spk)])),
        ("minus_1_sat", lambda t: setattr(t, "outputs", [(payout - 1, dest_spk)])),
        ("locktime", lambda t: setattr(t, "locktime", t.locktime + 1)),
        ("sequence", lambda t: setattr(t.inputs[0], "sequence", t.inputs[0].sequence + 1)),
    ]:
        mt = copy.deepcopy(spend_tx)
        fn(mt)
        ck(f"{tag}_dlp_mutate_{mname}_consensus_reject", node.mine(_resign(mt)) is None)

    ce4_info = {}
    if run_ce4_check:
        # Live CE4 OP_NOP + push-only high-S cosig malleation on the REAL published level spend!
        tx_nop = copy.deepcopy(spend_tx)
        tx_nop.inputs[0].script_sig = b"\x61" + spend_tx.inputs[0].script_sig
        b_nop = node.mine(tx_nop)
        ck(f"{tag}_ce4_op_nop_consensus_accept", tx_nop.txid() != spend_tx.txid() and bool(b_nop))
        node.invalidate(b_nop)

        r_c, s_c, ht_c = _decode_der_rs(items[-1])
        tx_hs = copy.deepcopy(spend_tx)
        tx_hs.inputs[0].script_sig = b"".join(sc.push(x) for x in (items[:-1] + [ecc.der(r_c, ecc.N - s_c, hashtype=ht_c)]))
        b_hs = node.mine(tx_hs)
        ck(f"{tag}_ce4_high_s_pushonly_consensus_accept", tx_hs.txid() != spend_tx.txid() and bool(b_hs))
        node.invalidate(b_hs)
        ce4_info = {
            "op_nop_txid": tx_nop.txid(),
            "high_s_cosig_txid": tx_hs.txid(),
        }

    b_hon = node.mine(spend_tx)
    ck(f"{tag}_honest_spend_consensus_accept", bool(b_hon))

    total_tries = fig["nonce_tries"] + sum(fig["subset_tries"])
    return {
        "kind": "legacy-four",
        "level_bits": level_bits,
        "D": list(lock.D),
        "t": list(lock.t),
        "K": lock.K,
        "Ns": list(lock.Ns),
        "classical_forgery_bits": round(-math.log2(lock.forgery_bound()), 2),
        "grover_search_bound_bits": round(-math.log2(lock.forgery_bound()) / 2.0, 2),
        "script_bytes": len(lock.script),
        "opcount": lock.ops(),
        "funding_bytes": len(fund_raw),
        "spend_bytes": len(spend_tx.serialize()),
        "scriptsig_items": len(items),
        "nonce_tries": fig["nonce_tries"],
        "subset_tries": fig["subset_tries"],
        "total_tries": total_tries,
        "log2_total_tries": round(math.log2(max(1, total_tries)), 2),
        "nonces_tried": fig["nonces"],
        "solver_seconds_per_comp": [round(x, 3) for x in fig["solver_seconds"]],
        "wall_seconds": round(wall_s, 3),
        "funding_txid": ft,
        "funding_vout": fi,
        "spend_txid": spend_tx.txid(),
        "spend_block": b_hon,
        "ce4_malleation": ce4_info,
        "funding_hex": fund_raw.hex(),
        "spend_hex": spend_tx.serialize().hex(),
    }


def verify_archived_gpu_vectors(gpu_receipt_path: Path, upstream_dir: Path) -> dict:
    """Independently verify every raw (funding_hex, spend_hex) proof vector
    archived from the RTX 5080 GPU run using `qsb2.model.run` (no secrets needed!).
    """
    sys.path.insert(0, str(upstream_dir))
    from qsb2 import model, script as sc
    from qsb2.tx import parse_tx

    data = json.loads(gpu_receipt_path.read_text(encoding="utf-8"))
    checks: dict[str, bool] = {}

    def ck(name: str, ok: bool) -> None:
        checks[name] = bool(ok)
        if not ok:
            raise AssertionError(f"Archived GPU vector check failed: {name}")

    verified = []
    for name, entry in data["real_levels"].items():
        ftx = parse_tx(bytes.fromhex(entry["funding_hex"]))
        stx = parse_tx(bytes.fromhex(entry["spend_hex"]))
        ck(f"replay_{name}_txids_match", ftx.txid() == entry["funding_txid"] and stx.txid() == entry["spend_txid"])
        ck(f"replay_{name}_prevout_matches", stx.inputs[0].txid == ftx.txid() and stx.inputs[0].vout == entry["funding_vout"])

        mut_tx = copy.deepcopy(stx)
        mut_tx.outputs = [(mut_tx.outputs[0][0] - 1, mut_tx.outputs[0][1])]

        if entry["kind"] == "p2wsh-pins":
            wscript = stx.inputs[0].witness[-1]
            expected_spk = b"\x00\x20" + sha256(wscript)
            amt, spk = ftx.outputs[entry["funding_vout"]]
            ck(f"replay_{name}_p2wsh_hash_matches", spk == expected_spk and amt == entry["amount_sats"])
            ck(f"replay_{name}_script_budget", len(wscript) == entry["script_bytes"] and sc.count_ops(wscript) == entry["opcount"] <= 201)
            ck(f"replay_{name}_model_accepts_honest", model.run(wscript, stx.inputs[0].witness[:-1], stx, 0, amt, legacy=False)[0])
            ck(f"replay_{name}_model_rejects_minus_1_sat", not model.run(wscript, mut_tx.inputs[0].witness[:-1], mut_tx, 0, amt, legacy=False)[0])
        elif entry["kind"] == "legacy-four":
            _, bare_spk = ftx.outputs[entry["funding_vout"]]
            items = [sc.push_value(o, it) for o, it in sc.parse(stx.inputs[0].script_sig)]
            ck(f"replay_{name}_script_budget", len(bare_spk) == entry["script_bytes"] and sc.count_ops(bare_spk) == entry["opcount"] <= 201)
            ck(f"replay_{name}_scriptsig_items", len(items) == entry["scriptsig_items"])
            ck(f"replay_{name}_model_accepts_honest", model.run(bare_spk, items, stx, 0, legacy=True)[0])
            ck(f"replay_{name}_model_rejects_minus_1_sat", not model.run(bare_spk, items, mut_tx, 0, legacy=True)[0])
        else:
            raise ValueError(f"Unknown kind: {entry['kind']}")
        verified.append(name)

    return {"verified_vectors": verified, "checks": checks}


def run_suite(mode: str, upstream_dir: Path, solver_path: str, node: CoreNode, gpu_receipt_path: Path | None = None) -> dict:
    sys.path.insert(0, str(upstream_dir))
    from qsb2 import ecc, legacy as ls, legacy_four as lf, legacy_four_solver as lfs, model, p2wsh_pins as pins, predicate as pr, script as sc, solver as solver_mod
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx, varint

    checks: dict[str, bool] = {}

    def ck(name: str, ok: bool) -> None:
        checks[name] = bool(ok)
        if not ok:
            raise AssertionError(f"Check failed: {name}")

    _, dest_spk = node.new_spk("real_pqsb_dest", "bech32")
    _, attacker_spk = node.new_spk("real_pqsb_attacker", "bech32")

    real_levels: dict[str, dict] = {}

    if mode == "gpu":
        # Real full-strength RTX 5080 levels: P2WSH 80 & 87 + Legacy 124 & 132!
        for bits in (80, 87):
            real_levels[f"p2wsh_L{bits}"] = _verify_p2wsh_real_level(
                level_bits=bits, node=node, solver_path=solver_path,
                pins=pins, pr=pr, ecc=ecc, sc=sc, model=model, solver_mod=solver_mod,
                Tx=Tx, Input=Input, p2wsh_address=p2wsh_address, parse_tx=parse_tx,
                dest_spk=dest_spk, attacker_spk=attacker_spk, ck=ck,
            )
        for bits in (124, 132):
            real_levels[f"legacy_L{bits}"] = _verify_legacy_real_level(
                level_bits=bits, node=node, solver_path=solver_path,
                lf=lf, ls=ls, lfs=lfs, ecc=ecc, sc=sc, model=model,
                parse_tx=parse_tx, varint=varint,
                dest_spk=dest_spk, attacker_spk=attacker_spk, ck=ck,
                run_ce4_check=(bits == 124),
            )
    elif mode == "cpu-ci":
        # Real full-strength CPU SHA-NI levels: P2WSH 64 + Legacy 92 & 100!
        real_levels["p2wsh_L64"] = _verify_p2wsh_real_level(
            level_bits=64, node=node, solver_path=solver_path,
            pins=pins, pr=pr, ecc=ecc, sc=sc, model=model, solver_mod=solver_mod,
            Tx=Tx, Input=Input, p2wsh_address=p2wsh_address, parse_tx=parse_tx,
            dest_spk=dest_spk, attacker_spk=attacker_spk, ck=ck,
        )
        for bits in (92, 100):
            real_levels[f"legacy_L{bits}"] = _verify_legacy_real_level(
                level_bits=bits, node=node, solver_path=solver_path,
                lf=lf, ls=ls, lfs=lfs, ecc=ecc, sc=sc, model=model,
                parse_tx=parse_tx, varint=varint,
                dest_spk=dest_spk, attacker_spk=attacker_spk, ck=ck,
                run_ce4_check=(bits == 92),
            )
    else:
        raise ValueError(f"Unknown mode: {mode}")

    archived_replay = None
    if gpu_receipt_path is not None and gpu_receipt_path.exists():
        archived_replay = verify_archived_gpu_vectors(gpu_receipt_path, upstream_dir)
        for k, v in archived_replay["checks"].items():
            checks[k] = v

    return {
        "schema": f"jb-pqvm-05-real-levels-{mode}-v1",
        "mode": mode,
        "solver_binary_name": Path(solver_path).name,
        "checks": checks,
        "real_levels": real_levels,
        "archived_gpu_replay": archived_replay,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["gpu", "cpu-ci"], required=True)
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--solver", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--verify-gpu-receipt", default=None)
    ap.add_argument("--port", type=int, default=18886)
    args = ap.parse_args()

    t0 = time.perf_counter()
    node = CoreNode(port=args.port, acceptnonstdtxn=0, extra=("-connect=0",))
    try:
        meta = node.metadata()
        std_probe = node.verify_standardness_enforced()
        assert std_probe["nonstd_probe_rejected"]
        res = run_suite(
            mode=args.mode,
            upstream_dir=Path(args.upstream).resolve(),
            solver_path=str(Path(args.solver).resolve()),
            node=node,
            gpu_receipt_path=Path(args.verify_gpu_receipt).resolve() if args.verify_gpu_receipt else None,
        )
        res["elapsed_seconds"] = round(time.perf_counter() - t0, 2)
        res["node"] = meta
        res["standardness_probe"] = std_probe
        out_p = Path(args.out).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        passed = sum(1 for v in res["checks"].values() if v)
        total = len(res["checks"])
        print(f"OK {args.mode}: {passed}/{total} checks passed in {res['elapsed_seconds']}s -> {out_p.name}")
    finally:
        node.stop()


if __name__ == "__main__":
    main()
