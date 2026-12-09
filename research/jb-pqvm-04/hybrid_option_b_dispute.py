#!/usr/bin/env python3
"""JB-PQVM-04: Strongest Achievable Stock-Consensus Miner-Opt-In Hybrid Dispute Graph.

Combines:
  1. Non-terminal dispute graph: JB-PQVM-03 Design B canonical two-choice P2WSH
     claim-isolated graph (U_reserve -> U_assert_A | U_assert_B) with SIX
     independent real-length (58, 59*7) PQSB pools + 240-sat P2A CPFP anchor.
     100% standard-relayable under -acceptnonstdtxn=0 during the time-critical
     CSV(delta) dispute window, and SegWit txid-immune to CE4 malleation.
  2. Direct-to-legacy negative control: proves that routing DisproveTx directly
     into a 9,987 B bare Legacy PQSB output causes -acceptnonstdtxn=0 mempool
     rejection (`scriptpubkey`), creating a time-critical miner dependency inside
     the CSV(delta) window.
  3. Two-stage standard-relay dispute -> asynchronous terminal 124-bit Legacy PQSB
     vault (U_safe_p2wsh -> SweepToVaultTx -> U_vault_legacy -> VaultSpendTx):
     zero miner opt-in needed during the urgent challenge window, zero classical
     ECDSA custody fallback at rest, and zero presigned children exposed to CE4.
  4. Reorg claim-isolation proof: orphaned invalid A openings cannot frame
     confirmed valid B claim across invalidation; mature TakeTx_B confirms.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import secrets
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "jb-pqvm-02"))
sys.path.insert(0, str(HERE))

from core_node import CoreNode, sha256
from dispute_graph import (
    OP_ELSE,
    OP_ENDIF,
    OP_IF,
    P2A_SATS,
    P2A_SPK,
    _shared_pqsb_body,
    build_shared_gate_dual_pool_assert_script,
    make_lamport_keypair,
    search_pqsb_for_custom_script,
)
from legacy_pqsb_audit import search_legacy_four_portable

REAL_P2WSH_LIMITS = (58,) + (59,) * 7
POOL_N = 54
POOL_K = 6
DELTA = 6

RESERVE_SATS = 300_000
ASSERT_SATS = 295_000
SAFE_SATS = 285_000
VAULT_SATS = 250_000   # leaves ~35,000 sats fee for ~10.1 kB SweepToVaultTx
FINAL_SATS = 235_000   # leaves ~15,000 sats fee for ~1.75 kB VaultSpendTx


def build_two_choice_root_script(sc, choices: list[dict]) -> bytes:
    """Design B canonical two-choice P2WSH U_reserve (<= 201 ops, <= 3,600 B)."""
    out = bytearray()
    for i, c in enumerate(choices):
        out += bytes([OP_IF if i == 0 else OP_ELSE])
        x, y = c["bits"]
        for name in (f"Hx{x}", f"Hy{y}"):
            out += bytes([sc.OP_SHA256]) + sc.push(c["pk"][name]) + bytes([sc.OP_EQUALVERIFY])
        for commitment in reversed(c["root"].coms):
            out += sc.push(commitment)
        out += sc.push(c["root"].pub)
    out += bytes([OP_ENDIF])
    out += _shared_pqsb_body(sc, POOL_N, REAL_P2WSH_LIMITS, POOL_K, use_altstack_pub=True)
    return bytes(out)


def build_standard_pqsb_p2wsh_script(sc, lock) -> bytes:
    """Standard single-pool P2WSH PQSB script for U_safe_p2wsh (<= 201 ops, <= 3,600 B)."""
    out = bytearray()
    for commitment in reversed(lock.coms):
        out += sc.push(commitment)
    out += _shared_pqsb_body(sc, lock.n, lock.D, lock.k, use_altstack_pub=False, pub=lock.pub)
    return bytes(out)


def solve_p2wsh(lock, script, tx, amount: int, sequence: int, pr, pins, ecc, sc):
    wit, tries, dt, arr = search_pqsb_for_custom_script(
        lock=lock,
        full_script=script,
        tx=tx,
        amount=amount,
        fixed_sequence=sequence,
        pr_mod=pr,
        pins_mod=pins,
        ecc_mod=ecc,
        sc_mod=sc,
        limit=40_000_000,
    )
    return wit, {"tries": tries, "seconds": round(dt, 3), "arrangements": arr}


def run_hybrid_dispute_suite(upstream_dir: Path, node: CoreNode, *, holding_adapter=None) -> dict:
    sys.path.insert(0, str(upstream_dir))
    from qsb2 import ecc, legacy as ls, legacy_four as lf, model, p2wsh_pins as pins, predicate as pr, script as sc
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx, varint

    checks: dict[str, bool] = {}

    def ck(name: str, ok: bool) -> None:
        checks[name] = bool(ok)
        if not ok:
            raise AssertionError(f"Check failed: {name}")

    _, reimburse_spk = node.new_spk("hybrid_reimburse", "bech32")
    _, final_vault_dest_spk = node.new_spk("hybrid_vault_final", "bech32")
    _, attacker_spk = node.new_spk("hybrid_attacker", "bech32")

    # -------------------------------------------------------------------------
    # 1. Build terminal 124-bit Legacy PQSB vault (exact 9,987 B, 199 ops)
    #    Uses REDUCED_D_FOR_CPU_CI D=(59,59,59,59) for fast live spend in CI
    #    alongside exact level-124 D=(56,56,56,56) security metrics.
    # -------------------------------------------------------------------------
    vault_lock = lf.Lock.level(124, D=(59, 59, 59, 59))
    vault_spk = vault_lock.script
    ck("hybrid_terminal_vault_9987B_199ops", len(vault_spk) == 9987 and vault_lock.ops() == 199)

    # -------------------------------------------------------------------------
    # 2. Build intermediate standard-relayable P2WSH holding output U_safe_p2wsh
    #    at REAL (58, 59*7) lengths (n=64, k=6)
    # -------------------------------------------------------------------------
    if holding_adapter is None:
        safe_lock = pins.PinLock.generate(REAL_P2WSH_LIMITS, 64, POOL_K)
        safe_script = build_standard_pqsb_p2wsh_script(sc, safe_lock)
        holding_pairs = [(safe_lock, safe_script)] * 2
    else:
        holding_pairs = [holding_adapter.make(), holding_adapter.make()]
        safe_lock, safe_script = holding_pairs[0]
    holding_spks = [b"\x00\x20" + sha256(script) for _, script in holding_pairs]
    ck("hybrid_safe_p2wsh_std_budget",
       all(sc.count_ops(script) <= 201 and len(script) <= 3600 for _, script in holding_pairs))
    if holding_adapter is not None:
        ck("holding_domains_distinct", len(set(holding_spks)) == 2)

    # -------------------------------------------------------------------------
    # 3. Build JB-PQVM-03 Design B canonical two-choice dispute graph:
    #    Choice A: invalid claim (0, 0) -> U_assert_A(PK_A)
    #    Choice B: valid   claim (0, 1) -> U_assert_B(PK_B)
    #    6 independent real-length (58, 59*7) PQSB pools + safe_lock = 7 P2WSH pools!
    # -------------------------------------------------------------------------
    choices = []
    for idx_c, bits in enumerate(((0, 0), (0, 1))):
        sk, pk = make_lamport_keypair(f"JB-PQVM-04/choice-{idx_c}/".encode() + secrets.token_bytes(16))
        c = {
            "label": "A_invalid" if idx_c == 0 else "B_valid",
            "bits": bits,
            "sk": sk,
            "pk": pk,
            "root": pins.PinLock.generate(REAL_P2WSH_LIMITS, POOL_N, POOL_K),
            "release": pins.PinLock.generate(REAL_P2WSH_LIMITS, POOL_N, POOL_K),
            "recovery": pins.PinLock.generate(REAL_P2WSH_LIMITS, POOL_N, POOL_K),
        }
        c["script"] = build_shared_gate_dual_pool_assert_script(sc, pk, DELTA, c["recovery"], c["release"])
        c["spk"] = b"\x00\x20" + sha256(c["script"])
        c["openings"] = (sk[f"x{bits[0]}"], sk[f"y{bits[1]}"])
        choices.append(c)

    a, b = choices
    graph_coms = [v for c in choices for f in ("root", "release", "recovery") for v in c[f].coms]
    holding_locks = [safe_lock] if holding_adapter is None else [lock for lock, _ in holding_pairs]
    all_p2wsh_coms = graph_coms + [v for lock in holding_locks for v in lock.coms]
    ck("hybrid_seven_p2wsh_pools_pairwise_disjoint" if holding_adapter is None else
       "hybrid_eight_p2wsh_pools_pairwise_disjoint", len(set(all_p2wsh_coms)) == len(all_p2wsh_coms))
    ck("hybrid_lamport_domains_disjoint", len(set(list(a["pk"].values()) + list(b["pk"].values()))) == 8)
    ck("hybrid_distinct_successor_programs", a["spk"] != b["spk"])

    root_script = build_two_choice_root_script(sc, choices)
    ck("hybrid_root_std_budget", sc.count_ops(root_script) <= 201 and len(root_script) <= 3600)

    # Fund U_reserve via standard P2WSH
    ft_res, fi_res, res_spk, _, b_fund = node.fund_p2wsh(root_script, RESERVE_SATS, p2wsh_address, parse_tx)

    # Presign AssertTx_A, TakeTx_A, DisproveTx_A (to U_safe_p2wsh + 240-sat P2A) and AssertTx_B, TakeTx_B, DisproveTx_B
    search_stats = {}
    for i, c in enumerate(choices):
        assert_tx = Tx(2, 0)
        assert_tx.inputs.append(Input(ft_res, fi_res, 0xFFFFFFFD))
        assert_tx.outputs = [(ASSERT_SATS, c["spk"])]
        rw, rs = solve_p2wsh(c["root"], root_script, assert_tx, RESERVE_SATS, 0xFFFFFFFD, pr, pins, ecc, sc)
        x_open, y_open = c["openings"]
        assert_tx.inputs[0].witness = rw + [y_open, x_open, b"\x01" if i == 0 else b"", root_script]
        c["assert"] = assert_tx

        take_tx = Tx(2, 0)
        take_tx.inputs.append(Input(assert_tx.txid(), 0, DELTA))
        take_tx.outputs = [(SAFE_SATS, reimburse_spk)]
        tw, ts = solve_p2wsh(c["release"], c["script"], take_tx, ASSERT_SATS, DELTA, pr, pins, ecc, sc)
        take_tx.inputs[0].witness = tw + [b"", c["script"]]
        c["take"] = take_tx

        dis_tx = Tx(2, 0)
        dis_tx.inputs.append(Input(assert_tx.txid(), 0, 0xFFFFFFFD))
        dis_tx.outputs = [(SAFE_SATS, holding_spks[i]), (P2A_SATS, P2A_SPK)]
        dw, ds = solve_p2wsh(c["recovery"], c["script"], dis_tx, ASSERT_SATS, 0xFFFFFFFD, pr, pins, ecc, sc)
        c["dis_tx_tpl"] = dis_tx
        c["dis_wit"] = dw
        search_stats[c["label"]] = {"assert": rs, "take": ts, "disprove": ds}

    if holding_adapter is not None:
        holding_adapter.register(choices, holding_pairs, SAFE_SATS, graph_coms)
    ck("hybrid_distinct_assert_txids", a["assert"].txid() != b["assert"].txid())
    ck("hybrid_same_reserve_outpoint", a["assert"].inputs[0].outpoint() == b["assert"].inputs[0].outpoint())

    # -------------------------------------------------------------------------
    # 4. Direct-to-Legacy Standardness Audit (Negative Control)
    #    Show why putting 9,987-B bare Legacy PQSB directly on DisproveTx
    #    breaks public P2P mempool relay during the urgent CSV(delta) window!
    # -------------------------------------------------------------------------
    # Build a separate fresh U_assert_direct_ctrl (one-shot) to test DisproveTx -> U_vault_legacy directly
    lk_direct_dis = pins.PinLock.generate((59,) * 8, POOL_N, POOL_K)  # fast control fixture
    lk_direct_rel = pins.PinLock.generate((59,) * 8, POOL_N, POOL_K)
    direct_script = build_shared_gate_dual_pool_assert_script(sc, a["pk"], DELTA, lk_direct_dis, lk_direct_rel)
    ft_dir, fi_dir, _, _, _ = node.fund_p2wsh(direct_script, ASSERT_SATS, p2wsh_address, parse_tx)
    direct_dis_tx = Tx(2, 0)
    direct_dis_tx.inputs.append(Input(ft_dir, fi_dir, 0xFFFFFFFD))
    direct_dis_tx.outputs = [(VAULT_SATS, vault_spk)]  # direct bare 9,987-B legacy output!
    dw_dir, _ = solve_p2wsh(lk_direct_dis, direct_script, direct_dis_tx, ASSERT_SATS, 0xFFFFFFFD, pr, pins, ecc, sc)
    direct_dis_tx.inputs[0].witness = dw_dir + [b"", a["openings"][0], a["openings"][1], b"\x01", direct_script]
    r_direct_dis = node.relay(direct_dis_tx)
    ck("direct_to_legacy_disprove_rejected_by_std_mempool",
       (not r_direct_dis["allowed"]) and ("scriptpubkey" in r_direct_dis.get("reject-reason", "")))
    b_direct_dis = node.mine(direct_dis_tx)
    ck("direct_to_legacy_disprove_accepted_by_consensus", bool(b_direct_dis))

    # -------------------------------------------------------------------------
    # 5. Stage 1 (Urgent Dispute Window): 100% Standard-Relayable Dispute + P2A CPFP!
    #    Verify BOTH competing claims pass -acceptnonstdtxn=0 before mining A!
    # -------------------------------------------------------------------------
    r_aa = node.relay(a["assert"])
    r_ab_pre = node.relay(b["assert"])
    ck("stage1_invalid_assert_A_std_relay_accept", r_aa["allowed"])
    ck("stage1_valid_assert_B_std_relay_accept_pre_conflict", r_ab_pre["allowed"])
    b_aa = node.mine(a["assert"])
    ck("stage1_invalid_assert_A_mined", bool(b_aa))
    ck("stage1_competing_assert_B_consensus_reject", node.mine(b["assert"]) is None)

    # Zero-secret challenger extracts A's invalid (0,0) openings directly from confirmed block!
    raw_aa = bytes.fromhex(node.call("getrawtransaction", a["assert"].txid(), False, b_aa))
    parsed_aa = parse_tx(raw_aa)
    ex_y_a, ex_x_a = parsed_aa.inputs[0].witness[-4], parsed_aa.inputs[0].witness[-3]
    ck("stage1_challenger_extracts_invalid_A_from_block",
       sha256(ex_x_a) == a["pk"]["Hx0"] and sha256(ex_y_a) == a["pk"]["Hy0"])

    disprove_a = copy.deepcopy(a["dis_tx_tpl"])
    disprove_a.inputs[0].witness = a["dis_wit"] + [b"", ex_x_a, ex_y_a, b"\x01", a["script"]]

    # Anti-front-running DLP test: attacker with DLP oracle (a["recovery"].key) tries to redirect DisproveTx_A
    frontrun_a = copy.deepcopy(disprove_a)
    frontrun_a.outputs = [(SAFE_SATS, attacker_spk), (P2A_SATS, P2A_SPK)]
    codes_a = [0] + sc.separators_after(a["script"])
    z_a_last = frontrun_a.bip143_digest(0, a["script"][codes_a[-1] :], ASSERT_SATS)
    frontrun_a.inputs[0].witness[0] = ecc.der(*ecc.sign(a["recovery"].key, z_a_last))
    ck("stage1_dlp_frontrun_disprove_A_relay_and_block_reject",
       (not node.relay(frontrun_a)["allowed"]) and (node.mine(frontrun_a) is None))

    # Build 1p1c P2A CPFP child sponsoring DisproveTx_A through standard mempool!
    utxos = [u for u in node.call("listunspent") if u["spendable"] and int(round(u["amount"] * 1e8)) > 50_000]
    u_fee = utxos[0]
    fee_in_sats = int(round(u_fee["amount"] * 1e8))
    _, fee_chg_spk = node.new_spk("hybrid_cpfp_chg", "bech32")
    cpfp_fee = 15_000
    cpfp_raw = bytearray(struct.pack("<i", 2))
    cpfp_raw += b"\x02"
    cpfp_raw += bytes.fromhex(disprove_a.txid())[::-1] + struct.pack("<I", 1) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
    cpfp_raw += bytes.fromhex(u_fee["txid"])[::-1] + struct.pack("<I", u_fee["vout"]) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
    cpfp_raw += b"\x01"
    cpfp_raw += struct.pack("<q", fee_in_sats + P2A_SATS - cpfp_fee) + varint(len(fee_chg_spk)) + fee_chg_spk
    cpfp_raw += struct.pack("<I", 0)
    signed_cpfp = node.call(
        "signrawtransactionwithwallet",
        cpfp_raw.hex(),
        [{"txid": disprove_a.txid(), "vout": 1, "scriptPubKey": P2A_SPK.hex(), "amount": P2A_SATS / 1e8}],
    )
    pkg_res = node.submit_package([disprove_a.serialize().hex(), signed_cpfp["hex"]])
    ck("stage1_disprove_A_to_safe_p2wsh_p2a_package_std_accept", pkg_res.get("package_msg") == "success")
    b_dis_a = node.mine_many([disprove_a.serialize().hex(), signed_cpfp["hex"]])
    ck("stage1_disprove_A_and_cpfp_mined_before_csv", bool(b_dis_a))

    # Advance CSV(delta) -> invalid TakeTx_A permanently excluded!
    node.mine_empty(DELTA)
    ck("stage1_invalid_take_A_permanently_excluded", node.mine(a["take"]) is None)

    # -------------------------------------------------------------------------
    # 6. Stage 2 (Asynchronous Miner-Opt-In Terminal Sweep):
    #    U_safe_p2wsh (real 63-bit P2WSH) -> SweepToVaultTx -> U_vault_legacy
    #    (9,987 B, 199 ops, 124-bit classical / ~62-bit Grover) -> VaultSpendTx!
    # -------------------------------------------------------------------------
    sweep_tx = Tx(2, 0)
    sweep_tx.inputs.append(Input(disprove_a.txid(), 0, 0xFFFFFFFD))
    sweep_tx.outputs = [(VAULT_SATS, vault_spk)]
    if holding_adapter is None:
        sw_wit, sw_stats = solve_p2wsh(safe_lock, safe_script, sweep_tx, SAFE_SATS, 0xFFFFFFFD, pr, pins, ecc, sc)
        sweep_tx.inputs[0].witness = sw_wit + [safe_script]
    else:
        sw_stats = holding_adapter.sign(node, sweep_tx, safe_lock, safe_script,
                                        disprove_a.txid(), VAULT_SATS, vault_spk)
    r_sweep = node.relay(sweep_tx)
    ck("stage2_sweep_to_legacy_vault_rejected_by_std_mempool",
       (not r_sweep["allowed"]) and ("scriptpubkey" in r_sweep.get("reject-reason", "")))
    b_sweep = node.mine(sweep_tx)
    ck("stage2_sweep_to_legacy_vault_accepted_by_consensus", bool(b_sweep))
    if holding_adapter is not None:
        holding_adapter.confirmed(sweep_tx)

    # Now spend terminal U_vault_legacy via miner-direct VaultSpendTx!
    vault_outputs = [(FINAL_SATS, final_vault_dest_spk)]
    v_seq, v_lt, v_sol, v_fig = search_legacy_four_portable(lf, ls, vault_lock, (sweep_tx.txid(), 0), vault_outputs)
    vault_spend_tx = ls.spend_tx((sweep_tx.txid(), 0), v_seq, v_lt, vault_outputs)
    vault_spend_tx.inputs[0].script_sig = vault_lock.script_sig(vault_spend_tx, v_sol)
    v_items = [sc.push_value(o, it) for o, it in sc.parse(vault_spend_tx.inputs[0].script_sig)]
    ck("stage2_vault_spend_model_accepts", model.run(vault_spk, v_items, vault_spend_tx, 0, legacy=True)[0])
    r_vspend = node.relay(vault_spend_tx)
    ck("stage2_vault_spend_rejected_by_std_mempool", not r_vspend["allowed"])

    # DLP redirect control on terminal U_vault_legacy -> consensus REJECTS!
    evil_vspend = copy.deepcopy(vault_spend_tx)
    evil_vspend.outputs = [(FINAL_SATS, attacker_spk)]
    z_v0 = evil_vspend.legacy_digest(0, sc.strip_separators(vault_spk))
    evil_vspend.inputs[0].script_sig = b"".join(sc.push(x) for x in (v_items[:-1] + [ecc.der(*ecc.sign(vault_lock.key, z_v0))]))
    ck("stage2_vault_dlp_redirect_consensus_reject", node.mine(evil_vspend) is None)

    # Terminal CE4 immunity demonstration: even if a miner malleates VaultSpendTx with OP_NOP,
    # funds STILL pay exact final_vault_dest_spk and ZERO presigned dispute edges are broken!
    mal_vspend = copy.deepcopy(vault_spend_tx)
    mal_vspend.inputs[0].script_sig = b"\x61" + vault_spend_tx.inputs[0].script_sig
    ck("stage2_terminal_vault_op_nop_changes_txid", mal_vspend.txid() != vault_spend_tx.txid())
    b_vspend = node.mine(mal_vspend)
    ck("stage2_terminal_vault_malleated_spend_still_pays_exact_dest", bool(b_vspend))
    final_utxo = node.call("gettxout", mal_vspend.txid(), 0, False)
    ck("stage2_terminal_vault_dest_and_amount_intact",
       final_utxo is not None
       and int(round(final_utxo["value"] * 1e8)) == FINAL_SATS
       and final_utxo["scriptPubKey"]["hex"] == final_vault_dest_spk.hex())

    # -------------------------------------------------------------------------
    # 7. Stage 3 (Canonical Claim Isolation Across Reorg):
    #    Invalidate A's entire branch -> U_reserve restored -> confirm valid B ->
    #    prove exposed A openings & mixed openings CANNOT frame confirmed B!
    # -------------------------------------------------------------------------
    node.invalidate(b_aa)
    if holding_adapter is not None:
        holding_adapter.reorg()
    ck("stage3_reorg_restores_u_reserve", node.call("gettxout", ft_res, fi_res, False) is not None)
    # Note: Core 31.1 resurrects orphaned assert_A into mempool on invalidateblock, so
    # testmempoolaccept(assert_B) sees txn-mempool-conflict at equal fee; assert_B was
    # already verified standard-relayable before conflict, and mining assert_B evicts A cleanly.
    b_ab = node.mine(b["assert"])
    ck("stage3_assert_B_mined_after_reorg", bool(b_ab))
    ck("stage3_old_u_assert_A_absent", node.call("gettxout", a["assert"].txid(), 0, False) is None)

    # Cross-domain & same-domain anti-framing matrix on confirmed valid U_assert_B!
    negs = [
        ("b_own", b["openings"]),
        ("orphaned_a", a["openings"]),
        ("mixed_ax_by", (a["openings"][0], b["openings"][1])),
        ("mixed_bx_ay", (b["openings"][0], a["openings"][1])),
    ]
    for nlabel, (px, py) in negs:
        for case_bit in (0, 1):
            t_bad = copy.deepcopy(b["dis_tx_tpl"])
            t_bad.inputs[0].witness = b["dis_wit"] + [b"\x01" if case_bit else b"", px, py, b"\x01", b["script"]]
            ck(f"stage3_anti_framing_{nlabel}_{case_bit}_reject",
               (not node.relay(t_bad)["allowed"]) and (node.mine(t_bad) is None))

    # Premature TakeTx_B rejected; mature TakeTx_B passes standard relay & confirms!
    ck("stage3_premature_take_B_reject", node.mine(b["take"]) is None)
    node.mine_empty(DELTA)
    ck("stage3_mature_take_B_std_relay_accept", node.relay(b["take"])["allowed"])
    b_tb = node.mine(b["take"])
    ck("stage3_mature_take_B_mined", bool(b_tb))

    return {
        "schema": "jb-pqvm-04-hybrid-option-b-dispute-v1",
        "checks": checks,
        "parameters": {
            "non_terminal_p2wsh_limits": list(REAL_P2WSH_LIMITS),
            "non_terminal_p2wsh_forgery_bits": round(-math.log2(a["recovery"].forgery_bound()), 2),
            **({"holding_profile": holding_adapter.profile} if holding_adapter is not None else {}),
            "non_terminal_pools_count": 7 if holding_adapter is None else 8,
            "delta_blocks": DELTA,
            "terminal_vault_fixture_label": "REDUCED_D_FOR_CPU_CI (D=(59,59,59,59), exact level-124 9,987 B / 199-op geometry)",
            "terminal_vault_real_level124_classical_bits": 124.0,
            "terminal_vault_real_level124_grover_bits": 62.0,
        },
        "script_budgets": {
            "u_reserve_bytes": len(root_script),
            "u_reserve_ops": sc.count_ops(root_script),
            "u_assert_A_bytes": len(a["script"]),
            "u_assert_A_ops": sc.count_ops(a["script"]),
            "u_safe_p2wsh_bytes": len(safe_script),
            "u_safe_p2wsh_ops": sc.count_ops(safe_script),
            "u_vault_legacy_bytes": len(vault_spk),
            "u_vault_legacy_ops": vault_lock.ops(),
        },
        "direct_to_legacy_negative_control": {
            "disprove_mempool_reason": r_direct_dis.get("reject-reason", ""),
            "disprove_consensus_block": b_direct_dis,
            "finding": "Direct bare legacy output on DisproveTx fails -acceptnonstdtxn=0 (scriptpubkey), coupling challenge liveness to miner-direct submission.",
        },
        "two_stage_hybrid_trace": {
            "funding_txid": ft_res,
            "funding_block": b_fund,
            "assert_A_txid": a["assert"].txid(),
            "assert_A_block": b_aa,
            "disprove_A_txid": disprove_a.txid(),
            "disprove_A_vsize": disprove_a.vsize(),
            "disprove_A_p2a_package_msg": pkg_res.get("package_msg"),
            "disprove_A_block": b_dis_a,
            "sweep_to_vault_txid": sweep_tx.txid(),
            "sweep_to_vault_mempool_reason": r_sweep.get("reject-reason", ""),
            "sweep_to_vault_block": b_sweep,
            "sweep_search": sw_stats,
            "vault_spend_honest_txid": vault_spend_tx.txid(),
            "vault_spend_malleated_txid": mal_vspend.txid(),
            "vault_spend_block": b_vspend,
            "vault_spend_search": v_fig,
            "reorg_assert_B_txid": b["assert"].txid(),
            "reorg_assert_B_block": b_ab,
            "reorg_take_B_txid": b["take"].txid(),
            "reorg_take_B_block": b_tb,
            "dispute_search_stats": search_stats,
        },
    }


if __name__ == "__main__":
    upstream = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ["PQSB_APP_DIR"]).resolve()
    node = CoreNode(port=18883, acceptnonstdtxn=0, extra=("-connect=0",))
    try:
        res = run_hybrid_dispute_suite(upstream, node)
        print(json.dumps(res, indent=2))
    finally:
        node.stop()
