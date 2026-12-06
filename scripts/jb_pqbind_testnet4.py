#!/usr/bin/env python3
"""Run BIP-PQBIND (JB-PQBIND-01) live against local Bitcoin Core 31.1 Testnet4.

Stages real wallet-signed funding transactions spending a confirmed testnet4 UTXO
and evaluates four DeFi flows plus 11 adversarial/differential controls through:
  1. Live local Bitcoin Core 31.1 Testnet4 `testmempoolaccept`
  2. The normative BIP-PQBIND (KEYTYPE 0x51) consensus verifier

Broadcasts nothing by default (pure local `testmempoolaccept` package evaluation).
Refuses any chain other than `testnet4` or an unsynced node.
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from jb_pqbind import (
    FLAG_HAS_ADAPTOR,
    FLAG_HAS_OUT_COMMIT,
    FLAG_HAS_WOTS,
    MODE_ALL_ACP,
    MODE_DEFAULT,
    MODE_SINGLE_ACP,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_SHA256,
    PQBindReject,
    PrevOut,
    SegWitTx,
    TxIn,
    TxOut,
    WOTS_VERIFY_STEPS,
    WotsKeyPair,
    build_pqbind_witness_item,
    build_tap_tree,
    make_cltv_pqbind_leaf,
    make_csv_pqbind_leaf,
    make_pqbind_leaf,
    make_quorum_pqbind_leaf,
    pqbind_key_commitment,
    push_data,
    sha256,
    tapleaf_hash,
    tx_sha_outputs,
    verify_pqbind_tapscript_input,
)


class CoreRPC:
    def __init__(self, url: str, user: str, password: str, timeout: float = 60.0) -> None:
        self.url = url
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        self.headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
        }
        self.timeout = timeout
        self._id = 0

    def __call__(self, method: str, *params: Any) -> Any:
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(self.url, data=body, headers=self.headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                err = json.loads(raw).get("error")
            except Exception:
                err = raw
            raise RuntimeError(f"RPC {method} HTTP {e.code}: {err}") from e
        if data.get("error"):
            raise RuntimeError(f"RPC {method} error: {data['error']}")
        return data["result"]


def cookie_rpc(url: str, cookie: Path, wallet: str | None = None) -> CoreRPC:
    user, password = cookie.read_text(encoding="utf-8").strip().split(":", 1)
    full_url = f"{url.rstrip('/')}/wallet/{wallet}" if wallet else url
    return CoreRPC(full_url, user, password)


def satoshis(btc: float | int) -> int:
    return int(round(float(btc) * 100_000_000))


def _new_spk(wallet: CoreRPC, label: str, addr_type: str = "bech32") -> tuple[str, bytes]:
    addr = wallet("getnewaddress", label, addr_type)
    info = wallet("getaddressinfo", addr)
    return addr, bytes.fromhex(info["scriptPubKey"])


def _build_signed_funding(
    node: CoreRPC,
    wallet: CoreRPC,
    utxo: dict,
    outputs: list[TxOut],
    change_spk: bytes,
    fee_rate: float = 2.0,
) -> tuple[str, dict]:
    in_sats = satoshis(utxo["amount"])
    need = sum(o.value for o in outputs)
    vin = (TxIn(bytes.fromhex(utxo["txid"])[::-1], utxo["vout"], b"", 0xFFFFFFFD),)

    def _sign(change_val: int) -> tuple[str, dict]:
        tx = SegWitTx(2, vin, tuple(outputs) + (TxOut(change_val, change_spk),), ((),), 0)
        res = wallet("signrawtransactionwithwallet", tx.serialize_base().hex())
        if not res.get("complete"):
            raise RuntimeError(f"funding signing incomplete: {res}")
        return res["hex"], node("decoderawtransaction", res["hex"])

    _, probe = _sign(in_sats - need - 500)
    fee = math.ceil(probe["vsize"] * fee_rate) + 10
    change_val = in_sats - need - fee
    if change_val < 546:
        raise RuntimeError(f"insufficient UTXO funds: {in_sats} vs need={need}, fee={fee}")
    return _sign(change_val)


def _sign_wallet_sponsor_input(
    node: CoreRPC,
    wallet: CoreRPC,
    tx_unsigned: SegWitTx,
    funding_txid_hex: str,
    prevouts: list[PrevOut],
    sponsor_in_idx: int,
    sponsor_vout: int,
) -> tuple[bytes, ...]:
    """Ask Core wallet to sign only the sponsor input using explicit prevtxs."""
    prevtxs = [
        {
            "txid": funding_txid_hex,
            "vout": tx_unsigned.vin[i].vout,
            "scriptPubKey": prevouts[i].script_pubkey.hex(),
            "amount": prevouts[i].value / 100_000_000,
        }
        for i in range(len(tx_unsigned.vin))
    ]
    res = wallet("signrawtransactionwithwallet", tx_unsigned.serialize_base().hex(), prevtxs)
    dec = node("decoderawtransaction", res["hex"])
    wit_hex = dec["vin"][sponsor_in_idx].get("txinwitness", [])
    if not wit_hex:
        raise RuntimeError(f"wallet failed to populate sponsor witness at in_idx={sponsor_in_idx}: {res}")
    return tuple(bytes.fromhex(x) for x in wit_hex)


def _eval_pqbind_all(tx: SegWitTx, prevouts: list[PrevOut], pq_indices: list[int]) -> dict:
    total_hashes = 0
    per_input = []
    for idx in pq_indices:
        try:
            r = verify_pqbind_tapscript_input(tx, prevouts, idx)
            total_hashes += r["total_chain_hashes"]
            per_input.append({"in_idx": idx, "ok": True, "chain_hashes": r["total_chain_hashes"]})
        except PQBindReject as e:
            return {"ok": False, "failed_input": idx, "reason": str(e)}
    return {"ok": True, "total_chain_hashes": total_hashes, "inputs": per_input}


def _tma_summary(node: CoreRPC, txs: list[str]) -> list[dict]:
    res = node("testmempoolaccept", txs)
    out = []
    for item in res:
        entry = {
            "txid": item.get("txid"),
            "wtxid": item.get("wtxid"),
            "allowed": item.get("allowed", False),
        }
        for k in ("vsize", "reject-reason", "reject-details", "package-error"):
            if k in item:
                entry[k.replace("-", "_")] = item[k]
        out.append(entry)
    return out


def run_campaign(node: CoreRPC, wallet: CoreRPC, policy_label: str) -> dict:
    info = node("getblockchaininfo")
    if info["chain"] != "testnet4":
        raise SystemExit(f"Refusing chain {info['chain']!r}; testnet4 only.")
    if info["initialblockdownload"] or info["blocks"] != info["headers"]:
        raise SystemExit(
            f"Node not synced: blocks={info['blocks']} headers={info['headers']} ibd={info['initialblockdownload']}"
        )
    net_info = node("getnetworkinfo")
    tip_height = info["blocks"]

    utxos = sorted(
        (u for u in wallet("listunspent", 1) if u.get("spendable") and u.get("safe")),
        key=lambda u: -satoshis(u["amount"]),
    )
    if not utxos or satoshis(utxos[0]["amount"]) < 15_000:
        raise SystemExit(f"Need >= 15,000 spendable sats in wallet; found {len(utxos)} UTXOs")
    base_utxo = utxos[0]
    _, change_spk = _new_spk(wallet, "pqbind-change", "bech32")
    alice_addr, alice_spk = _new_spk(wallet, "pqbind-alice", "bech32")
    bob_addr, bob_spk = _new_spk(wallet, "pqbind-bob", "bech32")
    carol_addr, carol_spk = _new_spk(wallet, "pqbind-carol", "bech32")
    attacker_addr, attacker_spk = _new_spk(wallet, "pqbind-attacker", "bech32")
    _, sponsor_spk = _new_spk(wallet, "pqbind-sponsor", "bech32")

    results: dict[str, Any] = {
        "schema": "jb-pqbind01-testnet4-v1",
        "policy_mode": policy_label,
        "chain": info["chain"],
        "core_version": net_info["subversion"],
        "tip": {"height": tip_height, "hash": info["bestblockhash"]},
        "source_utxo": {
            "txid": base_utxo["txid"],
            "vout": base_utxo["vout"],
            "sats": satoshis(base_utxo["amount"]),
            "confirmations": base_utxo["confirmations"],
        },
        "flows": {},
        "adversarial_controls": [],
    }

    # =========================================================================
    # FLOW 1: Multi-Outcome PQ-DLC (4-leaf P2TR, 3-of-4 Keyless Hash-Oracle
    #         Quorum + ALL|ACP Fee Sponsorship)
    # =========================================================================
    oracles_a = [sha256(f"tn4-dlc-oracle-A-{i}".encode()) for i in range(4)]
    oracles_b = [sha256(f"tn4-dlc-oracle-B-{i}".encode()) for i in range(4)]
    dlc_outs_a = (TxOut(1_200, alice_spk), TxOut(800, bob_spk))
    dlc_outs_b = (TxOut(1_600, alice_spk), TxOut(400, bob_spk))
    sha_a = sha256(b"".join(o.serialize() for o in dlc_outs_a))
    sha_b = sha256(b"".join(o.serialize() for o in dlc_outs_b))

    dlc_flags = MODE_ALL_ACP | FLAG_HAS_ADAPTOR | FLAG_HAS_OUT_COMMIT
    pks_a = [pqbind_key_commitment(dlc_flags, adaptor_hash=sha256(p), output_commit=sha_a) for p in oracles_a]
    pks_b = [pqbind_key_commitment(dlc_flags, adaptor_hash=sha256(p), output_commit=sha_b) for p in oracles_b]
    leaf_a = make_quorum_pqbind_leaf(pks_a, 3)
    leaf_b = make_quorum_pqbind_leaf(pks_b, 3)
    dlc_coop_kp = WotsKeyPair.generate(sha256(b"tn4-dlc-coop"))
    leaf_coop = make_pqbind_leaf(pqbind_key_commitment(MODE_DEFAULT | FLAG_HAS_WOTS, wots_pk=dlc_coop_kp.pk_root))
    dlc_ref_kp = WotsKeyPair.generate(sha256(b"tn4-dlc-refund"))
    refund_height = tip_height + 144
    leaf_refund = make_cltv_pqbind_leaf(
        refund_height, pqbind_key_commitment(MODE_DEFAULT | FLAG_HAS_WOTS, wots_pk=dlc_ref_kp.pk_root)
    )
    dlc_tree = build_tap_tree([leaf_a, leaf_b, leaf_coop, leaf_refund])

    dlc_fund_hex, dlc_fund_dec = _build_signed_funding(
        node, wallet, base_utxo,
        [TxOut(2_000, dlc_tree.script_pubkey), TxOut(1_000, sponsor_spk)],
        change_spk,
    )
    dlc_ftxid = dlc_fund_dec["txid"]
    dlc_ftxid_le = bytes.fromhex(dlc_ftxid)[::-1]
    dlc_prevs = [PrevOut(2_000, dlc_tree.script_pubkey), PrevOut(1_000, sponsor_spk)]

    dlc_settle_u = SegWitTx(
        2, (TxIn(dlc_ftxid_le, 0), TxIn(dlc_ftxid_le, 1)), dlc_outs_a, ((), ()), 0
    )
    sponsor_wit_dlc = _sign_wallet_sponsor_input(node, wallet, dlc_settle_u, dlc_ftxid, dlc_prevs, 1, 1)
    lh_a = tapleaf_hash(leaf_a)
    s_o0, _ = build_pqbind_witness_item(dlc_flags, dlc_settle_u, dlc_prevs, 0, lh_a, adaptor_preimage=oracles_a[0])
    s_o1, _ = build_pqbind_witness_item(dlc_flags, dlc_settle_u, dlc_prevs, 0, lh_a, adaptor_preimage=oracles_a[1])
    s_o3, _ = build_pqbind_witness_item(dlc_flags, dlc_settle_u, dlc_prevs, 0, lh_a, adaptor_preimage=oracles_a[3])
    wit_dlc0 = (s_o3, b"", s_o1, s_o0, leaf_a, dlc_tree.control_block(0))
    dlc_settle = SegWitTx(2, dlc_settle_u.vin, dlc_settle_u.vout, (wit_dlc0, sponsor_wit_dlc), 0)
    dlc_settle_hex = dlc_settle.serialize_witness().hex()

    results["flows"]["flow1_pq_dlc_quorum"] = {
        "description": "4-leaf P2TR PQ-DLC, 3-of-4 keyless hash-oracle quorum + ALL|ACP fee sponsor",
        "funding_txid": dlc_ftxid,
        "funding_vsize": dlc_fund_dec["vsize"],
        "funding_tma_solo": _tma_summary(node, [dlc_fund_hex])[0],
        "settle_txid": dlc_settle.txid_hex(),
        "settle_wtxid": dlc_settle.wtxid_hex(),
        "settle_vsize": dlc_settle.vsize(),
        "settle_weight": dlc_settle.weight(),
        "leaf_script_bytes": len(leaf_a),
        "oracle_witness_bytes_each": len(s_o0),
        "pqbind_verdict": _eval_pqbind_all(dlc_settle, dlc_prevs, [0]),
        "core_package_tma": _tma_summary(node, [dlc_fund_hex, dlc_settle_hex]),
    }

    # =========================================================================
    # FLOW 2: 3-Party Non-Interactive SINGLE|ACP Batch Netting + Sponsor Change
    # =========================================================================
    epoch_secret = sha256(b"tn4-clearing-epoch-01")
    epoch_hash = sha256(epoch_secret)
    batch_flags = MODE_SINGLE_ACP | FLAG_HAS_WOTS | FLAG_HAS_ADAPTOR | FLAG_HAS_OUT_COMMIT

    traders = [
        ("alice", 1_475, alice_spk),
        ("bob", 1_250, bob_spk),
        ("carol", 825, carol_spk),
    ]
    t_kps, t_leaves, t_trees, t_outs = [], [], [], []
    for name, amt, spk in traders:
        kp = WotsKeyPair.generate(sha256(f"tn4-batch-{name}".encode()))
        out = TxOut(amt, spk)
        pk33 = pqbind_key_commitment(batch_flags, kp.pk_root, epoch_hash, sha256(out.serialize()))
        leaf = make_pqbind_leaf(pk33)
        tree = build_tap_tree([leaf])
        t_kps.append(kp)
        t_leaves.append(leaf)
        t_trees.append(tree)
        t_outs.append(out)

    batch_fund_hex, batch_fund_dec = _build_signed_funding(
        node, wallet, base_utxo,
        [TxOut(1_500, t.script_pubkey) for t in t_trees] + [TxOut(2_000, sponsor_spk)],
        change_spk,
    )
    batch_ftxid = batch_fund_dec["txid"]
    batch_ftxid_le = bytes.fromhex(batch_ftxid)[::-1]
    batch_prevs = [PrevOut(1_500, t.script_pubkey) for t in t_trees] + [PrevOut(2_000, sponsor_spk)]

    sponsor_change_out = TxOut(1_750, change_spk)  # fee = (4500+2000) - (1475+1250+825+1750) = 1200 sats
    batch_u = SegWitTx(
        2,
        tuple(TxIn(batch_ftxid_le, i) for i in range(4)),
        tuple(t_outs) + (sponsor_change_out,),
        ((), (), (), ()),
        0,
    )
    sponsor_wit_batch = _sign_wallet_sponsor_input(node, wallet, batch_u, batch_ftxid, batch_prevs, 3, 3)

    batch_wits = []
    sign_metrics = []
    for i in range(3):
        sig_i, m_i = build_pqbind_witness_item(
            batch_flags, batch_u, batch_prevs, i, tapleaf_hash(t_leaves[i]),
            wots_key=t_kps[i], adaptor_preimage=epoch_secret, salt=sha256(f"tn4-b-s-{i}".encode())[:16]
        )
        batch_wits.append((sig_i, t_leaves[i], t_trees[i].control_block(0)))
        sign_metrics.append(m_i)
    batch_wits.append(sponsor_wit_batch)
    batch_tx = SegWitTx(2, batch_u.vin, batch_u.vout, tuple(batch_wits), 0)
    batch_hex = batch_tx.serialize_witness().hex()

    results["flows"]["flow2_single_acp_batch_netting"] = {
        "description": "3-party non-interactive SINGLE|ACP WOTS+C+Adaptor clearing + fee sponsor w/ change",
        "funding_txid": batch_ftxid,
        "funding_vsize": batch_fund_dec["vsize"],
        "funding_tma_solo": _tma_summary(node, [batch_fund_hex])[0],
        "clear_txid": batch_tx.txid_hex(),
        "clear_wtxid": batch_tx.wtxid_hex(),
        "clear_vsize": batch_tx.vsize(),
        "clear_weight": batch_tx.weight(),
        "leaf_script_bytes_each": len(t_leaves[0]),
        "witness_item_bytes_each": len(batch_wits[0][0]),
        "wots_sign_metrics": sign_metrics,
        "pqbind_verdict": _eval_pqbind_all(batch_tx, batch_prevs, [0, 1, 2]),
        "core_package_tma": _tma_summary(node, [batch_fund_hex, batch_hex]),
    }

    # =========================================================================
    # FLOW 3: 2-Stage Post-Quantum Vault (Cold WOTS+C ALL|ACP -> 12-block CSV)
    # =========================================================================
    hot_kp = WotsKeyPair.generate(sha256(b"tn4-vault-hot"))
    rec_kp = WotsKeyPair.generate(sha256(b"tn4-vault-recovery"))
    leaf_csv_hot = make_csv_pqbind_leaf(12, pqbind_key_commitment(MODE_DEFAULT | FLAG_HAS_WOTS, wots_pk=hot_kp.pk_root))
    leaf_recovery = make_pqbind_leaf(pqbind_key_commitment(MODE_DEFAULT | FLAG_HAS_WOTS, wots_pk=rec_kp.pk_root))
    unvault_tree = build_tap_tree([leaf_csv_hot, leaf_recovery])

    unvault_outs = (TxOut(2_000, unvault_tree.script_pubkey),)
    unvault_sha = sha256(unvault_outs[0].serialize())
    cold_kp = WotsKeyPair.generate(sha256(b"tn4-vault-cold"))
    cold_flags = MODE_ALL_ACP | FLAG_HAS_WOTS | FLAG_HAS_OUT_COMMIT
    leaf_cold = make_pqbind_leaf(pqbind_key_commitment(cold_flags, wots_pk=cold_kp.pk_root, output_commit=unvault_sha))
    cold_tree = build_tap_tree([leaf_cold])

    vault_fund_hex, vault_fund_dec = _build_signed_funding(
        node, wallet, base_utxo,
        [TxOut(2_000, cold_tree.script_pubkey), TxOut(1_000, sponsor_spk)],
        change_spk,
    )
    vault_ftxid = vault_fund_dec["txid"]
    vault_ftxid_le = bytes.fromhex(vault_ftxid)[::-1]
    vault_prevs = [PrevOut(2_000, cold_tree.script_pubkey), PrevOut(1_000, sponsor_spk)]

    unvault_u = SegWitTx(2, (TxIn(vault_ftxid_le, 0), TxIn(vault_ftxid_le, 1)), unvault_outs, ((), ()), 0)
    sponsor_wit_vault = _sign_wallet_sponsor_input(node, wallet, unvault_u, vault_ftxid, vault_prevs, 1, 1)
    cold_sig, cold_meta = build_pqbind_witness_item(
        cold_flags, unvault_u, vault_prevs, 0, tapleaf_hash(leaf_cold),
        wots_key=cold_kp, salt=sha256(b"tn4-cold-s")[:16]
    )
    unvault_tx = SegWitTx(
        2, unvault_u.vin, unvault_u.vout, ((cold_sig, leaf_cold, cold_tree.control_block(0)), sponsor_wit_vault), 0
    )
    unvault_hex = unvault_tx.serialize_witness().hex()

    results["flows"]["flow3_pq_2stage_vault"] = {
        "description": "Cold WOTS+C ALL|ACP unvault forced into 12-block CSV P2TR output + fee sponsor",
        "funding_txid": vault_ftxid,
        "funding_vsize": vault_fund_dec["vsize"],
        "funding_tma_solo": _tma_summary(node, [vault_fund_hex])[0],
        "unvault_txid": unvault_tx.txid_hex(),
        "unvault_wtxid": unvault_tx.wtxid_hex(),
        "unvault_vsize": unvault_tx.vsize(),
        "unvault_weight": unvault_tx.weight(),
        "leaf_script_bytes": len(leaf_cold),
        "witness_item_bytes": len(cold_sig),
        "wots_sign_metrics": cold_meta,
        "pqbind_verdict": _eval_pqbind_all(unvault_tx, vault_prevs, [0]),
        "core_package_tma": _tma_summary(node, [vault_fund_hex, unvault_hex]),
    }

    # =========================================================================
    # FLOW 4: Pure Hash Oracle Equivocation Slash Bond (Standard Even Today!)
    # =========================================================================
    eq_a0 = sha256(b"oracle-bit0-preimage")
    eq_a1 = sha256(b"oracle-bit1-preimage")
    leaf_slash = (
        bytes([OP_SHA256]) + push_data(sha256(eq_a0)) + bytes([OP_EQUALVERIFY])
        + bytes([OP_SHA256]) + push_data(sha256(eq_a1)) + bytes([OP_EQUAL])
    )
    leaf_bond_rel = make_csv_pqbind_leaf(12, pqbind_key_commitment(MODE_DEFAULT | FLAG_HAS_WOTS, wots_pk=rec_kp.pk_root))
    bond_tree = build_tap_tree([leaf_slash, leaf_bond_rel])

    bond_fund_hex, bond_fund_dec = _build_signed_funding(
        node, wallet, base_utxo, [TxOut(2_000, bond_tree.script_pubkey)], change_spk
    )
    bond_ftxid = bond_fund_dec["txid"]
    slash_tx = SegWitTx(
        2,
        (TxIn(bytes.fromhex(bond_ftxid)[::-1], 0),),
        (TxOut(1_400, alice_spk),),
        ((eq_a1, eq_a0, leaf_slash, bond_tree.control_block(0)),),
        0,
    )
    slash_hex = slash_tx.serialize_witness().hex()
    results["flows"]["flow4_oracle_equivocation_slash_standard"] = {
        "description": "Pure SHA256 P2TR oracle equivocation slash (0 KEYTYPE 0x51 -> standard even under default policy)",
        "funding_txid": bond_ftxid,
        "slash_txid": slash_tx.txid_hex(),
        "slash_vsize": slash_tx.vsize(),
        "leaf_script_bytes": len(leaf_slash),
        "core_package_tma": _tma_summary(node, [bond_fund_hex, slash_hex]),
    }

    # =========================================================================
    # ADVERSARIAL & DIFFERENTIAL CONTROLS (Core 31.1 vs BIP-PQBIND)
    # =========================================================================
    def _record_ctrl(
        cid: str,
        desc: str,
        fund_hex: str,
        tx: SegWitTx,
        prevs: list[PrevOut],
        pq_indices: list[int],
    ) -> None:
        tma = _tma_summary(node, [fund_hex, tx.serialize_witness().hex()])
        pq_v = _eval_pqbind_all(tx, prevs, pq_indices)
        results["adversarial_controls"].append({
            "id": cid,
            "description": desc,
            "txid": tx.txid_hex(),
            "wtxid": tx.wtxid_hex(),
            "core_spend_allowed": tma[1]["allowed"],
            "core_reject_reason": tma[1].get("reject_reason"),
            "pqbind_allowed": pq_v["ok"],
            "pqbind_reject_reason": pq_v.get("reason"),
        })

    # CE1: Unauthorized payout redirect on keyless PQ-DLC (re-sign sponsor for valid Core tx!)
    ce1_outs = (TxOut(1_200, attacker_spk), TxOut(800, bob_spk))
    ce1_u = SegWitTx(2, dlc_settle_u.vin, ce1_outs, ((), ()), 0)
    ce1_spon = _sign_wallet_sponsor_input(node, wallet, ce1_u, dlc_ftxid, dlc_prevs, 1, 1)
    ce1_tx = SegWitTx(2, ce1_u.vin, ce1_u.vout, (wit_dlc0, ce1_spon), 0)
    _record_ctrl("CE1", "Unauthorized payout redirect on keyless PQ-DLC", dlc_fund_hex, ce1_tx, dlc_prevs, [0])

    # CE2: Sighash flag byte swap (ALL|ACP -> DEFAULT on cold vault spend)
    bad_flag_sig = bytes([MODE_DEFAULT | FLAG_HAS_WOTS | FLAG_HAS_OUT_COMMIT]) + cold_sig[1:]
    ce2_tx = SegWitTx(
        2, unvault_tx.vin, unvault_tx.vout, ((bad_flag_sig, leaf_cold, cold_tree.control_block(0)), sponsor_wit_vault), 0
    )
    _record_ctrl("CE2", "Sighash flag byte mutation (0x15 -> 0x14)", vault_fund_hex, ce2_tx, vault_prevs, [0])

    # CE3: Cross-input drop / tamper under SIGHASH_DEFAULT (coop close on PQ-DLC)
    coop_u = SegWitTx(2, (TxIn(dlc_ftxid_le, 0), TxIn(dlc_ftxid_le, 1)), (TxOut(2_200, alice_spk),), ((), ()), 0)
    coop_sig, _ = build_pqbind_witness_item(
        MODE_DEFAULT | FLAG_HAS_WOTS, coop_u, dlc_prevs, 0, tapleaf_hash(leaf_coop),
        wots_key=dlc_coop_kp, salt=sha256(b"coop-s")[:16]
    )
    # Drop sponsor input (vin[1]) while reusing SIGHASH_DEFAULT witness
    ce3_tx = SegWitTx(
        2, (TxIn(dlc_ftxid_le, 0),), (TxOut(1_400, alice_spk),),
        ((coop_sig, leaf_coop, dlc_tree.control_block(2)),), 0
    )
    _record_ctrl("CE3", "Cross-input removal under SIGHASH_DEFAULT", dlc_fund_hex, ce3_tx, [dlc_prevs[0]], [0])

    # CE4: Witness mutation txid invariance check (record explicit txid == / wtxid !=)
    results["ce4_txid_stability"] = {
        "honest_txid": unvault_tx.txid_hex(),
        "mutated_witness_txid": ce2_tx.txid_hex(),
        "txid_identical": unvault_tx.txid_hex() == ce2_tx.txid_hex(),
        "honest_wtxid": unvault_tx.wtxid_hex(),
        "mutated_witness_wtxid": ce2_tx.wtxid_hex(),
        "wtxid_changed": unvault_tx.wtxid_hex() != ce2_tx.wtxid_hex(),
    }

    # CE5: Single-fraud 1-sat payout shave on PQ-DLC
    ce5_outs = (TxOut(1_199, alice_spk), TxOut(800, bob_spk))
    ce5_u = SegWitTx(2, dlc_settle_u.vin, ce5_outs, ((), ()), 0)
    ce5_spon = _sign_wallet_sponsor_input(node, wallet, ce5_u, dlc_ftxid, dlc_prevs, 1, 1)
    ce5_tx = SegWitTx(2, ce5_u.vin, ce5_u.vout, (wit_dlc0, ce5_spon), 0)
    _record_ctrl("CE5", "Single-fraud 1-sat payout shave on PQ-DLC", dlc_fund_hex, ce5_tx, dlc_prevs, [0])

    # ADV-6: Twin-UTXO ALL|ACP output-sharing burn attempt (place ALL|ACP at in_idx=1)
    adv6_u = SegWitTx(2, (TxIn(dlc_ftxid_le, 1), TxIn(dlc_ftxid_le, 0)), dlc_outs_a, ((), ()), 0)
    adv6_prevs = [dlc_prevs[1], dlc_prevs[0]]
    adv6_spon = _sign_wallet_sponsor_input(node, wallet, adv6_u, dlc_ftxid, adv6_prevs, 0, 1)
    adv6_tx = SegWitTx(2, adv6_u.vin, adv6_u.vout, (adv6_spon, wit_dlc0), 0)
    _record_ctrl("ADV-6", "ALL|ACP placed at in_idx=1 (twin-UTXO burn guard)", dlc_fund_hex, adv6_tx, adv6_prevs, [1])

    # ADV-7: SINGLE|ACP out-of-range collapse (2 inputs, 1 output -> in_idx=0 valid, in_idx=1 >= len(vout))
    adv7_tx = SegWitTx(
        2, batch_tx.vin[:2], (batch_tx.vout[0],), batch_tx.witnesses[:2], 0
    )
    _record_ctrl("ADV-7", "SINGLE|ACP out-of-range (in_idx=1 >= len(vout)=1)", batch_fund_hex, adv7_tx, batch_prevs[:2], [0, 1])

    # ADV-8a: WOTS+C off-sum counter mutation (sum != 851)
    bad_ctr = (int.from_bytes(cold_sig[33:37], "little") + 1) & 0xFFFFFFFF
    offsum_sig = cold_sig[:33] + bad_ctr.to_bytes(4, "little") + cold_sig[37:]
    adv8a_tx = SegWitTx(
        2, unvault_tx.vin, unvault_tx.vout, ((offsum_sig, leaf_cold, cold_tree.control_block(0)), sponsor_wit_vault), 0
    )
    _record_ctrl("ADV-8a", "WOTS+C off-sum forgery (digit sum != 851)", vault_fund_hex, adv8a_tx, vault_prevs, [0])

    # ADV-8b: Corrupted oracle adaptor preimage on PQ-DLC
    bad_o0 = s_o0[:1] + sha256(b"forged-oracle-preimage")
    adv8b_tx = SegWitTx(
        2, dlc_settle.vin, dlc_settle.vout,
        ((s_o3, b"", s_o1, bad_o0, leaf_a, dlc_tree.control_block(0)), sponsor_wit_dlc), 0
    )
    _record_ctrl("ADV-8b", "Corrupted oracle adaptor preimage on PQ-DLC", dlc_fund_hex, adv8b_tx, dlc_prevs, [0])

    # CORE-CTRL-1: Corrupted Taproot control-block parity (BOTH Core & PQBIND must reject)
    bad_ctrl = bytes([dlc_tree.control_block(0)[0] ^ 0x01]) + dlc_tree.control_block(0)[1:]
    cc1_tx = SegWitTx(
        2, dlc_settle.vin, dlc_settle.vout,
        ((s_o3, b"", s_o1, s_o0, leaf_a, bad_ctrl), sponsor_wit_dlc), 0
    )
    _record_ctrl("CORE-CTRL-1", "Corrupted Taproot control-block parity", dlc_fund_hex, cc1_tx, dlc_prevs, [0])

    # CORE-CTRL-2: Premature CLTV refund (locktime = tip_height < tip_height+144; BOTH must reject)
    cltv_u = SegWitTx(2, (TxIn(dlc_ftxid_le, 0, sequence=0xFFFFFFFE),), (TxOut(1_400, alice_spk),), ((),), tip_height)
    cltv_sig, _ = build_pqbind_witness_item(
        MODE_DEFAULT | FLAG_HAS_WOTS, cltv_u, [dlc_prevs[0]], 0, tapleaf_hash(leaf_refund),
        wots_key=dlc_ref_kp, salt=sha256(b"cltv-s")[:16]
    )
    cc2_tx = SegWitTx(
        2, cltv_u.vin, cltv_u.vout, ((cltv_sig, leaf_refund, dlc_tree.control_block(3)),), tip_height
    )
    _record_ctrl("CORE-CTRL-2", "Premature CLTV refund (locktime < tip+144)", dlc_fund_hex, cc2_tx, [dlc_prevs[0]], [0])

    # CORE-CTRL-3: Oversized witness stack item (> 520 B; BOTH must reject)
    oversize_sig = cold_sig + bytes(60)  # 529 B > 520 B
    cc3_tx = SegWitTx(
        2, unvault_tx.vin, unvault_tx.vout, ((oversize_sig, leaf_cold, cold_tree.control_block(0)), sponsor_wit_vault), 0
    )
    _record_ctrl("CORE-CTRL-3", "Oversized witness item (529 B > 520 B Tapscript limit)", vault_fund_hex, cc3_tx, vault_prevs, [0])

    return results


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rpc-url", default="http://127.0.0.1:48332")
    ap.add_argument("--cookie", type=Path, required=True)
    ap.add_argument("--wallet", default="lt-dlc-batcher")
    ap.add_argument("--policy-label", default="default")
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()

    node = cookie_rpc(args.rpc_url, args.cookie)
    wallet = cookie_rpc(args.rpc_url, args.cookie, args.wallet)
    t0 = time.monotonic()
    receipt = run_campaign(node, wallet, args.policy_label)
    receipt["elapsed_seconds"] = round(time.monotonic() - t0, 3)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    # Compact console summary
    print(f"=== BIP-PQBIND Testnet4 Campaign ({args.policy_label}) @ height {receipt['tip']['height']} ===")
    for name, fl in receipt["flows"].items():
        tma = fl["core_package_tma"]
        pq = fl.get("pqbind_verdict", {"ok": "n/a"})
        print(
            f"  {name}: fund_ok={tma[0]['allowed']} spend_core_ok={tma[1]['allowed']} "
            f"({tma[1].get('reject_reason', 'OK')}) pqbind_ok={pq['ok']}"
        )
    print(f"  CE4 txid_identical={receipt['ce4_txid_stability']['txid_identical']} "
          f"wtxid_changed={receipt['ce4_txid_stability']['wtxid_changed']}")
    for c in receipt["adversarial_controls"]:
        print(
            f"  {c['id']}: core={c['core_spend_allowed']} ({c['core_reject_reason']}) | "
            f"pqbind={c['pqbind_allowed']} ({c['pqbind_reject_reason']})"
        )


if __name__ == "__main__":
    main()
