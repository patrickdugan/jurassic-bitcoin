#!/usr/bin/env python3
"""Verify BIP-PQBIND consensus block inclusion & soft-fork containment on Core 31.1.

Spins up an isolated temporary regtest Bitcoin Core 31.1 node, confirms all 4
BIP-PQBIND DeFi flows (including Flow 3's 12-block CSV Stage-2 vault spend) via
`generateblock`, and verifies the Core-vs-PQBIND differential containment matrix:
  - Honest flows 1..4: Core block ACCEPT, PQBIND ACCEPT
  - PQBIND soft-fork restrictions (CE1, CE2, CE3, CE5, ADV-6, ADV-7, ADV-8a/8b):
      Unupgraded Core block ACCEPT, PQBIND REJECT  ==>  V(PQBIND) strictly subset of V(Core)
  - Baseline consensus violations (bad control block, premature CLTV, premature CSV, >520 B):
      BOTH Core block REJECT and PQBIND REJECT
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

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
    verify_pqbind_tapscript_input,
)
from jb_pqbind_testnet4 import (
    CoreRPC,
    _build_signed_funding,
    _eval_pqbind_all,
    _new_spk,
    _sign_wallet_sponsor_input,
    cookie_rpc,
    satoshis,
)


def _try_mine_block(node: CoreRPC, miner_addr: str, txs: list[str]) -> tuple[bool, str | None, str | None]:
    before = node("getbestblockhash")
    try:
        res = node("generateblock", miner_addr, txs)
        return True, res["hash"], None
    except Exception as e:
        assert node("getbestblockhash") == before, "failed block changed tip!"
        return False, None, str(e)


def _mine_and_rollback_probe(
    node: CoreRPC, miner_addr: str, fund_hex: str, spend_hex: str
) -> tuple[bool, str | None]:
    """Mine [fund_hex, spend_hex] in one block and immediately invalidate it to restore chainstate."""
    before = node("getbestblockhash")
    ok, bhash, err = _try_mine_block(node, miner_addr, [fund_hex, spend_hex])
    if ok and bhash:
        node("invalidateblock", bhash)
        assert node("getbestblockhash") == before
        return True, None
    return False, err


def main() -> None:
    bitcoind = Path(os.environ.get(
        "BITCOIND_BIN",
        str(Path(os.environ["LOCALAPPDATA"]) / "Programs" / "BitcoinCore" / "bitcoin-31.1" / "bin" / "bitcoind.exe"),
    ))
    if not bitcoind.is_file():
        raise SystemExit(f"bitcoind not found: {bitcoind}")

    out_path = Path(
        os.environ.get(
            "PQBIND_CONSENSUS_OUT",
            str(Path(__file__).resolve().parents[1] / "docs" / "JB-PQBIND01-core31-consensus.json"),
        )
    )
    tmp = Path(tempfile.mkdtemp(prefix="jb-pqbind-regtest-"))
    port = 48942
    proc = subprocess.Popen(
        [
            str(bitcoind),
            "-regtest",
            f"-datadir={tmp}",
            "-server=1",
            "-listen=0",
            "-txindex=1",
            f"-rpcport={port}",
            "-fallbackfee=0.0002",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        cookie = tmp / "regtest" / ".cookie"
        for _ in range(100):
            if cookie.is_file():
                break
            time.sleep(0.1)
        node = cookie_rpc(f"http://127.0.0.1:{port}", cookie)
        for _ in range(100):
            try:
                node("getblockchaininfo")
                break
            except Exception:
                time.sleep(0.1)

        node("createwallet", "pqw")
        wallet = cookie_rpc(f"http://127.0.0.1:{port}", cookie, "pqw")
        miner_addr = wallet("getnewaddress", "miner", "bech32")
        # Separate address for probes so coinbase UTXOs stay clean
        probe_miner = wallet("getnewaddress", "probe", "bech32")
        node("generatetoaddress", 110, miner_addr)

        tip_h = node("getblockchaininfo")["blocks"]
        _, change_spk = _new_spk(wallet, "change", "bech32")
        _, alice_spk = _new_spk(wallet, "alice", "bech32")
        _, bob_spk = _new_spk(wallet, "bob", "bech32")
        _, carol_spk = _new_spk(wallet, "carol", "bech32")
        _, attacker_spk = _new_spk(wallet, "attacker", "bech32")
        _, sponsor_spk = _new_spk(wallet, "sponsor", "bech32")

        def _next_utxo() -> dict:
            utxos = sorted(
                (u for u in wallet("listunspent", 1) if u.get("spendable") and u.get("safe")),
                key=lambda u: -satoshis(u["amount"]),
            )
            return utxos[0]

        report: dict = {
            "schema": "jb-pqbind01-core31-consensus-v1",
            "core_version": node("getnetworkinfo")["subversion"],
            "chain": "regtest",
            "confirmed_flows": {},
            "differential_controls": [],
        }

        # --- FLOW 1: Keyless 3-of-4 PQ-DLC + ALL|ACP Fee Sponsor ---
        oracles_a = [sha256(f"rt-dlc-A-{i}".encode()) for i in range(4)]
        dlc_outs_a = (TxOut(1_200, alice_spk), TxOut(800, bob_spk))
        sha_a = sha256(b"".join(o.serialize() for o in dlc_outs_a))
        dlc_flags = MODE_ALL_ACP | FLAG_HAS_ADAPTOR | FLAG_HAS_OUT_COMMIT
        pks_a = [pqbind_key_commitment(dlc_flags, adaptor_hash=sha256(p), output_commit=sha_a) for p in oracles_a]
        leaf_a = make_quorum_pqbind_leaf(pks_a, 3)
        dlc_coop_kp = WotsKeyPair.generate(sha256(b"rt-coop"))
        leaf_coop = make_pqbind_leaf(pqbind_key_commitment(MODE_DEFAULT | FLAG_HAS_WOTS, wots_pk=dlc_coop_kp.pk_root))
        dlc_ref_kp = WotsKeyPair.generate(sha256(b"rt-ref"))
        refund_h = tip_h + 144
        leaf_refund = make_cltv_pqbind_leaf(refund_h, pqbind_key_commitment(MODE_DEFAULT | FLAG_HAS_WOTS, wots_pk=dlc_ref_kp.pk_root))
        dlc_tree = build_tap_tree([leaf_a, leaf_coop, leaf_refund])

        dlc_fund_hex, dlc_fund_dec = _build_signed_funding(
            node, wallet, _next_utxo(), [TxOut(2_000, dlc_tree.script_pubkey), TxOut(1_000, sponsor_spk)], change_spk
        )
        dlc_ftxid = dlc_fund_dec["txid"]
        dlc_ftxid_le = bytes.fromhex(dlc_ftxid)[::-1]
        dlc_prevs = [PrevOut(2_000, dlc_tree.script_pubkey), PrevOut(1_000, sponsor_spk)]
        dlc_u = SegWitTx(2, (TxIn(dlc_ftxid_le, 0), TxIn(dlc_ftxid_le, 1)), dlc_outs_a, ((), ()), 0)
        dlc_spon = _sign_wallet_sponsor_input(node, wallet, dlc_u, dlc_ftxid, dlc_prevs, 1, 1)
        lh_a = tapleaf_hash(leaf_a)
        s0, _ = build_pqbind_witness_item(dlc_flags, dlc_u, dlc_prevs, 0, lh_a, adaptor_preimage=oracles_a[0])
        s1, _ = build_pqbind_witness_item(dlc_flags, dlc_u, dlc_prevs, 0, lh_a, adaptor_preimage=oracles_a[1])
        s3, _ = build_pqbind_witness_item(dlc_flags, dlc_u, dlc_prevs, 0, lh_a, adaptor_preimage=oracles_a[3])
        wit_dlc0 = (s3, b"", s1, s0, leaf_a, dlc_tree.control_block(0))
        dlc_tx = SegWitTx(2, dlc_u.vin, dlc_u.vout, (wit_dlc0, dlc_spon), 0)

        # Probe adversarial variants of Flow 1 BEFORE confirming Flow 1 (via rollback)
        def _probe(cid: str, desc: str, fhex: str, tx: SegWitTx, prevs: list[PrevOut], pq_idxs: list[int]) -> None:
            core_ok, core_err = _mine_and_rollback_probe(node, probe_miner, fhex, tx.serialize_witness().hex())
            pq = _eval_pqbind_all(tx, prevs, pq_idxs)
            report["differential_controls"].append({
                "id": cid, "description": desc,
                "core_block_accepted": core_ok, "core_error": core_err,
                "pqbind_accepted": pq["ok"], "pqbind_reason": pq.get("reason"),
            })

        # CE1: Unauthorized payout redirect
        ce1_u = SegWitTx(2, dlc_u.vin, (TxOut(1_200, attacker_spk), TxOut(800, bob_spk)), ((), ()), 0)
        ce1_spon = _sign_wallet_sponsor_input(node, wallet, ce1_u, dlc_ftxid, dlc_prevs, 1, 1)
        _probe("CE1", "Unauthorized payout redirect on keyless PQ-DLC", dlc_fund_hex, SegWitTx(2, ce1_u.vin, ce1_u.vout, (wit_dlc0, ce1_spon), 0), dlc_prevs, [0])

        # CE5: 1-sat payout shave
        ce5_u = SegWitTx(2, dlc_u.vin, (TxOut(1_199, alice_spk), TxOut(800, bob_spk)), ((), ()), 0)
        ce5_spon = _sign_wallet_sponsor_input(node, wallet, ce5_u, dlc_ftxid, dlc_prevs, 1, 1)
        _probe("CE5", "1-sat payout shave on PQ-DLC", dlc_fund_hex, SegWitTx(2, ce5_u.vin, ce5_u.vout, (wit_dlc0, ce5_spon), 0), dlc_prevs, [0])

        # ADV-6: Twin-UTXO ALL|ACP at in_idx=1
        adv6_u = SegWitTx(2, (TxIn(dlc_ftxid_le, 1), TxIn(dlc_ftxid_le, 0)), dlc_outs_a, ((), ()), 0)
        adv6_prevs = [dlc_prevs[1], dlc_prevs[0]]
        adv6_spon = _sign_wallet_sponsor_input(node, wallet, adv6_u, dlc_ftxid, adv6_prevs, 0, 1)
        _probe("ADV-6", "ALL|ACP at in_idx=1 (twin-UTXO burn guard)", dlc_fund_hex, SegWitTx(2, adv6_u.vin, adv6_u.vout, (adv6_spon, wit_dlc0), 0), adv6_prevs, [1])

        # ADV-8b: Corrupted oracle adaptor preimage
        bad_s0 = s0[:1] + sha256(b"forged-preimage")
        _probe("ADV-8b", "Corrupted oracle adaptor preimage", dlc_fund_hex, SegWitTx(2, dlc_tx.vin, dlc_tx.vout, ((s3, b"", s1, bad_s0, leaf_a, dlc_tree.control_block(0)), dlc_spon), 0), dlc_prevs, [0])

        # CE3: Cross-input removal under SIGHASH_DEFAULT
        coop_u = SegWitTx(2, (TxIn(dlc_ftxid_le, 0), TxIn(dlc_ftxid_le, 1)), (TxOut(2_200, alice_spk),), ((), ()), 0)
        coop_sig, _ = build_pqbind_witness_item(MODE_DEFAULT | FLAG_HAS_WOTS, coop_u, dlc_prevs, 0, tapleaf_hash(leaf_coop), wots_key=dlc_coop_kp, salt=sha256(b"rt-cs")[:16])
        _probe("CE3", "Cross-input removal under SIGHASH_DEFAULT", dlc_fund_hex, SegWitTx(2, (TxIn(dlc_ftxid_le, 0),), (TxOut(1_400, alice_spk),), ((coop_sig, leaf_coop, dlc_tree.control_block(1)),), 0), [dlc_prevs[0]], [0])

        # CORE-CTRL-1: Corrupted control block parity
        bad_ctrl = bytes([dlc_tree.control_block(0)[0] ^ 0x01]) + dlc_tree.control_block(0)[1:]
        _probe("CORE-CTRL-1", "Corrupted Taproot control-block parity", dlc_fund_hex, SegWitTx(2, dlc_tx.vin, dlc_tx.vout, ((s3, b"", s1, s0, leaf_a, bad_ctrl), dlc_spon), 0), dlc_prevs, [0])

        # CORE-CTRL-2: Premature CLTV refund
        cltv_u = SegWitTx(2, (TxIn(dlc_ftxid_le, 0, sequence=0xFFFFFFFE),), (TxOut(1_400, alice_spk),), ((),), tip_h)
        cltv_sig, _ = build_pqbind_witness_item(MODE_DEFAULT | FLAG_HAS_WOTS, cltv_u, [dlc_prevs[0]], 0, tapleaf_hash(leaf_refund), wots_key=dlc_ref_kp, salt=sha256(b"rt-cltv")[:16])
        _probe("CORE-CTRL-2", "Premature CLTV refund (locktime < tip+144)", dlc_fund_hex, SegWitTx(2, cltv_u.vin, cltv_u.vout, ((cltv_sig, leaf_refund, dlc_tree.control_block(2)),), tip_h), [dlc_prevs[0]], [0])

        # Now actually MINE Flow 1!
        ok1, b1, err1 = _try_mine_block(node, miner_addr, [dlc_fund_hex, dlc_tx.serialize_witness().hex()])
        assert ok1, f"Flow 1 failed to mine: {err1}"
        report["confirmed_flows"]["flow1_pq_dlc_quorum"] = {
            "block_hash": b1, "funding_txid": dlc_ftxid, "spend_txid": dlc_tx.txid_hex(),
            "vsize": dlc_tx.vsize(), "pqbind_ok": _eval_pqbind_all(dlc_tx, dlc_prevs, [0])["ok"],
        }

        # --- FLOW 2: 3-Party SINGLE|ACP Batch Netting + Sponsor Change ---
        epoch_secret = sha256(b"rt-epoch-01")
        batch_flags = MODE_SINGLE_ACP | FLAG_HAS_WOTS | FLAG_HAS_ADAPTOR | FLAG_HAS_OUT_COMMIT
        traders = [("alice", 1_475, alice_spk), ("bob", 1_250, bob_spk), ("carol", 825, carol_spk)]
        t_kps, t_leaves, t_trees, t_outs = [], [], [], []
        for name, amt, spk in traders:
            kp = WotsKeyPair.generate(sha256(f"rt-b-{name}".encode()))
            out = TxOut(amt, spk)
            leaf = make_pqbind_leaf(pqbind_key_commitment(batch_flags, kp.pk_root, sha256(epoch_secret), sha256(out.serialize())))
            t_kps.append(kp); t_leaves.append(leaf); t_trees.append(build_tap_tree([leaf])); t_outs.append(out)

        b_fund_hex, b_fund_dec = _build_signed_funding(
            node, wallet, _next_utxo(),
            [TxOut(1_500, t.script_pubkey) for t in t_trees] + [TxOut(2_000, sponsor_spk)], change_spk
        )
        b_ftxid = b_fund_dec["txid"]
        b_ftxid_le = bytes.fromhex(b_ftxid)[::-1]
        b_prevs = [PrevOut(1_500, t.script_pubkey) for t in t_trees] + [PrevOut(2_000, sponsor_spk)]
        b_u = SegWitTx(2, tuple(TxIn(b_ftxid_le, i) for i in range(4)), tuple(t_outs) + (TxOut(1_750, change_spk),), ((), (), (), ()), 0)
        b_spon = _sign_wallet_sponsor_input(node, wallet, b_u, b_ftxid, b_prevs, 3, 3)
        b_wits = []
        for i in range(3):
            si, _ = build_pqbind_witness_item(batch_flags, b_u, b_prevs, i, tapleaf_hash(t_leaves[i]), wots_key=t_kps[i], adaptor_preimage=epoch_secret, salt=sha256(f"rt-bs-{i}".encode())[:16])
            b_wits.append((si, t_leaves[i], t_trees[i].control_block(0)))
        b_wits.append(b_spon)
        b_tx = SegWitTx(2, b_u.vin, b_u.vout, tuple(b_wits), 0)

        # Probe ADV-7 before mining Flow 2
        _probe("ADV-7", "SINGLE|ACP out-of-range (in_idx=1 >= len(vout)=1)", b_fund_hex, SegWitTx(2, b_tx.vin[:2], (b_tx.vout[0],), b_tx.witnesses[:2], 0), b_prevs[:2], [0, 1])

        ok2, b2, err2 = _try_mine_block(node, miner_addr, [b_fund_hex, b_tx.serialize_witness().hex()])
        assert ok2, f"Flow 2 failed to mine: {err2}"
        report["confirmed_flows"]["flow2_single_acp_batch_netting"] = {
            "block_hash": b2, "funding_txid": b_ftxid, "spend_txid": b_tx.txid_hex(),
            "vsize": b_tx.vsize(), "pqbind_ok": _eval_pqbind_all(b_tx, b_prevs, [0, 1, 2])["ok"],
        }

        # --- FLOW 3: 2-Stage PQ Vault (Cold ALL|ACP -> 12-Block CSV -> Mature Final Spend!) ---
        hot_kp = WotsKeyPair.generate(sha256(b"rt-v-hot"))
        rec_kp = WotsKeyPair.generate(sha256(b"rt-v-rec"))
        leaf_csv = make_csv_pqbind_leaf(12, pqbind_key_commitment(MODE_DEFAULT | FLAG_HAS_WOTS, wots_pk=hot_kp.pk_root))
        leaf_rec = make_pqbind_leaf(pqbind_key_commitment(MODE_DEFAULT | FLAG_HAS_WOTS, wots_pk=rec_kp.pk_root))
        unvault_tree = build_tap_tree([leaf_csv, leaf_rec])
        unvault_outs = (TxOut(2_000, unvault_tree.script_pubkey),)
        cold_kp = WotsKeyPair.generate(sha256(b"rt-v-cold"))
        cold_flags = MODE_ALL_ACP | FLAG_HAS_WOTS | FLAG_HAS_OUT_COMMIT
        leaf_cold = make_pqbind_leaf(pqbind_key_commitment(cold_flags, wots_pk=cold_kp.pk_root, output_commit=sha256(unvault_outs[0].serialize())))
        cold_tree = build_tap_tree([leaf_cold])

        v_fund_hex, v_fund_dec = _build_signed_funding(
            node, wallet, _next_utxo(), [TxOut(2_000, cold_tree.script_pubkey), TxOut(1_000, sponsor_spk)], change_spk
        )
        v_ftxid = v_fund_dec["txid"]
        v_ftxid_le = bytes.fromhex(v_ftxid)[::-1]
        v_prevs = [PrevOut(2_000, cold_tree.script_pubkey), PrevOut(1_000, sponsor_spk)]
        uv_u = SegWitTx(2, (TxIn(v_ftxid_le, 0), TxIn(v_ftxid_le, 1)), unvault_outs, ((), ()), 0)
        uv_spon = _sign_wallet_sponsor_input(node, wallet, uv_u, v_ftxid, v_prevs, 1, 1)
        cold_sig, _ = build_pqbind_witness_item(cold_flags, uv_u, v_prevs, 0, tapleaf_hash(leaf_cold), wots_key=cold_kp, salt=sha256(b"rt-cs")[:16])
        uv_tx = SegWitTx(2, uv_u.vin, uv_u.vout, ((cold_sig, leaf_cold, cold_tree.control_block(0)), uv_spon), 0)

        # Probe CE2, ADV-8a, CORE-CTRL-3 before mining Flow 3
        bad_flag_sig = bytes([MODE_DEFAULT | FLAG_HAS_WOTS | FLAG_HAS_OUT_COMMIT]) + cold_sig[1:]
        _probe("CE2", "Sighash flag mutation (0x15 -> 0x14)", v_fund_hex, SegWitTx(2, uv_tx.vin, uv_tx.vout, ((bad_flag_sig, leaf_cold, cold_tree.control_block(0)), uv_spon), 0), v_prevs, [0])
        bad_ctr = (int.from_bytes(cold_sig[33:37], "little") + 1) & 0xFFFFFFFF
        offsum_sig = cold_sig[:33] + bad_ctr.to_bytes(4, "little") + cold_sig[37:]
        _probe("ADV-8a", "WOTS+C off-sum forgery (digit sum != 851)", v_fund_hex, SegWitTx(2, uv_tx.vin, uv_tx.vout, ((offsum_sig, leaf_cold, cold_tree.control_block(0)), uv_spon), 0), v_prevs, [0])
        _probe("CORE-CTRL-3", "Oversized witness item (529 B > 520 B)", v_fund_hex, SegWitTx(2, uv_tx.vin, uv_tx.vout, ((cold_sig + bytes(60), leaf_cold, cold_tree.control_block(0)), uv_spon), 0), v_prevs, [0])

        # Mine funding + unvault
        ok3a, b3a, err3a = _try_mine_block(node, miner_addr, [v_fund_hex, uv_tx.serialize_witness().hex()])
        assert ok3a, f"Flow 3 unvault failed: {err3a}"

        # Test premature Stage-2 CSV spend at age 2 (sequence=12 -> BIP68 non-final; sequence=2 -> OP_CSV failed)
        node("generatetoaddress", 1, miner_addr)  # age now 2 blocks
        uv_txid_le = uv_tx.txid_bytes_le()
        uv_po = [PrevOut(2_000, unvault_tree.script_pubkey)]
        # Premature BIP68 / OP_CSV check (sequence=2 < 12)
        early_u = SegWitTx(2, (TxIn(uv_txid_le, 0, sequence=2),), (TxOut(1_400, alice_spk),), ((),), 0)
        early_sig, _ = build_pqbind_witness_item(MODE_DEFAULT | FLAG_HAS_WOTS, early_u, uv_po, 0, tapleaf_hash(leaf_csv), wots_key=hot_kp, salt=sha256(b"rt-e")[:16])
        early_tx = SegWitTx(2, early_u.vin, early_u.vout, ((early_sig, leaf_csv, unvault_tree.control_block(0)),), 0)
        ok_early, _, err_early = _try_mine_block(node, probe_miner, [early_tx.serialize_witness().hex()])
        pq_early = _eval_pqbind_all(early_tx, uv_po, [0])
        report["differential_controls"].append({
            "id": "CORE-CTRL-4", "description": "Premature 12-block CSV spend (sequence=2)",
            "core_block_accepted": ok_early, "core_error": err_early,
            "pqbind_accepted": pq_early["ok"], "pqbind_reason": pq_early.get("reason"),
        })

        # Advance to age 12 blocks and confirm mature Stage-2 CSV spend!
        node("generatetoaddress", 10, miner_addr)  # total 12 blocks since unvault
        mat_u = SegWitTx(2, (TxIn(uv_txid_le, 0, sequence=12),), (TxOut(1_400, alice_spk),), ((),), 0)
        mat_sig, _ = build_pqbind_witness_item(MODE_DEFAULT | FLAG_HAS_WOTS, mat_u, uv_po, 0, tapleaf_hash(leaf_csv), wots_key=hot_kp, salt=sha256(b"rt-m")[:16])
        mat_tx = SegWitTx(2, mat_u.vin, mat_u.vout, ((mat_sig, leaf_csv, unvault_tree.control_block(0)),), 0)
        ok3b, b3b, err3b = _try_mine_block(node, miner_addr, [mat_tx.serialize_witness().hex()])
        assert ok3b, f"Flow 3 mature CSV spend failed: {err3b}"
        report["confirmed_flows"]["flow3_pq_2stage_vault"] = {
            "unvault_block": b3a, "unvault_txid": uv_tx.txid_hex(), "unvault_vsize": uv_tx.vsize(),
            "mature_csv_block": b3b, "mature_csv_txid": mat_tx.txid_hex(), "mature_csv_vsize": mat_tx.vsize(),
            "pqbind_unvault_ok": _eval_pqbind_all(uv_tx, v_prevs, [0])["ok"],
            "pqbind_mature_csv_ok": _eval_pqbind_all(mat_tx, uv_po, [0])["ok"],
        }

        # --- FLOW 4: Pure Hash Oracle Equivocation Slash ---
        eq_a0, eq_a1 = sha256(b"rt-eq0"), sha256(b"rt-eq1")
        leaf_sl = bytes([OP_SHA256]) + push_data(sha256(eq_a0)) + bytes([OP_EQUALVERIFY, OP_SHA256]) + push_data(sha256(eq_a1)) + bytes([OP_EQUAL])
        bond_tree = build_tap_tree([leaf_sl, leaf_rec])
        sl_fund_hex, sl_fund_dec = _build_signed_funding(node, wallet, _next_utxo(), [TxOut(2_000, bond_tree.script_pubkey)], change_spk)
        sl_tx = SegWitTx(2, (TxIn(bytes.fromhex(sl_fund_dec["txid"])[::-1], 0),), (TxOut(1_400, alice_spk),), ((eq_a1, eq_a0, leaf_sl, bond_tree.control_block(0)),), 0)
        ok4, b4, err4 = _try_mine_block(node, miner_addr, [sl_fund_hex, sl_tx.serialize_witness().hex()])
        assert ok4, f"Flow 4 failed: {err4}"
        report["confirmed_flows"]["flow4_oracle_equivocation_slash"] = {
            "block_hash": b4, "funding_txid": sl_fund_dec["txid"], "slash_txid": sl_tx.txid_hex(), "vsize": sl_tx.vsize(),
        }

        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("=== Core 31.1 Consensus Block Inclusion & Soft-Fork Containment ===")
        for k, v in report["confirmed_flows"].items():
            print(f"  MINED {k}: {v}")
        for c in report["differential_controls"]:
            print(f"  {c['id']}: CoreBlock={c['core_block_accepted']} | PQBIND={c['pqbind_accepted']} ({c['pqbind_reason']})")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
