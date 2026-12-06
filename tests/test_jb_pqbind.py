#!/usr/bin/env python3
"""Offline unit and adversarial test suite for BIP-PQBIND (JB-PQBIND-01)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from jb_pqbind import (
    BIP341_NUMS_X,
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
    WOTS_TARGET_SUM,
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
    tap_sighash,
    tapleaf_hash,
    tx_sha_outputs,
    verify_control_block,
    verify_pqbind_tapscript_input,
)


def _dummy_spk(tag: bytes) -> bytes:
    return b"\x00\x14" + sha256(tag)[:20]


class TestBipPQBind(unittest.TestCase):
    def test_wots_constant_sum_and_verify(self) -> None:
        kp = WotsKeyPair.generate(sha256(b"wots-test-1"))
        flags = MODE_DEFAULT | FLAG_HAS_WOTS
        pk33 = pqbind_key_commitment(flags, wots_pk=kp.pk_root)
        leaf = make_pqbind_leaf(pk33)
        tree = build_tap_tree([leaf])

        prev = PrevOut(10_000, tree.script_pubkey)
        tx0 = SegWitTx(
            version=2,
            vin=(TxIn(sha256(b"fund-1"), 0),),
            vout=(TxOut(9_500, _dummy_spk(b"alice")),),
            witnesses=((),),
        )
        sig, meta = build_pqbind_witness_item(
            flags, tx0, [prev], 0, tapleaf_hash(leaf), wots_key=kp, salt=sha256(b"salt1")[:16]
        )
        self.assertEqual(len(sig), 469)
        self.assertEqual(meta["wots"]["digit_sum"], WOTS_TARGET_SUM)

        tx = SegWitTx(tx0.version, tx0.vin, tx0.vout, ((sig, leaf, tree.control_block(0)),))
        res = verify_pqbind_tapscript_input(tx, [prev], 0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_chain_hashes"], WOTS_VERIFY_STEPS)

    def test_flow1_keyless_pq_dlc_quorum_and_ce1_ce5(self) -> None:
        # 4 hash oracles, 3-of-4 quorum for bucket A; keyless + ALL|ACP + output_commit
        preimages_a = [sha256(f"oracle-a-{i}".encode()) for i in range(4)]
        preimages_b = [sha256(f"oracle-b-{i}".encode()) for i in range(4)]
        outs_a = (TxOut(1_200, _dummy_spk(b"alice")), TxOut(800, _dummy_spk(b"bob")))
        outs_b = (TxOut(1_600, _dummy_spk(b"alice")), TxOut(400, _dummy_spk(b"bob")))
        sha_a = sha256(b"".join(o.serialize() for o in outs_a))
        sha_b = sha256(b"".join(o.serialize() for o in outs_b))

        flags = MODE_ALL_ACP | FLAG_HAS_ADAPTOR | FLAG_HAS_OUT_COMMIT
        pks_a = [pqbind_key_commitment(flags, adaptor_hash=sha256(p), output_commit=sha_a) for p in preimages_a]
        pks_b = [pqbind_key_commitment(flags, adaptor_hash=sha256(p), output_commit=sha_b) for p in preimages_b]
        leaf_a = make_quorum_pqbind_leaf(pks_a, 3)
        leaf_b = make_quorum_pqbind_leaf(pks_b, 3)
        coop_kp = WotsKeyPair.generate(sha256(b"coop"))
        leaf_coop = make_pqbind_leaf(pqbind_key_commitment(MODE_DEFAULT | FLAG_HAS_WOTS, wots_pk=coop_kp.pk_root))
        ref_kp = WotsKeyPair.generate(sha256(b"refund"))
        leaf_refund = make_cltv_pqbind_leaf(170_000, pqbind_key_commitment(MODE_DEFAULT | FLAG_HAS_WOTS, wots_pk=ref_kp.pk_root))
        tree = build_tap_tree([leaf_a, leaf_b, leaf_coop, leaf_refund])

        prevs = [PrevOut(2_000, tree.script_pubkey), PrevOut(1_000, _dummy_spk(b"sponsor"))]
        tx_base = SegWitTx(
            version=2,
            vin=(TxIn(sha256(b"dlc-fund"), 0), TxIn(sha256(b"dlc-fund"), 1)),
            vout=outs_a,
            witnesses=((), ()),
        )
        lh = tapleaf_hash(leaf_a)
        # Oracles 0, 1, 3 sign; oracle 2 offline (empty)
        s0, _ = build_pqbind_witness_item(flags, tx_base, prevs, 0, lh, adaptor_preimage=preimages_a[0])
        s1, _ = build_pqbind_witness_item(flags, tx_base, prevs, 0, lh, adaptor_preimage=preimages_a[1])
        s3, _ = build_pqbind_witness_item(flags, tx_base, prevs, 0, lh, adaptor_preimage=preimages_a[3])
        self.assertEqual(len(s0), 33)
        # Stack bottom-to-top: [s3, b"", s1, s0, leaf_a, ctrl]
        wit0 = (s3, b"", s1, s0, leaf_a, tree.control_block(0))
        tx = SegWitTx(tx_base.version, tx_base.vin, tx_base.vout, (wit0, ()))
        res = verify_pqbind_tapscript_input(tx, prevs, 0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_chain_hashes"], 0)

        # CE1: Unauthorized redirect to attacker
        tx_ce1 = SegWitTx(
            tx.version, tx.vin, (TxOut(1_200, _dummy_spk(b"attacker")), TxOut(800, _dummy_spk(b"bob"))), tx.witnesses
        )
        with self.assertRaises(PQBindReject):
            verify_pqbind_tapscript_input(tx_ce1, prevs, 0)

        # CE5: 1-sat payout shave
        tx_ce5 = SegWitTx(
            tx.version, tx.vin, (TxOut(1_199, _dummy_spk(b"alice")), TxOut(800, _dummy_spk(b"bob"))), tx.witnesses
        )
        with self.assertRaises(PQBindReject):
            verify_pqbind_tapscript_input(tx_ce5, prevs, 0)

        # ADV-6: Twin-UTXO ALL|ACP burn attempt at in_idx=1
        tx_adv6 = SegWitTx(
            tx.version, (tx.vin[1], tx.vin[0]), tx.vout, ((), wit0)
        )
        with self.assertRaisesRegex(PQBindReject, "in_idx==0"):
            verify_pqbind_tapscript_input(tx_adv6, [prevs[1], prevs[0]], 1)

    def test_flow2_single_acp_batch_netting_and_adv7(self) -> None:
        epoch_secret = sha256(b"clearing-epoch-42")
        epoch_hash = sha256(epoch_secret)
        flags = MODE_SINGLE_ACP | FLAG_HAS_WOTS | FLAG_HAS_ADAPTOR | FLAG_HAS_OUT_COMMIT

        traders = [
            ("alice", 1_475),
            ("bob", 1_250),
            ("carol", 825),
        ]
        kps = []
        trees = []
        leaves = []
        payouts = []
        for name, amt in traders:
            kp = WotsKeyPair.generate(sha256(f"trader-{name}".encode()))
            out = TxOut(amt, _dummy_spk(name.encode()))
            pk33 = pqbind_key_commitment(flags, kp.pk_root, epoch_hash, sha256(out.serialize()))
            leaf = make_pqbind_leaf(pk33)
            tree = build_tap_tree([leaf])
            kps.append(kp)
            trees.append(tree)
            leaves.append(leaf)
            payouts.append(out)

        # Each trader signs independently with ONLY their own (input, output)
        sponsor_out = TxOut(1_750, _dummy_spk(b"sponsor-change"))
        prevs = [PrevOut(1_500, t.script_pubkey) for t in trees] + [PrevOut(2_000, _dummy_spk(b"sponsor"))]
        tx_full = SegWitTx(
            version=2,
            vin=tuple(TxIn(sha256(b"batch-fund"), i) for i in range(4)),
            vout=tuple(payouts) + (sponsor_out,),
            witnesses=((), (), (), ()),
        )
        wits = []
        for i in range(3):
            # Sign against a 1-input view or full tx (SINGLE|ACP depends ONLY on own input & vout[i])
            sig, _ = build_pqbind_witness_item(
                flags, tx_full, prevs, i, tapleaf_hash(leaves[i]),
                wots_key=kps[i], adaptor_preimage=epoch_secret, salt=sha256(f"s-{i}".encode())[:16]
            )
            self.assertEqual(len(sig), 501)
            wits.append((sig, leaves[i], trees[i].control_block(0)))
        wits.append(())
        tx_signed = SegWitTx(tx_full.version, tx_full.vin, tx_full.vout, tuple(wits))

        for i in range(3):
            res = verify_pqbind_tapscript_input(tx_signed, prevs, i)
            self.assertTrue(res["ok"])
            self.assertEqual(res["total_chain_hashes"], WOTS_VERIFY_STEPS)

        # Appending another sponsor output preserves all 3 SINGLE|ACP signatures
        tx_extra = SegWitTx(
            tx_signed.version, tx_signed.vin, tx_signed.vout + (TxOut(546, _dummy_spk(b"extra")),), tx_signed.witnesses
        )
        for i in range(3):
            self.assertTrue(verify_pqbind_tapscript_input(tx_extra, prevs, i)["ok"])

        # ADV-7: SINGLE|ACP out-of-range (in_idx=1 >= len(vout)=1) rejected
        tx_oor = SegWitTx(
            tx_signed.version, tx_signed.vin[:2], (tx_signed.vout[0],), tx_signed.witnesses[:2]
        )
        with self.assertRaisesRegex(PQBindReject, "out-of-range"):
            verify_pqbind_tapscript_input(tx_oor, prevs[:2], 1)

    def test_ce2_ce3_ce4_adv8_and_csv(self) -> None:
        kp = WotsKeyPair.generate(sha256(b"vault-cold"))
        adaptor = sha256(b"adaptor-secret")
        flags = MODE_DEFAULT | FLAG_HAS_WOTS | FLAG_HAS_ADAPTOR
        pk33 = pqbind_key_commitment(flags, kp.pk_root, sha256(adaptor))
        leaf = make_csv_pqbind_leaf(12, pk33)
        tree = build_tap_tree([leaf])

        prevs = [PrevOut(2_000, tree.script_pubkey), PrevOut(1_000, _dummy_spk(b"aux"))]
        tx0 = SegWitTx(
            version=2,
            vin=(TxIn(sha256(b"v-fund"), 0, sequence=12), TxIn(sha256(b"v-fund"), 1, sequence=0)),
            vout=(TxOut(2_500, _dummy_spk(b"dest")),),
            witnesses=((), ()),
        )
        sig, _ = build_pqbind_witness_item(
            flags, tx0, prevs, 0, tapleaf_hash(leaf), wots_key=kp, adaptor_preimage=adaptor, salt=sha256(b"vs")[:16]
        )
        tx = SegWitTx(tx0.version, tx0.vin, tx0.vout, ((sig, leaf, tree.control_block(0)), ()))
        self.assertTrue(verify_pqbind_tapscript_input(tx, prevs, 0)["ok"])

        # CE2: Mutating sighash flag byte 0x00 -> 0x01 or reserved 0x03 fails
        sig_bad_flag = bytes([MODE_ALL_ACP | FLAG_HAS_WOTS | FLAG_HAS_ADAPTOR]) + sig[1:]
        tx_ce2 = SegWitTx(tx.version, tx.vin, tx.vout, ((sig_bad_flag, leaf, tree.control_block(0)), ()))
        with self.assertRaises(PQBindReject):
            verify_pqbind_tapscript_input(tx_ce2, prevs, 0)

        # CE3: Removing / altering sibling input under SIGHASH_DEFAULT fails
        tx_ce3 = SegWitTx(tx.version, (tx.vin[0],), tx.vout, (tx.witnesses[0],))
        with self.assertRaises(PQBindReject):
            verify_pqbind_tapscript_input(tx_ce3, prevs[:1], 0)

        # CE4: Witness bytes do NOT affect txid (SegWit v1 non-malleability)
        self.assertEqual(tx.txid_hex(), tx_ce2.txid_hex())
        self.assertNotEqual(tx.wtxid_hex(), tx_ce2.wtxid_hex())

        # ADV-8a: WOTS+C off-sum counter mutation fails
        bad_ctr = (int.from_bytes(sig[33:37], "little") + 1) & 0xFFFFFFFF
        sig_offsum = sig[:33] + bad_ctr.to_bytes(4, "little") + sig[37:]
        tx_offsum = SegWitTx(tx.version, tx.vin, tx.vout, ((sig_offsum, leaf, tree.control_block(0)), ()))
        with self.assertRaises(PQBindReject):
            verify_pqbind_tapscript_input(tx_offsum, prevs, 0)

        # ADV-8b: Wrong adaptor preimage fails
        sig_bad_ad = sig[:-32] + sha256(b"wrong-adaptor")
        tx_bad_ad = SegWitTx(tx.version, tx.vin, tx.vout, ((sig_bad_ad, leaf, tree.control_block(0)), ()))
        with self.assertRaises(PQBindReject):
            verify_pqbind_tapscript_input(tx_bad_ad, prevs, 0)

        # CSV unsatisfied (sequence=2 < 12) fails
        tx_early = SegWitTx(
            tx.version, (TxIn(tx.vin[0].prev_txid_le, 0, sequence=2), tx.vin[1]), tx.vout, tx.witnesses
        )
        with self.assertRaisesRegex(PQBindReject, "OP_CSV"):
            verify_pqbind_tapscript_input(tx_early, prevs, 0)


if __name__ == "__main__":
    unittest.main()
