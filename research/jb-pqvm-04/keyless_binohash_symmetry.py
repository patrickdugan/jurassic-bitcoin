#!/usr/bin/env python3
"""JB-PQVM-04: Live Core 31.1 proof of the Keyless Grinding Symmetry Obstruction.

Implements the exact Arm B Signet interface (oracle preimage gate + dynamic
allowlist selector Alice/Carol + Binohash FindAndDelete subset fingerprint +
OP_SIZE <= D puzzle gate) with NO secret trapdoor pool, under unmodified stock
Bitcoin Core 31.1 consensus (miner-direct bare legacy).

Demonstrates empirically that ANY keyless Binohash/FindAndDelete construction
without OP_CAT or TXCOMMIT has W_attacker == W_honest: a theft transaction
paying unallowlisted Mallory reuses the exact same oracle preimage and subset
fingerprint and confirms on stock Core 31.1 with identical grinding work.
"""
from __future__ import annotations

import hashlib
import math
import statistics
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "jb-pqvm-02"))
from core_node import CoreNode, sha256, sha256d

OP_0 = 0x00
OP_IF = 0x63
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_VERIFY = 0x69
OP_TOALTSTACK = 0x6B
OP_FROMALTSTACK = 0x6C
OP_OVER = 0x78
OP_SWAP = 0x7C
OP_SIZE = 0x82
OP_EQUALVERIFY = 0x88
OP_LESSTHANOREQUAL = 0xA1
OP_SHA256 = 0xA8
OP_CHECKMULTISIG = 0xAE


def _make_dummy_sig(ecc, x_coord: int) -> tuple[bytes, int, tuple[int, int]]:
    """Build a valid 9-byte strict DER dummy signature (r=x_coord, s=1, ALL) with lifted R."""
    R = ecc.lift_x(x_coord, odd=False)
    assert R is not None
    sig = ecc.der(x_coord, 1, hashtype=1)
    assert len(sig) == 9
    return sig, x_coord, R


def _recover_dummy_pubkey(ecc, z: int, r_j: int, R_j: tuple[int, int]) -> bytes:
    """Compute Q = r_j^-1 * (1 * R_j - z * G) so ECDSA verify(Q, z, r_j, 1) holds."""
    # R_j - z*G
    neg_zG = ecc.mul((ecc.N - (z % ecc.N)) % ecc.N)
    pt = ecc.add(R_j, neg_zG)
    Q = ecc.mul(ecc.inv(r_j), pt)
    assert Q is not None
    return ecc.compress(Q)


def build_keyless_binohash_script(sc, oracle_commit: bytes, j_alice: bytes, j_carol: bytes, p_pub: bytes, d_limit: int) -> bytes:
    """Bare legacy keyless Binohash script matching Arm B's oracle + allowlist interface.
    scriptSig (bottom -> top): [b"", nonce_sig, D_pub_key, recipient_sel, oracle_preimage]
    """
    s = bytearray()
    # 1. Exact Arm B oracle preimage gate
    s += bytes([OP_SHA256]) + sc.push(oracle_commit) + bytes([OP_EQUALVERIFY])
    # 2. Dynamic allowlist selector -> FindAndDelete fingerprint J_carol (1) or J_alice (0)
    s += bytes([OP_IF]) + sc.push(j_carol) + bytes([OP_ELSE]) + sc.push(j_alice) + bytes([OP_ENDIF])
    # 3. Stack: [b"", nonce_sig, D_pub_key, J_sel] -> move D_pub_key to altstack
    s += bytes([OP_SWAP, OP_TOALTSTACK])
    # 4. Binohash size puzzle gate on nonce_sig: len(nonce_sig) <= d_limit (drop the OP_OVER copy!)
    s += bytes([OP_OVER, OP_SIZE]) + sc.num(d_limit) + bytes([OP_LESSTHANOREQUAL, OP_VERIFY, sc.OP_DROP])
    # 5. 2-of-2 CHECKMULTISIG (triggers FindAndDelete of J_sel from scriptCode!)
    s += sc.num(2) + sc.push(p_pub) + bytes([OP_FROMALTSTACK]) + sc.num(2) + bytes([OP_CHECKMULTISIG])
    return bytes(s)


def grind_keyless_spend(
    *,
    ecc,
    pr,
    sc,
    Tx_cls,
    Input_cls,
    funding_txid: str,
    funding_vout: int,
    lock_script: bytes,
    dest_spk: bytes,
    payout_sats: int,
    oracle_preimage: bytes,
    recipient_sel: int,
    j_sel: bytes,
    r_j: int,
    R_j: tuple[int, int],
    p_priv: int,
    d_limit: int,
    start_lt: int,
    max_tries: int = 500_000,
) -> tuple[object, int, int]:
    """Grind nLockTime with public key p_priv and fixed k=(N+1)/2 (21-byte r)
    until DER(r, low_s, ALL) has length <= d_limit over FindAndDelete(script, J_sel).
    Works identically for honest Carol AND theft Mallory!
    """
    code_after_fad = sc.find_and_delete(lock_script, j_sel)
    assert len(code_after_fad) < len(lock_script), "FindAndDelete must remove J_sel push"

    # Compute exact max low-s bound for DER length <= d_limit (with fixed 21-byte pr.r)
    # DER length = 7 + 21 + der_len(s) <= d_limit -> der_len(s) <= d_limit - 28
    max_s_bytes = d_limit - 28
    max_low_s = (1 << (8 * max_s_bytes - 1)) - 1  # high bit 0 -> exact DER length <= max_s_bytes

    tx = Tx_cls(2, start_lt)
    tx.inputs.append(Input_cls(funding_txid, funding_vout, 0xFFFFFFFD))
    tx.outputs = [(payout_sats, dest_spk)]

    # Fixed public nonce k = (N+1)/2 -> k^-1 = 2, r = pr.r (21 bytes DER)
    rk_term = (pr.r * p_priv) % ecc.N
    sel_bytes = b"\x01" if recipient_sel else b""

    for i in range(1, max_tries + 1):
        tx.locktime = start_lt + i
        z = tx.legacy_digest(0, code_after_fad)
        s_raw = (2 * (z + rk_term)) % ecc.N
        s_low = min(s_raw, ecc.N - s_raw)
        if 1 <= s_low <= max_low_s:
            nonce_sig = ecc.der(pr.r, s_low, hashtype=1)
            if len(nonce_sig) <= d_limit:
                # Recompute legacy digest with FindAndDelete(nonce_sig) too (nonce_sig not in script)
                assert sc.find_and_delete(code_after_fad, nonce_sig) == code_after_fad
                d_pub = _recover_dummy_pubkey(ecc, z, r_j, R_j)
                items = [b"", nonce_sig, d_pub, sel_bytes, oracle_preimage]
                tx.inputs[0].script_sig = b"".join(sc.push(x) for x in items)
                return tx, i, len(nonce_sig)
    raise RuntimeError(f"hit max_tries={max_tries} at d_limit={d_limit}")


def run_keyless_symmetry_suite(upstream_dir: Path, node: CoreNode) -> dict:
    sys.path.insert(0, str(upstream_dir))
    from qsb2 import ecc, model, predicate as pr, script as sc
    from qsb2.tx import Input, Tx, parse_tx

    checks: dict[str, bool] = {}

    def ck(name: str, ok: bool) -> None:
        checks[name] = bool(ok)
        if not ok:
            raise AssertionError(f"Check failed: {name}")

    _, carol_spk = node.new_spk("carol_allowlisted", "bech32")
    _, mallory_spk = node.new_spk("mallory_thief", "bech32")

    oracle_preimage = sha256(b"SPIRAL-SIGNET-ARMB/ALICE_WINS/preimage")
    oracle_commit = sha256(oracle_preimage)

    # Public dummy signatures for Alice (x=1) and Carol (x=2)
    j_alice, r_alice, R_alice = _make_dummy_sig(ecc, 1)
    j_carol, r_carol, R_carol = _make_dummy_sig(ecc, 2)

    # PUBLIC puzzle key (NO secret trapdoor — keyless construction!)
    p_priv = 1  # publicly known scalar G!
    p_pub = ecc.compress(ecc.mul(p_priv))

    amount, payout = 100_000, 96_000

    # --- 1. Live Core 31.1 proof at D=58 (1/65,536 puzzle) ---
    d_58 = 58
    script_58 = build_keyless_binohash_script(sc, oracle_commit, j_alice, j_carol, p_pub, d_58)
    ck("keyless_bino_script_compact", len(script_58) < 200 and sc.count_ops(script_58) <= 20)

    # Fund bare legacy script via miner-direct block (mempool rejects nonstandard bare output)
    ft58, fi58, fund_raw58, _ = node.fund_raw_spk(script_58, amount, parse_tx)
    r_fund58 = node.relay(fund_raw58.hex())
    # Note: funding is already mined; test a fresh funding relay probe in legacy_pqsb_audit too.

    t0 = time.perf_counter()
    tx_honest_58, tries_h58, siglen_h58 = grind_keyless_spend(
        ecc=ecc, pr=pr, sc=sc, Tx_cls=Tx, Input_cls=Input,
        funding_txid=ft58, funding_vout=fi58, lock_script=script_58,
        dest_spk=carol_spk, payout_sats=payout,
        oracle_preimage=oracle_preimage, recipient_sel=1,
        j_sel=j_carol, r_j=r_carol, R_j=R_carol,
        p_priv=p_priv, d_limit=d_58, start_lt=500_000_000, max_tries=500_000,
    )
    dt_h58 = time.perf_counter() - t0

    # Theft attack: Mallory reuses EXACT same oracle preimage + Carol's FindAndDelete subset J_carol!
    t1 = time.perf_counter()
    tx_theft_58, tries_t58, siglen_t58 = grind_keyless_spend(
        ecc=ecc, pr=pr, sc=sc, Tx_cls=Tx, Input_cls=Input,
        funding_txid=ft58, funding_vout=fi58, lock_script=script_58,
        dest_spk=mallory_spk, payout_sats=payout,
        oracle_preimage=oracle_preimage, recipient_sel=1,
        j_sel=j_carol, r_j=r_carol, R_j=R_carol,
        p_priv=p_priv, d_limit=d_58, start_lt=501_000_000, max_tries=500_000,
    )
    dt_t58 = time.perf_counter() - t1

    # Mempool rejects miner-direct FindAndDelete spend under -acceptnonstdtxn=0
    r_h58 = node.relay(tx_honest_58)
    r_t58 = node.relay(tx_theft_58)
    ck("keyless_bino_honest_rejected_by_std_mempool", not r_h58["allowed"])
    ck("keyless_bino_theft_rejected_by_std_mempool", not r_t58["allowed"])

    # Wrong oracle preimage control -> consensus REJECTS
    tx_bad_oracle = Tx(2, tx_honest_58.locktime)
    tx_bad_oracle.inputs.append(Input(ft58, fi58, 0xFFFFFFFD))
    tx_bad_oracle.outputs = tx_honest_58.outputs
    # Replace last push (oracle preimage) with wrong preimage
    orig_pushes = [sc.push_value(o, it) for o, it in sc.parse(tx_honest_58.inputs[0].script_sig)]
    bad_pushes = orig_pushes[:-1] + [sha256(b"wrong-oracle-preimage")]
    tx_bad_oracle.inputs[0].script_sig = b"".join(sc.push(x) for x in bad_pushes)
    ck("keyless_bino_wrong_oracle_consensus_reject", node.mine(tx_bad_oracle) is None)

    # Oversized nonce_sig (> d_limit) control -> consensus REJECTS
    tx_oversize = Tx(2, tx_honest_58.locktime)
    tx_oversize.inputs.append(Input(ft58, fi58, 0xFFFFFFFD))
    tx_oversize.outputs = tx_honest_58.outputs
    code_fad_c = sc.find_and_delete(script_58, j_carol)
    z_ov = tx_oversize.legacy_digest(0, code_fad_c)
    big_sig = ecc.der(*ecc.sign(p_priv, z_ov))  # ~71 bytes > 58!
    assert len(big_sig) > d_58
    ov_pushes = [b"", big_sig, orig_pushes[2], orig_pushes[3], oracle_preimage]
    tx_oversize.inputs[0].script_sig = b"".join(sc.push(x) for x in ov_pushes)
    ck("keyless_bino_oversized_sig_consensus_reject", node.mine(tx_oversize) is None)

    # Consensus (miner-direct) ACCEPTS honest Carol spend!
    b_h58 = node.mine(tx_honest_58)
    ck("keyless_bino_honest_carol_consensus_accept", bool(b_h58))

    # Roll back honest block -> Consensus (miner-direct) ALSO ACCEPTS Mallory's theft!
    node.invalidate(b_h58)
    b_t58 = node.mine(tx_theft_58)
    ck("keyless_bino_theft_mallory_consensus_accept", bool(b_t58))

    # --- 2. Statistical symmetry test across 16 independent trials at D=59 (expected ~256 tries each) ---
    d_59 = 59
    script_59 = build_keyless_binohash_script(sc, oracle_commit, j_alice, j_carol, p_pub, d_59)
    ft59, fi59, _, _ = node.fund_raw_spk(script_59, amount, parse_tx)
    honest_trials: list[int] = []
    theft_trials: list[int] = []
    for k in range(16):
        _, th, _ = grind_keyless_spend(
            ecc=ecc, pr=pr, sc=sc, Tx_cls=Tx, Input_cls=Input,
            funding_txid=ft59, funding_vout=fi59, lock_script=script_59,
            dest_spk=carol_spk, payout_sats=payout,
            oracle_preimage=oracle_preimage, recipient_sel=1,
            j_sel=j_carol, r_j=r_carol, R_j=R_carol,
            p_priv=p_priv, d_limit=d_59, start_lt=510_000_000 + k * 50_000, max_tries=50_000,
        )
        _, tt, _ = grind_keyless_spend(
            ecc=ecc, pr=pr, sc=sc, Tx_cls=Tx, Input_cls=Input,
            funding_txid=ft59, funding_vout=fi59, lock_script=script_59,
            dest_spk=mallory_spk, payout_sats=payout,
            oracle_preimage=oracle_preimage, recipient_sel=1,
            j_sel=j_carol, r_j=r_carol, R_j=R_carol,
            p_priv=p_priv, d_limit=d_59, start_lt=520_000_000 + k * 50_000, max_tries=50_000,
        )
        honest_trials.append(th)
        theft_trials.append(tt)

    mean_h = statistics.mean(honest_trials)
    mean_t = statistics.mean(theft_trials)
    ratio = mean_t / mean_h
    ck("keyless_bino_empirical_symmetry_holds", 0.25 <= ratio <= 4.0)

    return {
        "schema": "jb-pqvm-04-keyless-binohash-symmetry-v1",
        "checks": checks,
        "d58_live_core31": {
            "d_limit": d_58,
            "theoretical_expected_tries": 65536,
            "script_bytes": len(script_58),
            "opcount": sc.count_ops(script_58),
            "honest_carol_tries": tries_h58,
            "honest_carol_sig_bytes": siglen_h58,
            "honest_carol_seconds": round(dt_h58, 3),
            "honest_carol_txid": tx_honest_58.txid(),
            "honest_carol_block": b_h58,
            "honest_mempool_reason": r_h58.get("reject-reason", ""),
            "theft_mallory_tries": tries_t58,
            "theft_mallory_sig_bytes": siglen_t58,
            "theft_mallory_seconds": round(dt_t58, 3),
            "theft_mallory_txid": tx_theft_58.txid(),
            "theft_mallory_block": b_t58,
            "theft_mempool_reason": r_t58.get("reject-reason", ""),
        },
        "d59_symmetry_trials_16": {
            "d_limit": d_59,
            "theoretical_expected_tries": 256,
            "honest_trials": honest_trials,
            "theft_trials": theft_trials,
            "mean_honest": round(mean_h, 1),
            "mean_theft": round(mean_t, 1),
            "attacker_to_honest_ratio": round(ratio, 3),
        },
        "conclusion": (
            "Without a secret trapdoor pool, connecting a Binohash FindAndDelete subset fingerprint "
            "to an oracle/proof state inside stock Script yields W_attacker == W_honest: Mallory reuses "
            "the exact same oracle preimage and Carol subset and steals funds on unmodified Core 31.1."
        ),
    }


if __name__ == "__main__":
    import json
    import os

    upstream = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ["PQSB_APP_DIR"]).resolve()
    node = CoreNode(port=18881, acceptnonstdtxn=0, extra=("-connect=0",))
    try:
        res = run_keyless_symmetry_suite(upstream, node)
        print(json.dumps(res, indent=2))
    finally:
        node.stop()
