#!/usr/bin/env python3
"""JB-PQVM-02: Core 31.1 standardness reproduction, real-length level-64 PQSB,
and DLP-break fixed-disclosure security game.

Explicitly separates ordinary ECDSA authorization from PQSB transaction binding
by giving the adversary an exact discrete-log oracle for every ECDSA/Schnorr key.
All reduced-parameter fixtures are explicitly labeled INSECURE_REDUCED_FIXTURE.
"""
from __future__ import annotations

import copy
import functools
import hashlib
import math
import random
import struct
import sys
import time
from pathlib import Path

from core_node import CoreNode, sha256, sha256d
from pqvm_relation import bip143_sighash, parse_raw_tx, tagged_hash


# ---------------------------------------------------------------------------
# Minimal pure-Python BIP340 Schnorr / BIP341 Taproot helper (for Control C2)
# ---------------------------------------------------------------------------

def _taproot_tweak_and_sign(ecc, internal_priv: int, leaf_script: bytes, tx, input_idx: int, prev_amount: int, prev_spk: bytes) -> tuple[bytes, bytes]:
    """Build a P2TR output with an unspendable OP_RETURN script leaf, then forge
    a key-path Schnorr spend using the DLP-recovered tweaked private key.
    """
    P = ecc.mul(internal_priv)
    d_int = internal_priv if (P[1] % 2 == 0) else (ecc.N - internal_priv)
    px = P[0].to_bytes(32, "big")

    leaf_hash = tagged_hash(b"TapLeaf", b"\xc0" + bytes([len(leaf_script)]) + leaf_script)
    tweak_bytes = tagged_hash(b"TapTweak", px + leaf_hash)
    tweak = int.from_bytes(tweak_bytes, "big") % ecc.N
    # DLP-capable adversary recovers q = dlog_G(Q) directly from on-chain Q = P + t*G
    q_raw = (d_int + tweak) % ecc.N
    Q = ecc.mul(q_raw)
    q = q_raw if (Q[1] % 2 == 0) else (ecc.N - q_raw)
    qx = Q[0].to_bytes(32, "big")
    spk = b"\x51\x20" + qx

    # BIP341 SIGHASH_DEFAULT (0x00) key-path signature message
    sha_prevouts = sha256(b"".join(i.outpoint() for i in tx.inputs))
    sha_amounts = sha256(struct.pack("<q", prev_amount))
    sha_scriptpubkeys = sha256(bytes([len(prev_spk)]) + prev_spk)
    sha_sequences = sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.inputs))
    sha_outputs = sha256(tx.outputs_bytes())
    sigmsg = (
        b"\x00"  # epoch
        + b"\x00"  # hash_type = SIGHASH_DEFAULT
        + struct.pack("<i", tx.version)
        + struct.pack("<I", tx.locktime)
        + sha_prevouts
        + sha_amounts
        + sha_scriptpubkeys
        + sha_sequences
        + sha_outputs
        + b"\x00"  # spend_type (key-path, no annex)
        + struct.pack("<I", input_idx)
    )
    msg = tagged_hash(b"TapSighash", sigmsg)

    # BIP340 deterministic Schnorr signature using recovered q
    aux = bytes(32)
    t_xor = (q ^ int.from_bytes(tagged_hash(b"BIP0340/aux", aux), "big")).to_bytes(32, "big")
    rand_k = int.from_bytes(tagged_hash(b"BIP0340/nonce", t_xor + qx + msg), "big") % ecc.N
    R = ecc.mul(rand_k)
    k = rand_k if (R[1] % 2 == 0) else (ecc.N - rand_k)
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash(b"BIP0340/challenge", rx + qx + msg), "big") % ecc.N
    s = (k + e * q) % ecc.N
    sig64 = rx + s.to_bytes(32, "big")
    return spk, sig64


# ---------------------------------------------------------------------------
# Multi-disclosure arrangement counter (exact DP generalizing pins.arrangements)
# ---------------------------------------------------------------------------

def arrangements_multi(n: int, h: int, k: int, disclosed_gates: set[int], disclosed_tags: set[int]) -> int:
    """Exact number of distinct gate-index orderings accepted by the pin script
    when the forger knows openings `disclosed_gates` and tags `disclosed_tags`.
    Note: a forger also knows SHA256(opening) for every opening in `disclosed_gates`,
    so any disclosed gate NOT used in a gate slot can also serve as a pin tag!
    """
    gates_f = frozenset(disclosed_gates)
    # Any disclosed tag OR any disclosed gate's own tag is available to the forger
    all_tag_pool = frozenset(disclosed_tags | disclosed_gates)

    @functools.lru_cache(None)
    def go(used: frozenset[int], shown: frozenset[int]) -> int:
        i = len(used)
        if i == k:
            rem_gates = len(gates_f - used - shown)
            rem_slots = h - k
            if rem_gates < rem_slots:
                return 0
            return math.perm(rem_gates, rem_slots)
        gone = used | shown
        total = 0
        for g in gates_f - gone:
            at, skip = g + 1, i
            while at < n and (at in gone or skip):
                if at not in gone:
                    skip -= 1
                at += 1
            if at < n and at in (all_tag_pool - gone - {g}):
                total += go(used | {g}, shown | {at})
        return total

    return go(frozenset(), frozenset())


# ---------------------------------------------------------------------------
# DLP-Adversary Fixed-Disclosure Forger (uses ONLY disclosed openings + tags + DLP key!)
# ---------------------------------------------------------------------------

def dlp_forge_fixed_disclosure(
    *,
    pins_mod,
    ecc_mod,
    pr_mod,
    script_mod,
    tx_template,
    amount: int,
    script: bytes,
    codes: list[int],
    n: int,
    h: int,
    k: int,
    limits: tuple[int, ...],
    disclosed_openings: dict[int, bytes],   # pool_idx -> DER opening Sigma_j
    disclosed_tags: dict[int, bytes],       # pool_idx -> SHA256(Sigma_j)
    dlp_recovered_key: int,                 # obtained via DLP oracle on pub in script!
    max_tries: int = 300_000,
    start_lt: int = 500_000_000,
) -> tuple[object | None, int, dict]:
    """Fixed-disclosure adversary with full DLP oracle on ECDSA keys, but ZERO access
    to unopened PQSB commitments. Searches locktime to forge a spend of `tx_template`.
    """
    # Parse s_j directly from the disclosed DER opening Sigma_j = (r, s_j, 0x01)
    s_map: dict[int, int] = {}
    for j, op_der in disclosed_openings.items():
        parsed = ecc_mod.parse_der(op_der)
        assert parsed is not None and parsed[0] == pr_mod.r
        s_map[j] = parsed[1]

    # Available tags include disclosed_tags plus SHA256(opening) for every disclosed opening
    tag_map: dict[int, bytes] = dict(disclosed_tags)
    for j, op_der in disclosed_openings.items():
        tag_map[j] = hashlib.sha256(op_der).digest()

    gate_entries = sorted(disclosed_openings.keys())
    all_tag_entries = set(tag_map.keys())

    # Precompute valid (order, idx, pin_entries) arrangements accepted by the pin script
    valid_arrs: list[tuple[tuple[int, ...], list[int], list[int]]] = []

    def enum_arrs(order: list[int], idx_list: list[int], pin_list: list[int], pool: list[int]) -> None:
        i = len(order)
        if i == h:
            valid_arrs.append((tuple(order), list(idx_list), list(pin_list)))
            return
        for g in gate_entries:
            if g not in pool:
                continue
            d = pool.index(g)
            p2 = pool[:d] + pool[d + 1 :]
            if i < k:
                if d + i >= len(p2):
                    continue
                pin_e = p2[d + i]
                if pin_e not in all_tag_entries:
                    continue
                p3 = p2[: d + i] + p2[d + i + 1 :]
                enum_arrs(order + [g], idx_list + [d], pin_list + [pin_e], p3)
            else:
                enum_arrs(order + [g], idx_list + [d], pin_list, p2)

    enum_arrs([], [], [], list(range(n)))
    assert len(valid_arrs) > 0, "no valid arrangements from disclosed set"

    # Build fast prefix filter on position 0 using ONLY disclosed scalars
    signed_keys = [v for j in gate_entries for v in (s_map[j], ecc_mod.N - s_map[j])]
    nb, prefixes = pr_mod.near_keys(signed_keys, pr_mod.bounds(limits[0])[1])
    shift = 256 - 8 * nb
    sha = hashlib.sha256
    pack = struct.Struct("<II").pack
    from_bytes = int.from_bytes

    tx = copy.deepcopy(tx_template)
    tx.inputs[0].sequence = 0x80000001
    h1 = sha(tx.bip143_preimage(0, script[codes[0] :], amount)[:-8])
    h0 = sha(tx.bip143_preimage(0, script[codes[1] :], amount)[:-8])

    tries = 0
    for lt in range(start_lt, start_lt + max_tries):
        tries += 1
        end = pack(lt, 1)
        x = h1.copy(); x.update(end)
        y = h0.copy(); y.update(end)
        z1 = from_bytes(sha(x.digest()).digest(), "big")
        z0 = from_bytes(sha(y.digest()).digest(), "big")
        if ((z1 - z0) % ecc_mod.N) >> shift not in prefixes:
            continue
        tx.locktime = lt
        dig = [tx.bip143_digest(0, script[at:], amount) for at in codes]
        # Check which disclosed scalars pass each position
        pos_hits: list[dict[int, int]] = []
        ok_all = True
        for i in range(h):
            hits_i: dict[int, int] = {}
            for j in gate_entries:
                e = pr_mod.sign_of(dig[i + 1], dig[i], s_map[j], limits[i])
                if e:
                    hits_i[j] = e
            if not hits_i:
                ok_all = False
                break
            pos_hits.append(hits_i)
        if not ok_all:
            continue
        # Find an admissible arrangement whose openings all pass their slots
        for order, idx_list, pin_list in valid_arrs:
            if all(order[i] in pos_hits[i] for i in range(h)):
                groups = []
                items_ok = True
                for i in range(h):
                    j = order[i]
                    e = pos_hits[i][j]
                    it = pr_mod.items(dig[i + 1], dig[i], s_map[j], e)
                    if it is None:
                        items_ok = False
                        break
                    T, A, B = it
                    g = ([tag_map[pin_list[i]]] if i < k else []) + [
                        T, A, disclosed_openings[j], B, script_mod.encode_num(idx_list[i])
                    ]
                    groups.append(g)
                if not items_ok:
                    continue
                # DLP oracle forges the ordinary ECDSA co-signature!
                last = ecc_mod.der(*ecc_mod.sign(dlp_recovered_key, dig[-1]))
                tx.inputs[0].witness = [last] + [x for g in reversed(groups) for x in g] + [script]
                return tx, tries, {
                    "valid_arrangements": len(valid_arrs),
                    "chosen_order": list(order),
                    "chosen_pins": list(pin_list),
                }
    return None, tries, {"valid_arrangements": len(valid_arrs)}


# ---------------------------------------------------------------------------
# Main runner for Requirements 1 & 2
# ---------------------------------------------------------------------------

def run_dlp_and_level64_suite(upstream_dir: Path, node: CoreNode) -> dict:
    sys.path.insert(0, str(upstream_dir))
    from qsb2 import ecc, model, p2wsh_pins as pins, predicate as pr, script as sc
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    checks: dict[str, bool] = {}

    def ck(name: str, ok: bool) -> None:
        checks[name] = bool(ok)
        if not ok:
            raise AssertionError(f"Check failed: {name}")

    _, good_spk = node.new_spk("good", "bech32")
    _, evil_spk = node.new_spk("evil", "bech32")
    _, other_spk = node.new_spk("other", "bech32")
    amount, payout = 100_000, 96_000

    out: dict = {
        "schema": "jb-pqvm-02-dlp-and-level64-v1",
        "checks": checks,
        "measurements": {},
        "security_game": {},
    }

    # -----------------------------------------------------------------------
    # 0. Verify explicit -acceptnonstdtxn=0 standardness enforcement
    # -----------------------------------------------------------------------
    std_probe = node.verify_standardness_enforced()
    out["measurements"]["standardness_probe"] = std_probe
    ck("core31_standardness_explicitly_enforced", std_probe["nonstd_probe_rejected"])

    # -----------------------------------------------------------------------
    # 1. Control C1: ECDSA-only P2WSH instantly broken under DLP oracle
    # -----------------------------------------------------------------------
    ec_priv = 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF1
    ec_pub = ecc.compress(ecc.mul(ec_priv))
    ec_script = sc.push(ec_pub) + bytes([sc.OP_CHECKSIG])
    ft_ec, fi_ec, _, _, _ = node.fund_p2wsh(ec_script, amount, p2wsh_address, parse_tx)
    tx_ec_evil = Tx(2, 0)
    tx_ec_evil.inputs.append(Input(ft_ec, fi_ec, 0xFFFFFFFD))
    tx_ec_evil.outputs = [(payout, evil_spk)]
    # DLP oracle recovers ec_priv directly from ec_pub in 1 try
    z_ec = tx_ec_evil.bip143_digest(0, ec_script, amount)
    tx_ec_evil.inputs[0].witness = [ecc.der(*ecc.sign(ec_priv, z_ec)), ec_script]
    r_ec = node.relay(tx_ec_evil)
    b_ec = node.mine(tx_ec_evil)
    ck("control_ecdsa_only_broken_by_dlp_relay", r_ec["allowed"])
    ck("control_ecdsa_only_broken_by_dlp_block", bool(b_ec))

    # -----------------------------------------------------------------------
    # 2. Control C2: Taproot (P2TR) with unspendable OP_RETURN script leaf
    #    STILL broken under DLP oracle via key-path spend!
    # -----------------------------------------------------------------------
    nums_priv = 0x50929B74C1A04954B78B4B6035E97A5E078A5A0F28EC96D547BFEE9ACE803AC0
    unspendable_leaf = b"\x6a\x10" + b"unspendable-leaf"
    # Build P2TR spk first, fund it, then forge key-path spend
    dummy_tx = Tx(2, 0); dummy_tx.inputs.append(Input("00" * 32, 0, 0xFFFFFFFD)); dummy_tx.outputs = [(payout, evil_spk)]
    p2tr_spk, _ = _taproot_tweak_and_sign(ecc, nums_priv, unspendable_leaf, dummy_tx, 0, amount, b"\x51\x20" + bytes(32))
    ft_tr, fi_tr, _, _ = node.fund_raw_spk(p2tr_spk, amount, parse_tx)
    tx_tr_evil = Tx(2, 0)
    tx_tr_evil.inputs.append(Input(ft_tr, fi_tr, 0xFFFFFFFD))
    tx_tr_evil.outputs = [(payout, evil_spk)]
    p2tr_spk2, sig64 = _taproot_tweak_and_sign(ecc, nums_priv, unspendable_leaf, tx_tr_evil, 0, amount, p2tr_spk)
    assert p2tr_spk2 == p2tr_spk
    tx_tr_evil.inputs[0].witness = [sig64]
    r_tr = node.relay(tx_tr_evil)
    b_tr = node.mine(tx_tr_evil)
    ck("control_taproot_keypath_broken_by_dlp_relay", r_tr["allowed"])
    ck("control_taproot_keypath_broken_by_dlp_block", bool(b_tr))
    out["measurements"]["taproot_keypath_bypass"] = {
        "p2tr_spk_hex": p2tr_spk.hex(),
        "forged_txid": tx_tr_evil.txid(),
        "relay_allowed": r_tr["allowed"],
        "mined_block": b_tr,
        "implication": "P2TR cannot secure post-quantum BitVM reserves without a soft fork (e.g. BIP360 P2MR).",
    }

    # -----------------------------------------------------------------------
    # 3. Published Level-64 PQSB Profile at REAL signature lengths (58, 59*8)
    # -----------------------------------------------------------------------
    t0 = time.perf_counter()
    lock64 = pins.PinLock.level(64, test=False)
    t_gen = time.perf_counter() - t0
    ck("level64_real_201_ops", lock64.ops() == 201)
    ck("level64_real_script_1985b", len(lock64.script) == 1985)
    ck("level64_real_limits_58_then_59s", lock64.D == (58,) + (59,) * 8)

    ft64, fi64, spk64, _, _ = node.fund_p2wsh(lock64.script, amount, p2wsh_address, parse_tx)
    tx64 = Tx(2, 0)
    tx64.inputs.append(Input(ft64, fi64, 0xFFFFFFFD))
    tx64.outputs = [(payout, good_spk)]
    t1 = time.perf_counter()
    sol64, tries64 = lock64.search(tx64, amount, limit=2_000_000)
    t_search64 = time.perf_counter() - t1
    ck("level64_real_solved_on_cpu", sol64 is not None)
    wit64 = lock64.witness(tx64, amount, sol64)
    tx64.inputs[0].witness = wit64

    # Independent BIP143 verification across every CODESEPARATOR context
    raw64 = parse_raw_tx(tx64.serialize())
    ck(
        "level64_real_all_10_bip143_contexts_match",
        len(lock64.codes) == 10
        and all(
            int.from_bytes(bip143_sighash(raw64, 0, lock64.script[at:], amount, 0x01), "big")
            == tx64.bip143_digest(0, lock64.script[at:], amount)
            for at in lock64.codes
        ),
    )
    ok_model64, why_model64, peak64 = model.run(lock64.script, wit64[:-1], tx64, 0, amount, legacy=False)
    ck("level64_real_model_accept", ok_model64)
    ck("level64_real_p2wsh_standard_limits", len(model.p2wsh_relay_rules(wit64)) == 0)
    r64 = node.relay(tx64)
    ck("level64_real_relay_accept_std", r64["allowed"])

    wit_bytes64 = sum(len(x) for x in wit64)
    out["measurements"]["level64_real_profile"] = {
        "profile": "Espresso SegWit PQSB level 64 (real signature lengths)",
        "security_note": "64.09-bit classical per-trial bound (idealized ~32-bit Grover query bound); research benchmark only, NOT production PQ security.",
        "positions": lock64.h,
        "commitments": lock64.n,
        "pins": lock64.k,
        "limits": list(lock64.D),
        "script_bytes": len(lock64.script),
        "opcount": lock64.ops(),
        "ecdsa_sigops": 4 * lock64.h + 1,
        "witness_items_excl_script": len(wit64) - 1,
        "max_witness_item_bytes": max(len(x) for x in wit64[:-1]),
        "witness_payload_bytes": wit_bytes64,
        "tx_weight": tx64.weight(),
        "tx_vsize": tx64.vsize(),
        "peak_stack": peak64,
        "fee_sats": amount - payout,
        "feerate_sat_vb": round((amount - payout) / tx64.vsize(), 3),
        "arrangements_left": lock64.left,
        "theoretical_forgery_bound_log2": round(math.log2(lock64.forgery_bound()), 3),
        "theoretical_expected_tries": round(lock64.owner_tries(), 1),
        "measured_keygen_s": round(t_gen, 4),
        "measured_solve_s": round(t_search64, 4),
        "measured_tries": tries64,
        "measured_tries_per_sec": round(tries64 / max(t_search64, 1e-6), 1),
        "relay_accept_with_acceptnonstdtxn_0": r64["allowed"],
        "relay_vsize_core": r64.get("vsize"),
        "txid": tx64.txid(),
        "wtxid": sha256d(tx64.serialize())[::-1].hex(),
    }

    # -----------------------------------------------------------------------
    # 4. Control C3: DLP Adversary on Level-64 Real-Length PQSB
    #    Re-signs the ordinary ECDSA co-sig via DLP oracle (lock64.key) AND
    #    even recomputes algebraically valid (A, B, T) for mutated digests!
    # -----------------------------------------------------------------------
    dlp_key64 = lock64.key  # DLP oracle recovers ordinary ECDSA key from pub in lock64.script
    # Extract ONLY the disclosed openings/tags/indices from honest wit64 (no secret pool!)
    disclosed_groups = []
    at_w = 1
    for i in reversed(range(lock64.h)):
        g_len = 6 if i < lock64.k else 5
        g = wit64[at_w : at_w + g_len]
        at_w += g_len
        disclosed_groups.append((i, g))
    disclosed_groups.reverse()  # index 0..h-1

    def resign_ecdsa_only(mut_tx):
        """DLP adversary re-signs ONLY the final ordinary ECDSA co-sig for mut_tx."""
        dig_m = lock64.digests(mut_tx, amount)
        new_last = ecc.der(*ecc.sign(dlp_key64, dig_m[-1]))
        w = list(wit64)
        w[0] = new_last
        mut_tx.inputs[0].witness = w

    def resign_ecdsa_and_recompute_ABT(mut_tx):
        """Stronger DLP adversary: re-signs ordinary ECDSA co-sig AND recomputes
        algebraically valid (T_i, A_i, B_i) for EVERY PQSB gate from the disclosed
        openings Sigma_j, so ALL 33 ECDSA checks pass — ONLY OP_SIZE <D_i> stops it!
        """
        dig_m = lock64.digests(mut_tx, amount)
        new_groups = []
        for i, g in disclosed_groups:
            tag_prefix = [g[0]] if i < lock64.k else []
            opening_der = g[-3]
            idx_enc = g[-1]
            _, s_j, _ = ecc.parse_der(opening_der)
            # Pick e=1; T_i is algebraically valid for (A_i, B_i, z1, z0) regardless of length!
            T_i, A_i, B_i = pr.items(dig_m[i + 1], dig_m[i], s_j, 1)
            new_groups.append(tag_prefix + [T_i, A_i, opening_der, B_i, idx_enc])
        new_last = ecc.der(*ecc.sign(dlp_key64, dig_m[-1]))
        mut_tx.inputs[0].witness = [new_last] + [x for g in reversed(new_groups) for x in g] + [lock64.script]

    mutations = [
        ("recipient", lambda t: t.outputs.__setitem__(0, (payout, evil_spk))),
        ("one_sat", lambda t: t.outputs.__setitem__(0, (payout - 1, good_spk))),
        ("locktime", lambda t: setattr(t, "locktime", t.locktime + 1)),
        ("sequence", lambda t: setattr(t.inputs[0], "sequence", t.inputs[0].sequence + 1)),
        ("extra_output", lambda t: t.outputs.append((1000, evil_spk))),
    ]
    for m_name, mut_fn in mutations:
        t_a = copy.deepcopy(tx64); mut_fn(t_a); resign_ecdsa_only(t_a)
        ck(f"dlp_resigned_ecdsa_only_{m_name}_relay_reject", not node.relay(t_a)["allowed"])
        ck(f"dlp_resigned_ecdsa_only_{m_name}_block_reject", node.mine(t_a) is None)

        t_b = copy.deepcopy(tx64); mut_fn(t_b); resign_ecdsa_and_recompute_ABT(t_b)
        ok_b, why_b, _ = model.run(lock64.script, t_b.inputs[0].witness[:-1], t_b, 0, amount, legacy=False)
        ck(f"dlp_recomputed_all33_ecdsa_{m_name}_fails_at_size_gate", (not ok_b) and ("OP_EQUALVERIFY" in why_b))
        ck(f"dlp_recomputed_all33_ecdsa_{m_name}_relay_reject", not node.relay(t_b)["allowed"])
        ck(f"dlp_recomputed_all33_ecdsa_{m_name}_block_reject", node.mine(t_b) is None)

    # -----------------------------------------------------------------------
    # 5. Noncanonical Sighash Flag Audit: Relay Policy (STRICTENC) vs Consensus
    # -----------------------------------------------------------------------
    # Sign the ordinary ECDSA co-sig of tx64 with undefined sighash flag 0x41:
    # (0x41 & 0x1f == 1 -> ALL semantics, but undefined under STRICTENC!)
    tx64_noncanon = copy.deepcopy(tx64)
    raw64_nc = parse_raw_tx(tx64_noncanon.serialize())
    z_last_41 = int.from_bytes(bip143_sighash(raw64_nc, 0, lock64.script[lock64.codes[-1] :], amount, 0x41), "big")
    r_nc, s_nc = ecc.sign(dlp_key64, z_last_41)
    sig_last_41 = ecc.der(r_nc, s_nc, hashtype=0x41)
    w_nc = list(wit64); w_nc[0] = sig_last_41
    tx64_noncanon.inputs[0].witness = w_nc
    r_nc_relay = node.relay(tx64_noncanon)
    b_nc_block = node.mine(tx64_noncanon)
    ck("noncanonical_sighash_0x41_rejected_by_std_relay", not r_nc_relay["allowed"])
    ck("noncanonical_sighash_0x41_accepted_by_consensus_block", bool(b_nc_block))
    # Roll back noncanonical block and mine honest canonical tx64
    node.invalidate(b_nc_block)
    b64 = node.mine(tx64)
    ck("level64_real_block_accept", bool(b64))
    out["measurements"]["noncanonical_sighash_audit"] = {
        "flag_byte": "0x41",
        "relay_allowed": r_nc_relay["allowed"],
        "relay_reason": r_nc_relay.get("reject-reason", ""),
        "consensus_block_accepted": bool(b_nc_block),
        "implication": "STRICTENC rejects undefined sighash bytes in mempool, NOT at consensus; confirms PQSB Lemma 1 delta(D) must sum over all 256 flag bytes.",
    }

    # -----------------------------------------------------------------------
    # 6. Bounded Synthetic DLP Fixed-Disclosure Security Game (1-use vs 2-use!)
    #    EXPLICITLY LABELED INSECURE_REDUCED_FIXTURE!
    # -----------------------------------------------------------------------
    rng_game = random.Random(20261206)
    n_toy, h_toy, k_toy, D_toy = 14, 2, 1, (59, 59)
    p_single = pr.p_upto(59)
    alpha_1_theory = 1 * (p_single ** 2) + 2 * pr.delta(59) + 2 * p_single * pr.delta(59)

    trials_1disc: list[int] = []
    trials_2disc: list[int] = []
    arrs_2disc: list[int] = []
    sample_forged_1_txid = None
    sample_forged_2_txid = None
    num_rounds = 5

    for r_idx in range(num_rounds):
        toy_lock = pins.PinLock.generate(D_toy, n_toy, k_toy)
        ft_t, fi_t, _, _, _ = node.fund_p2wsh(toy_lock.script, amount, p2wsh_address, parse_tx)

        # Honest spend #1
        tx_h1 = Tx(2, 0); tx_h1.inputs.append(Input(ft_t, fi_t, 0xFFFFFFFD)); tx_h1.outputs = [(payout, good_spk)]
        sol_h1, _ = toy_lock.search(tx_h1, amount, limit=200_000)
        assert sol_h1 is not None
        wit_h1 = toy_lock.witness(tx_h1, amount, sol_h1)
        tx_h1.inputs[0].witness = wit_h1
        entries_1 = [j for j, _ in sol_h1]
        _, pins_1 = pins.picks(n_toy, k_toy, entries_1)
        disc_open_1 = {j: toy_lock.openings[j] for j in entries_1}
        disc_tags_1 = {j: toy_lock.tags[j] for j in pins_1}

        # DLP adversary attacks with ONLY 1-disclosure openings + tags + DLP(pub)
        tx_evil_tmpl = Tx(2, 0); tx_evil_tmpl.inputs.append(Input(ft_t, fi_t, 0xFFFFFFFD)); tx_evil_tmpl.outputs = [(payout, evil_spk)]
        forged_1, t1_cnt, meta1 = dlp_forge_fixed_disclosure(
            pins_mod=pins, ecc_mod=ecc, pr_mod=pr, script_mod=sc,
            tx_template=tx_evil_tmpl, amount=amount, script=toy_lock.script, codes=toy_lock.codes,
            n=n_toy, h=h_toy, k=k_toy, limits=D_toy,
            disclosed_openings=disc_open_1, disclosed_tags=disc_tags_1,
            dlp_recovered_key=toy_lock.key,
            max_tries=250_000, start_lt=500_000_000 + r_idx * 500_000,
        )
        assert forged_1 is not None, f"1-disclosure bounded forgery did not finish in round {r_idx}"
        trials_1disc.append(t1_cnt)
        if r_idx == 0:
            r_f1 = node.relay(forged_1)
            b_f1 = node.mine(forged_1)
            ck("bounded_toy_dlp_1disc_forgery_relay_accept", r_f1["allowed"])
            ck("bounded_toy_dlp_1disc_forgery_block_accept", bool(b_f1))
            sample_forged_1_txid = forged_1.txid()

        # Reckless 2nd spend with SAME pool (one-time reuse!) -> distinct destination
        tx_h2 = Tx(2, 0); tx_h2.inputs.append(Input(ft_t, fi_t, 0xFFFFFFFD)); tx_h2.outputs = [(payout - 500, other_spk)]
        sol_h2, _ = toy_lock.search(tx_h2, amount, limit=200_000)
        assert sol_h2 is not None
        entries_2 = [j for j, _ in sol_h2]
        _, pins_2 = pins.picks(n_toy, k_toy, entries_2)
        disc_open_2 = dict(disc_open_1); disc_open_2.update({j: toy_lock.openings[j] for j in entries_2})
        disc_tags_2 = dict(disc_tags_1); disc_tags_2.update({j: toy_lock.tags[j] for j in pins_2})
        a2_cnt = arrangements_multi(n_toy, h_toy, k_toy, set(disc_open_2.keys()), set(disc_tags_2.keys()))
        arrs_2disc.append(a2_cnt)

        forged_2, t2_cnt, meta2 = dlp_forge_fixed_disclosure(
            pins_mod=pins, ecc_mod=ecc, pr_mod=pr, script_mod=sc,
            tx_template=tx_evil_tmpl, amount=amount, script=toy_lock.script, codes=toy_lock.codes,
            n=n_toy, h=h_toy, k=k_toy, limits=D_toy,
            disclosed_openings=disc_open_2, disclosed_tags=disc_tags_2,
            dlp_recovered_key=toy_lock.key,
            max_tries=250_000, start_lt=510_000_000 + r_idx * 500_000,
        )
        assert forged_2 is not None
        trials_2disc.append(t2_cnt)
        if r_idx == 1:
            r_f2 = node.relay(forged_2)
            b_f2 = node.mine(forged_2)
            ck("bounded_toy_dlp_2disc_forgery_relay_accept", r_f2["allowed"])
            ck("bounded_toy_dlp_2disc_forgery_block_accept", bool(b_f2))
            sample_forged_2_txid = forged_2.txid()

    ck("bounded_toy_reuse_strictly_expands_arrangements", all(a > 1 for a in arrs_2disc))

    # Exact combinatorial reuse blowup on REAL published profiles (2 disjoint spends)
    # 1. Level 64/80/88 layout (n=79, h=9, k=4): 2 disjoint spends -> 18 gates, 8 tags
    #    Lower bound (pairing each pinned slot with its own original tag from either spend,
    #    then picking 5 unpinned slots from remaining 18 - 4 = 14 disclosed openings):
    #    >= 2^4 * P(14, 5) = 16 * 240,240 = 3,843,840 vs 120!
    reuse_9_4_lb = (2 ** 4) * math.perm(18 - 4, 9 - 4)
    # 2. Level 87/95 layout (n=88, h=8, k=6): 2 disjoint spends -> 16 gates, 12 tags
    reuse_8_6_lb = (2 ** 6) * math.perm(16 - 6, 8 - 6)
    # Exact DP check on a concrete disjoint 2-spend pair for (79, 9, 4) and (88, 8, 6)
    g1_a, t1_a = {0, 4, 8, 12, 20, 22, 24, 26, 28}, {1, 6, 11, 16}
    g2_a, t2_a = {32, 36, 40, 44, 52, 54, 56, 58, 60}, {33, 38, 43, 48}
    exact_2spend_79_9_4 = arrangements_multi(79, 9, 4, g1_a | g2_a, t1_a | t2_a)
    g1_b, t1_b = {0, 4, 8, 12, 16, 20, 30, 32}, {1, 6, 11, 16 + 1, 21, 26}
    # Ensure disjointness on (88, 8, 6): pick cleanly via pins.picks
    e1_b = [0, 3, 7, 12, 18, 25, 35, 37]
    _, p1_b = pins.picks(88, 6, e1_b)
    e2_b = [40, 43, 47, 52, 58, 65, 75, 77]
    _, p2_b = pins.picks(88, 6, e2_b)
    exact_2spend_88_8_6 = arrangements_multi(88, 8, 6, set(e1_b) | set(e2_b), set(p1_b) | set(p2_b))
    ck("real_level_reuse_blowup_computed", exact_2spend_79_9_4 >= reuse_9_4_lb and exact_2spend_88_8_6 >= reuse_8_6_lb)

    # -----------------------------------------------------------------------
    # 7. Adaptive Statement Selection / Cutoff Audit + Shared-Digest Bias
    # -----------------------------------------------------------------------
    hist_9_4 = pins.sample(79, 9, 4, 2000, seed=7)
    hist_8_6 = pins.sample(88, 8, 6, 2000, seed=7)
    ck("cutoff_prevents_adaptive_arrangement_inflation", max(hist_9_4.keys()) > 120 and max(hist_8_6.keys()) > 2)
    mod_q_bias_log2 = math.log2(((1 << 256) - ecc.N) / (1 << 256))

    # -----------------------------------------------------------------------
    # 8. Split-Input CE3 Reproduction + Fixed-Disclosure Multi-Input Binding
    # -----------------------------------------------------------------------
    # Two independent PQSB locks (reduced all-59 labeled INSECURE_REDUCED_FIXTURE)
    lk_a = pins.PinLock.level(64, test=True)
    lk_b = pins.PinLock.level(64, test=True)
    ft_a, fi_a, _, _, _ = node.fund_p2wsh(lk_a.script, amount, p2wsh_address, parse_tx)
    ft_b, fi_b, _, _, _ = node.fund_p2wsh(lk_b.script, amount, p2wsh_address, parse_tx)

    # (a) Honest 2-input joint tx spending BOTH UTXO_A and UTXO_B (SIGHASH_ALL commits both!)
    #     Notice input 0 & input 1 share locktime AND hashSequences commits both sequences!
    #     With reduced all-59 lengths, solving both jointly takes ~1/(theta_A * theta_B) tries.
    tx_joint = Tx(2, 0)
    tx_joint.inputs.append(Input(ft_a, fi_a, 0x80000001))
    tx_joint.inputs.append(Input(ft_b, fi_b, 0x80000001))
    tx_joint.outputs = [(2 * amount - 10_000, good_spk)]

    def try_input(lk, tx_obj, inp_idx):
        dig = [tx_obj.bip143_digest(inp_idx, lk.script[at:], amount) for at in lk.codes]
        cand = [lk.matches(dig[i + 1], dig[i], lk.D[i]) for i in range(lk.h)]
        if any(not c for c in cand):
            return None
        sol = lk.assign(cand)
        if sol and all(pr.items(dig[i + 1], dig[i], lk.s[j], e) for i, (j, e) in enumerate(sol)):
            return sol, dig
        return None

    joint_tries = 0
    joint_sol = None
    for lt in range(500_000_000, 500_500_000):
        joint_tries += 1
        tx_joint.locktime = lt
        ra = try_input(lk_a, tx_joint, 0)
        if not ra:
            continue
        rb = try_input(lk_b, tx_joint, 1)
        if rb:
            joint_sol = (ra, rb)
            break
    ck("joint_two_input_pqsb_solved", joint_sol is not None)
    (sol_ja, dig_ja), (sol_jb, dig_jb) = joint_sol

    def build_wit_for_input(lk, sol, dig):
        idx, tags = pins.picks(lk.n, lk.k, [j for j, _ in sol])
        groups = []
        for i, (j, e) in enumerate(sol):
            T, A, B = pr.items(dig[i + 1], dig[i], lk.s[j], e)
            groups.append(([lk.tags[tags[i]]] if i < lk.k else []) + [T, A, lk.openings[j], B, sc.encode_num(idx[i])])
        last = ecc.der(*ecc.sign(lk.key, dig[-1]))
        return [last] + [x for g in reversed(groups) for x in g] + [lk.script]

    tx_joint.inputs[0].witness = build_wit_for_input(lk_a, sol_ja, dig_ja)
    tx_joint.inputs[1].witness = build_wit_for_input(lk_b, sol_jb, dig_jb)
    r_joint = node.relay(tx_joint)
    ck("joint_two_input_pqsb_relay_accept", r_joint["allowed"])

    # (b) Fixed-disclosure DLP adversary strips UTXO_B from tx_joint and re-signs ECDSA on UTXO_A
    tx_strip = Tx(2, tx_joint.locktime)
    tx_strip.inputs.append(Input(ft_a, fi_a, tx_joint.inputs[0].sequence))
    tx_strip.outputs = [(payout, evil_spk)]
    w_strip = list(tx_joint.inputs[0].witness)
    z_strip_last = tx_strip.bip143_digest(0, lk_a.script[lk_a.codes[-1] :], amount)
    w_strip[0] = ecc.der(*ecc.sign(lk_a.key, z_strip_last))
    tx_strip.inputs[0].witness = w_strip
    ck("fixed_disclosure_strip_second_input_relay_reject", not node.relay(tx_strip)["allowed"])
    ck("fixed_disclosure_strip_second_input_block_reject", node.mine(tx_strip) is None)
    b_joint = node.mine(tx_joint)
    ck("joint_two_input_pqsb_block_accept", bool(b_joint))

    # (c) Rollback tx_joint: malicious owner holding pool_A spends UTXO_A alone without UTXO_B (reproduces FAD05 CE3!)
    node.invalidate(b_joint)
    tx_split = Tx(2, 0); tx_split.inputs.append(Input(ft_a, fi_a, 0xFFFFFFFD)); tx_split.outputs = [(payout, evil_spk)]
    sol_sp, _ = lk_a.search(tx_split, amount, limit=200_000)
    tx_split.inputs[0].witness = lk_a.witness(tx_split, amount, sol_sp)
    b_split = node.mine(tx_split)
    ck("ce3_split_input_owner_spends_utxoA_alone", bool(b_split) and node.call("gettxout", ft_b, fi_b, False) is not None)

    out["security_game"] = {
        "bounded_fixed_disclosure_game": {
            "label": "INSECURE_REDUCED_FIXTURE",
            "params": {"n": n_toy, "h": h_toy, "k": k_toy, "limits": list(D_toy)},
            "rounds": num_rounds,
            "theoretical_alpha_1disc_log2": round(math.log2(alpha_1_theory), 3),
            "theoretical_expected_trials_1disc": round(1.0 / alpha_1_theory, 1),
            "empirical_trials_1disc": trials_1disc,
            "empirical_mean_1disc": round(sum(trials_1disc) / len(trials_1disc), 1),
            "sample_forged_1disc_txid": sample_forged_1_txid,
            "arrangements_2disc": arrs_2disc,
            "empirical_trials_2disc": trials_2disc,
            "empirical_mean_2disc": round(sum(trials_2disc) / len(trials_2disc), 1),
            "sample_forged_2disc_txid": sample_forged_2_txid,
        },
        "real_profile_one_time_reuse_degradation": {
            "layout_79_9_4_single_arrangements": 120,
            "layout_79_9_4_two_disjoint_spends_arrangements_exact": exact_2spend_79_9_4,
            "layout_79_9_4_bits_lost_on_single_reuse": round(math.log2(exact_2spend_79_9_4 / 120), 2),
            "layout_88_8_6_single_arrangements": 2,
            "layout_88_8_6_two_disjoint_spends_arrangements_exact": exact_2spend_88_8_6,
            "layout_88_8_6_bits_lost_on_single_reuse": round(math.log2(exact_2spend_88_8_6 / 2), 2),
        },
        "adaptive_cutoff_and_conditional_digests": {
            "sample_2000_hist_79_9_4": {str(k_): v_ for k_, v_ in hist_9_4.items()},
            "sample_2000_hist_88_8_6": {str(k_): v_ for k_, v_ in hist_8_6.items()},
            "sha256_mod_q_statistical_distance_log2": round(mod_q_bias_log2, 2),
            "shared_digest_bijection": "d_i = 2*(z_{i+1} - z_i) mod q is bijective on (ZMod q)^(h+1) for fixed z_0; independent uniform digests yield independent uniform differences.",
        },
        "split_input_ce3_and_joint_spend": {
            "label": "INSECURE_REDUCED_FIXTURE (all-59 test lengths for joint search speed)",
            "joint_two_input_trials": joint_tries,
            "joint_two_input_vsize": tx_joint.vsize(),
            "joint_work_scaling_note": "SIGHASH_ALL hashSequences commits all input sequences, so varying seq_1 invalidates input 0; joint honest work scales multiplicatively as 1/(theta_A * theta_B) (~2^31.6 at level 64, ~2^63.6 at level 80).",
        },
    }
    return out
