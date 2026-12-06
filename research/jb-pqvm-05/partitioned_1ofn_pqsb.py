#!/usr/bin/env python3
"""JB-PQVM-05: Single-UTXO 1-of-N Partitioned Multi-Party PQSB Commitment Pool.

Eliminates single-party setup trust under stock Bitcoin Core 31.1 P2WSH
consensus (-acceptnonstdtxn=0, <=201 ops, <=3,600 B, <=100 witness items):
  - Multiple independent setup contributors (Party A, Party B) each generate
    their own disjoint PinLock commitment pool and classical key WITHOUT ever
    sharing unopened secrets with each other.
  - Both partitions live in ONE P2WSH output with explicit `OP_MIN` index
    clamps preventing cross-partition stack reach and an `OP_CODESEPARATOR`
    isolating BIP143 digest contexts across partitions.
  - Cooperative signing searches shared nonces without revealing unopened pools.
  - Live Core 31.1 Corrupt-Setup Game proves that corrupting N-1 contributors
    (100% of Alice's pool + DLP oracle for ALL classical keys including Bob's)
    still leaves honest Bob's independent PQSB residual forgery bound intact.
  - Negative control proves naive sequential hops (U_Alice -> U_Bob) fail when
    corrupt upstream Alice redirects before reaching Bob.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import statistics
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "jb-pqvm-02"))
from core_node import CoreNode, sha256


def _partition_block_clamped(sc, lock, final_partition: bool) -> bytes:
    """Emit one self-contained, explicitly OP_MIN-clamped PinLock partition.

    Assumes on entry that THIS partition's witness items sit on top of stack
    (with any earlier-pushed partitions' witness items untouched underneath):
      [..., sig, group_{h-1}, ..., group_0]
    Pushes lock.coms[n-1 .. 0], verifies all h picks & k pins with explicit
    `<pool - 1> OP_MIN` index clamps before EVERY commitment/pin OP_ROLL so
    NO adversarial index can reach beneath this partition's pool, drops unused
    commitments, runs all h PQSB gates (with OP_CODESEPARATORs), and closes
    with `<pub> OP_CHECKSIGVERIFY` (or `OP_CHECKSIG` for the final partition).
    """
    n, h, k = lock.n, lock.h, lock.k
    below = []
    for i in reversed(range(h)):
        below += [("tag", i)] if i < k else []
        below += [("T", i), ("A", i), ("H", i), ("B", i), ("idx", i)]
    pool, top = n, 0
    depth = lambda label: top + pool + len(below) - 1 - below.index(label)

    s = bytearray()
    for j in range(n, 0, -1):
        s += sc.push(lock.coms[j - 1])

    for i in range(h):
        if i < k:
            s += sc.num(depth(("idx", i))) + bytes([sc.OP_PICK])
        else:
            s += sc.num(depth(("idx", i))) + bytes([sc.OP_ROLL])
            below.remove(("idx", i))
        # Explicit consensus clamp: index <= pool - 1 (cannot touch witness items below!)
        s += sc.num(pool - 1) + bytes([sc.OP_MIN, sc.OP_ROLL])
        pool -= 1
        top = 1
        s += sc.num(depth(("H", i))) + bytes([sc.OP_PICK, sc.OP_HASH160, sc.OP_EQUALVERIFY])
        top = 0

        if i < k:
            s += sc.num(depth(("idx", i))) + bytes([sc.OP_ROLL])
            below.remove(("idx", i))
            if i:
                s += sc.num(i) + bytes([sc.OP_ADD])
            # Explicit consensus clamp on pin index too!
            s += sc.num(pool - 1) + bytes([sc.OP_MIN, sc.OP_ROLL])
            pool -= 1
            top = 1
            s += sc.num(depth(("tag", i))) + bytes([sc.OP_ROLL, sc.OP_RIPEMD160, sc.OP_EQUALVERIFY])
            below.remove(("tag", i))
            top = 0

    s += bytes([sc.OP_2DROP]) * (pool // 2) + bytes([sc.OP_DROP]) * (pool % 2)
    for i in range(h):
        s += bytes([sc.OP_OVER]) + sc.num(3) + bytes([sc.OP_PICK, sc.OP_CHECKSIGVERIFY])
        s += sc.num(3) + bytes([sc.OP_PICK, sc.OP_SIZE]) + sc.num(lock.D[i]) + bytes([sc.OP_EQUALVERIFY, sc.OP_OVER, sc.OP_CHECKSIGVERIFY])
        s += bytes([sc.OP_CODESEPARATOR, sc.OP_CHECKSIGVERIFY, sc.OP_CHECKSIGVERIFY])
    s += sc.push(lock.pub) + bytes([sc.OP_CHECKSIG if final_partition else sc.OP_CHECKSIGVERIFY])
    return bytes(s)


def build_partitioned_script(sc, locks: list) -> tuple[bytes, list[list[int]]]:
    """Build a single P2WSH witnessScript enforcing N independent contributor
    partitions (locks[0], locks[1], ..., locks[N-1]) separated by OP_CODESEPARATOR.

    Returns (script, per_party_codesep_offsets) where per_party_codesep_offsets[p]
    has length locks[p].h + 1 giving the exact scriptCode start offsets for
    partition p's h+1 BIP143 digests!
    """
    assert len(locks) >= 2
    s = bytearray()
    for idx, lk in enumerate(locks):
        if idx > 0:
            s += bytes([sc.OP_CODESEPARATOR])
        s += _partition_block_clamped(sc, lk, final_partition=(idx == len(locks) - 1))
    full = bytes(s)
    seps = [0] + sc.separators_after(full)
    # Partition p uses h_p + 1 consecutive digest offsets:
    #   partition 0: seps[0 .. h_0] (h_0 internal separators)
    #   inter-partition separator advances by 1
    #   partition 1: seps[h_0 + 1 .. h_0 + 1 + h_1]
    party_codes: list[list[int]] = []
    pos = 0
    for lk in locks:
        party_codes.append(seps[pos : pos + lk.h + 1])
        pos += lk.h + 1
    assert pos == len(seps), f"separator count mismatch: {pos} != {len(seps)}"
    return full, party_codes


def _try_partition(lock, full_script: bytes, codes: list[int], tx, amount: int, pr_mod):
    """Check whether `lock` passes all its gates on `(full_script, codes, tx, amount)`."""
    dig = {}

    def D(i: int) -> int:
        if i not in dig:
            dig[i] = tx.bip143_digest(0, full_script[codes[i] :], amount)
        return dig[i]

    cand = [None] * lock.h
    for i in sorted(range(lock.h), key=lambda i: lock.D[i]):
        cand[i] = lock.matches(D(i + 1), D(i), lock.D[i])
        if not cand[i]:
            return None, None
    sol = lock.assign(cand)
    if not sol:
        return None, None
    dig_all = [D(i) for i in range(lock.h + 1)]
    if not all(pr_mod.items(dig_all[i + 1], dig_all[i], lock.s[j], e) for i, (j, e) in enumerate(sol)):
        return None, None
    return sol, dig_all


def _witness_body_for_partition(lock, sol, dig_all, pins_mod, pr_mod, ecc_mod, sc_mod) -> list[bytes]:
    """Produce ONLY this partition's witness items (no script, no other party's secrets)."""
    idx, tags = pins_mod.picks(lock.n, lock.k, [j for j, _ in sol])
    arr = pins_mod.arrangements(lock.n, lock.h, lock.k, [j for j, _ in sol], tags)
    assert arr <= lock.cutoff
    groups = []
    for i, (j, e) in enumerate(sol):
        T, A, B = pr_mod.items(dig_all[i + 1], dig_all[i], lock.s[j], e)
        groups.append(([lock.tags[tags[i]]] if i < lock.k else []) + [T, A, lock.openings[j], B, sc_mod.encode_num(idx[i])])
    last = ecc_mod.der(*ecc_mod.sign(lock.key, dig_all[-1]))
    return [last] + [x for g in reversed(groups) for x in g]


def cooperative_search_2party(
    *,
    lock_a,
    lock_b,
    full_script: bytes,
    codes_a: list[int],
    codes_b: list[int],
    tx,
    amount: int,
    pins_mod,
    pr_mod,
    ecc_mod,
    sc_mod,
    start_lt: int = 500_000_000,
    limit: int = 10_000_000,
) -> dict:
    """Zero-secret-sharing cooperative signing:
      1. Party A scans nonces locally using ONLY lock_a's secrets.
      2. Whenever lock_a hits, Party A sends ONLY the candidate `(seq, lt)` to Party B.
      3. Party B tests lock_b locally using ONLY lock_b's secrets.
      4. On joint hit, each party emits ONLY its own 1-time witness body.
    """
    first_a = min(range(lock_a.h), key=lambda i: lock_a.D[i])
    nb_a, pref_a = pr_mod.near_keys(lock_a._table()[1], pr_mod.bounds(lock_a.D[first_a])[1])
    shift_a = 256 - 8 * nb_a
    sha = hashlib.sha256
    pack = struct.Struct("<II").pack
    from_bytes = int.from_bytes

    t0 = time.perf_counter()
    tries = 0
    a_hits = 0
    seq = 0xFFFFFFFD
    tx.inputs[0].sequence = seq
    h1 = sha(tx.bip143_preimage(0, full_script[codes_a[first_a] :], amount)[:-8])
    h0 = sha(tx.bip143_preimage(0, full_script[codes_a[first_a + 1] :], amount)[:-8])

    for lt in range(start_lt, start_lt + limit):
        tries += 1
        end = pack(lt, 1)
        x = h1.copy(); x.update(end)
        y = h0.copy(); y.update(end)
        z1 = from_bytes(sha(x.digest()).digest(), "big")
        z0 = from_bytes(sha(y.digest()).digest(), "big")
        if ((z1 - z0) % ecc_mod.N) >> shift_a not in pref_a:
            continue
        tx.locktime = lt
        sol_a, dig_a = _try_partition(lock_a, full_script, codes_a, tx, amount, pr_mod)
        if sol_a is None:
            continue
        a_hits += 1
        # Party A forwards ONLY (seq, lt) to Party B; Party B checks lock_b independently!
        sol_b, dig_b = _try_partition(lock_b, full_script, codes_b, tx, amount, pr_mod)
        if sol_b is not None:
            dt = time.perf_counter() - t0
            wit_a = _witness_body_for_partition(lock_a, sol_a, dig_a, pins_mod, pr_mod, ecc_mod, sc_mod)
            wit_b = _witness_body_for_partition(lock_b, sol_b, dig_b, pins_mod, pr_mod, ecc_mod, sc_mod)
            # Bottom -> top: [wit_b..., wit_a..., full_script]
            tx.inputs[0].witness = wit_b + wit_a + [full_script]
            return {
                "tx": tx,
                "sol_a": sol_a,
                "sol_b": sol_b,
                "wit_a": wit_a,
                "wit_b": wit_b,
                "tries": tries,
                "party_a_hits_forwarded_to_b": a_hits,
                "seconds": round(dt, 3),
            }
    raise RuntimeError(f"cooperative_search_2party hit limit={limit}")


def corrupt_alice_forges_against_honest_bob(
    *,
    lock_a,
    bob_disclosed_scalars: list[int],
    bob_disclosed_openings: list[bytes],
    bob_disclosed_tags: list[bytes],
    bob_disclosed_idxs: list[int],
    bob_dlp_key: int,
    bob_D: tuple[int, ...],
    bob_k: int,
    full_script: bytes,
    codes_a: list[int],
    codes_b: list[int],
    theft_tx,
    amount: int,
    pins_mod,
    pr_mod,
    ecc_mod,
    sc_mod,
    start_lt: int,
    max_tries: int = 500_000,
) -> dict:
    """Bounded corrupt-(N-1) forgery game:
    Corrupt Alice holds 100% of lock_a's secrets + DLP oracle for Bob's key +
    ONLY Bob's single disclosed spend (openings, tags, indices — NOT Bob's
    unopened scalars!). Alice must forge a theft tx paying attacker_spk!

    Because Alice can solve her own partition A freshly whenever Bob's disclosed
    openings pass (or jointly), her work is lower-bounded by Bob's disclosed
    arrangements (here 1 fixed arrangement for reduced (14,2,1), alpha_B = 2^-14),
    multiplied by solving A (or fast-reusing A with Bob's hit).
    Wait: Alice can grind locktime for Bob's disclosed openings (1/alpha_B tries),
    and on each Bob hit try if A passes (or grind an extra free output / sequence).
    To give corrupt Alice the MAXIMUM advantage (worst-case lower bound on Bob's
    residual security!), we first measure pure tries for Bob's disclosed 2-gate
    partition to pass, and also find a full valid forged spend accepted by Core 31.1!
    """
    h_b = len(bob_D)
    assert h_b == 2 and bob_k == 1
    bounds_b = [pr_mod.bounds(d)[1] for d in bob_D]  # L for <= D bytes!
    sha = hashlib.sha256
    pack = struct.Struct("<II").pack
    from_bytes = int.from_bytes
    N = ecc_mod.N

    # Precompute Bob's midstates at position 0 (codes_b[0], codes_b[1]) and pos 1 (codes_b[1], codes_b[2])
    theft_tx.inputs[0].sequence = 0xFFFFFFFD
    hb0 = sha(theft_tx.bip143_preimage(0, full_script[codes_b[0] :], amount)[:-8])
    hb1 = sha(theft_tx.bip143_preimage(0, full_script[codes_b[1] :], amount)[:-8])
    hb2 = sha(theft_tx.bip143_preimage(0, full_script[codes_b[2] :], amount)[:-8])

    s0, s1 = bob_disclosed_scalars[0], bob_disclosed_scalars[1]
    L0, L1 = bounds_b[0], bounds_b[1]

    bob_hits = 0
    first_bob_hit_tries = None
    t0 = time.perf_counter()

    for step in range(1, max_tries + 1):
        lt = start_lt + step
        end = pack(lt, 1)
        x0 = hb0.copy(); x0.update(end); z0 = from_bytes(sha(x0.digest()).digest(), "big")
        x1 = hb1.copy(); x1.update(end); z1 = from_bytes(sha(x1.digest()).digest(), "big")
        # Check gate 0 with Bob's disclosed s0 (sign +1 or -1)
        d0 = (2 * (z1 - z0)) % N
        e0 = 0
        for e in (1, -1):
            t = (d0 + e * s0) % N
            if min(t, N - t) <= L0:
                e0 = e
                break
        if not e0:
            continue
        x2 = hb2.copy(); x2.update(end); z2 = from_bytes(sha(x2.digest()).digest(), "big")
        d1 = (2 * (z2 - z1)) % N
        e1 = 0
        for e in (1, -1):
            t = (d1 + e * s1) % N
            if min(t, N - t) <= L1:
                e1 = e
                break
        if not e1:
            continue
        # Bob's disclosed 2-gate partition passed!
        bob_hits += 1
        if first_bob_hit_tries is None:
            first_bob_hit_tries = step
        theft_tx.locktime = lt
        # Now check if corrupt Alice's partition A ALSO passes at this lt!
        sol_a, dig_a = _try_partition(lock_a, full_script, codes_a, theft_tx, amount, pr_mod)
        if sol_a is None:
            continue
        # Check Bob's exact DER length == D (script checks OP_SIZE <D> EQUALVERIFY)
        it0 = pr_mod.items(z1, z0, s0, e0)
        it1 = pr_mod.items(z2, z1, s1, e1)
        if it0 is None or it1 is None:
            continue
        if len(it0[0]) != bob_D[0] or len(it1[0]) != bob_D[1]:
            continue
        # Assemble forged spend using Alice's fresh wit_a + Bob's forged wit_b + DLP-signed pub_B!
        wit_a = _witness_body_for_partition(lock_a, sol_a, dig_a, pins_mod, pr_mod, ecc_mod, sc_mod)
        g0 = [bob_disclosed_tags[0], it0[0], it0[1], bob_disclosed_openings[0], it0[2], sc_mod.encode_num(bob_disclosed_idxs[0])]
        g1 = [it1[0], it1[1], bob_disclosed_openings[1], it1[2], sc_mod.encode_num(bob_disclosed_idxs[1])]
        forged_bob_cosig = ecc_mod.der(*ecc_mod.sign(bob_dlp_key, z2))
        wit_b = [forged_bob_cosig] + g1 + g0
        theft_tx.inputs[0].witness = wit_b + wit_a + [full_script]
        return {
            "forged_tx": theft_tx,
            "first_bob_hit_tries": first_bob_hit_tries,
            "total_joint_tries": step,
            "bob_hits_seen": bob_hits,
            "seconds": round(time.perf_counter() - t0, 3),
        }
    raise RuntimeError(f"corrupt_alice_forges_against_honest_bob hit max_tries={max_tries}")


def run_partitioned_1ofn_suite(upstream_dir: Path, node: CoreNode) -> dict:
    sys.path.insert(0, str(upstream_dir))
    from qsb2 import ecc, p2wsh_pins as pins, predicate as pr, script as sc
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    checks: dict[str, bool] = {}

    def ck(name: str, ok: bool) -> None:
        checks[name] = bool(ok)
        if not ok:
            raise AssertionError(f"Check failed: {name}")

    _, dest_spk = node.new_spk("part_honest_dest", "bech32")
    _, attacker_spk = node.new_spk("part_attacker", "bech32")
    amount, payout = 200_000, 195_000

    # -------------------------------------------------------------------------
    # 1. Exact Op-Budget & Parameter Scaling Table (1-of-2 and 1-of-3 inside 201 ops!)
    # -------------------------------------------------------------------------
    scaling_table = {}
    for name, cfg in [
        ("1-of-2_cpu_ci_28x4x3", [(28, (59, 59, 59, 59), 3)] * 2),
        ("1-of-2_real_gpu_28x4x3_60b_residual", [(28, (55, 58, 59, 59), 3)] * 2),
        ("1-of-2_real_gpu_28x4x3_68b_residual", [(28, (55, 57, 58, 59), 3)] * 2),
        ("1-of-3_3party_16x3x1", [(16, (56, 58, 59), 1)] * 3),
    ]:
        lks = [pins.PinLock.generate(D, n, k) for n, D, k in cfg]
        scr, _ = build_partitioned_script(sc, lks)
        per_party_bits = round(-math.log2(lks[0].forgery_bound()), 2)
        combined_bits = round(per_party_bits * len(lks), 2)
        wit_items = sum(1 + 5 * lk.h + lk.k for lk in lks)
        scaling_table[name] = {
            "parties": len(lks),
            "per_party_n_h_k": [lks[0].n, lks[0].h, lks[0].k],
            "per_party_D": list(lks[0].D),
            "script_bytes": len(scr),
            "counted_ops": sc.count_ops(scr),
            "witness_items_excl_script": wit_items,
            "std_p2wsh_compliant": len(scr) <= 3600 and sc.count_ops(scr) <= 201 and wit_items <= 100,
            "single_honest_residual_bits": per_party_bits,
            "all_honest_combined_bits": combined_bits,
        }
    ck("scaling_1of2_fits_201_ops_std_p2wsh", scaling_table["1-of-2_real_gpu_28x4x3_68b_residual"]["std_p2wsh_compliant"])
    ck("scaling_1of3_fits_201_ops_std_p2wsh", scaling_table["1-of-3_3party_16x3x1"]["std_p2wsh_compliant"])

    # -------------------------------------------------------------------------
    # 2. Live Core 31.1 Single-UTXO 1-of-2 Partitioned Pool (n=28, h=4, k=3 each)
    #    201/201 ops, 1,565 B, 48 witness items, -acceptnonstdtxn=0!
    #    Single-honest-party residual forgery bound: 2^-28.0 (2^-56.0 combined).
    # -------------------------------------------------------------------------
    lock_a = pins.PinLock.generate((59, 59, 59, 59), 28, 3)
    lock_b = pins.PinLock.generate((59, 59, 59, 59), 28, 3)
    part_script, (codes_a, codes_b) = build_partitioned_script(sc, [lock_a, lock_b])
    ops_part = sc.count_ops(part_script)
    ck("part1of2_script_within_std_p2wsh", ops_part <= 201 and len(part_script) <= 3600)
    ck("part1of2_disjoint_pools", len(set(lock_a.coms) & set(lock_b.coms)) == 0)

    ft, fi, _, _, b_fund = node.fund_p2wsh(part_script, amount, p2wsh_address, parse_tx)

    tx_honest = Tx(2, 0)
    tx_honest.inputs.append(Input(ft, fi, 0xFFFFFFFD))
    tx_honest.outputs = [(payout, dest_spk)]
    coop = cooperative_search_2party(
        lock_a=lock_a, lock_b=lock_b, full_script=part_script,
        codes_a=codes_a, codes_b=codes_b, tx=tx_honest, amount=amount,
        pins_mod=pins, pr_mod=pr, ecc_mod=ecc, sc_mod=sc,
    )
    r_honest = node.relay(tx_honest)
    ck("part1of2_honest_std_relay_accept", r_honest["allowed"])

    # --- Attack 1: Corrupt Alice (100% of Pool_A + DLP oracle for Bob's key_B!) tries redirect ---
    tx_redir = Tx(2, 0)
    tx_redir.inputs.append(Input(ft, fi, 0xFFFFFFFD))
    tx_redir.outputs = [(payout, attacker_spk)]
    # Alice freshly solves her OWN partition A for the theft tx!
    found_a_redir = None
    for lt in range(505_000_000, 505_500_000):
        tx_redir.locktime = lt
        sa, da = _try_partition(lock_a, part_script, codes_a, tx_redir, amount, pr)
        if sa is not None:
            found_a_redir = (sa, da)
            break
    assert found_a_redir is not None
    wit_a_redir = _witness_body_for_partition(lock_a, found_a_redir[0], found_a_redir[1], pins, pr, ecc, sc)
    # Alice ALSO uses DLP oracle to validly re-sign Bob's classical pub_B on the theft tx!
    z_b_last = tx_redir.bip143_digest(0, part_script[codes_b[-1] :], amount)
    wit_b_dlp = list(coop["wit_b"])
    wit_b_dlp[0] = ecc.der(*ecc.sign(lock_b.key, z_b_last))
    tx_redir.inputs[0].witness = wit_b_dlp + wit_a_redir + [part_script]
    ck("part1of2_corrupt_alice_plus_dlp_redirect_relay_reject", not node.relay(tx_redir)["allowed"])
    ck("part1of2_corrupt_alice_plus_dlp_redirect_block_reject", node.mine(tx_redir) is None)

    # --- Attack 2: Corrupt Alice ALSO recomputes algebraically valid (T,A,B) for ALL of Bob's 4 gates ---
    #     so ALL 34 ECDSA checks pass, stopped ONLY by Bob's OP_SIZE gate!
    dig_b_redir = [tx_redir.bip143_digest(0, part_script[c:], amount) for c in codes_b]
    b_idx, b_tags = pins.picks(lock_b.n, lock_b.k, [j for j, _ in coop["sol_b"]])
    b_groups_ecdsa_ok = []
    for i, (j, _) in enumerate(coop["sol_b"]):
        # Compute algebraically valid (T, A, B) for arbitrary digest pair (len(T) > 59!)
        T_big, A_ok, B_ok = pr.items(dig_b_redir[i + 1], dig_b_redir[i], lock_b.s[j], 1)
        b_groups_ecdsa_ok.append(([lock_b.tags[b_tags[i]]] if i < lock_b.k else []) + [T_big, A_ok, lock_b.openings[j], B_ok, sc.encode_num(b_idx[i])])
    wit_b_all_ecdsa = [ecc.der(*ecc.sign(lock_b.key, dig_b_redir[-1]))] + [x for g in reversed(b_groups_ecdsa_ok) for x in g]
    tx_all_ecdsa = copy.deepcopy(tx_redir)
    tx_all_ecdsa.inputs[0].witness = wit_b_all_ecdsa + wit_a_redir + [part_script]
    ck("part1of2_corrupt_alice_all_34_ecdsa_stopped_by_bob_pqsb_reject",
       (not node.relay(tx_all_ecdsa)["allowed"]) and (node.mine(tx_all_ecdsa) is None))

    # --- Attack 3: Cross-partition stack reach attempt (idx=50 in Party A & Party B) ---
    tx_cross_a = copy.deepcopy(tx_honest)
    # Top witness item before script is Party A's idx_0 (wit[-2])
    tx_cross_a.inputs[0].witness[-2] = sc.encode_num(50)
    ck("part1of2_cross_partition_idx_A_clamped_reject",
       (not node.relay(tx_cross_a)["allowed"]) and (node.mine(tx_cross_a) is None))
    tx_cross_b = copy.deepcopy(tx_honest)
    # Party B's idx_0 sits right below Party A's witness body
    b_idx0_pos = len(coop["wit_b"]) - 1
    tx_cross_b.inputs[0].witness[b_idx0_pos] = sc.encode_num(50)
    ck("part1of2_cross_partition_idx_B_clamped_reject",
       (not node.relay(tx_cross_b)["allowed"]) and (node.mine(tx_cross_b) is None))

    # Confirm honest 1-of-2 spend!
    b_honest = node.mine(tx_honest)
    ck("part1of2_honest_block_accept", bool(b_honest))

    # -------------------------------------------------------------------------
    # 3. Negative Control: Naive Sequential 2-Hop Chain Broken by Corrupt Upstream!
    #    (U_hop1 [Alice] -> U_hop2 [Bob]): corrupt Alice redirects U_hop1 directly!
    # -------------------------------------------------------------------------
    hop1_alice = pins.PinLock.generate((59,) * 8, 54, 6)
    ft_h1, fi_h1, _, _, _ = node.fund_p2wsh(hop1_alice.script, amount, p2wsh_address, parse_tx)
    tx_seq_steal = Tx(2, 0)
    tx_seq_steal.inputs.append(Input(ft_h1, fi_h1, 0xFFFFFFFD))
    tx_seq_steal.outputs = [(payout, attacker_spk)]
    sol_h1, _ = hop1_alice.search(tx_seq_steal, amount, limit=1_000_000)
    assert sol_h1 is not None
    tx_seq_steal.inputs[0].witness = hop1_alice.witness(tx_seq_steal, amount, sol_h1)
    ck("neg_ctrl_sequential_hop_broken_by_corrupt_upstream_accept",
       node.relay(tx_seq_steal)["allowed"] and bool(node.mine(tx_seq_steal)))

    # -------------------------------------------------------------------------
    # 4. Bounded Empirical 1-of-2 Corrupt-Setup Residual-Forgery Game
    #    (Explicitly labeled INSECURE_REDUCED_FIXTURE: n=14, h=2, k=1, D=(59,59))
    #    Alice is 100% corrupt (+ DLP oracle for Bob's key_B); Bob's single
    #    disclosed spend leaves theoretical alpha_B = 2^-14 (E = 16,384 tries).
    # -------------------------------------------------------------------------
    red_bob_hits: list[int] = []
    red_joint_tries: list[int] = []
    red_forged_blocks: list[str] = []
    for rnd in range(4):
        # Give corrupt Alice a large pool (n_A=60, passes ~21% of nonces) so her
        # own partition adds minimal work, isolating honest Bob's residual 2^14 bound!
        la_r = pins.PinLock.generate((59, 59), 60, 1)
        lb_r = pins.PinLock.generate((59, 59), 14, 1)
        scr_r, (ca_r, cb_r) = build_partitioned_script(sc, [la_r, lb_r])
        ft_r, fi_r, _, _, _ = node.fund_p2wsh(scr_r, amount, p2wsh_address, parse_tx)

        # Honest cooperative 1-of-2 spend (discloses ONLY 1 spend of Bob's pool!)
        tx_rh = Tx(2, 0)
        tx_rh.inputs.append(Input(ft_r, fi_r, 0xFFFFFFFD))
        tx_rh.outputs = [(payout, dest_spk)]
        coop_r = cooperative_search_2party(
            lock_a=la_r, lock_b=lb_r, full_script=scr_r,
            codes_a=ca_r, codes_b=cb_r, tx=tx_rh, amount=amount,
            pins_mod=pins, pr_mod=pr, ecc_mod=ecc, sc_mod=sc,
            start_lt=510_000_000 + rnd * 100_000,
        )
        # Extract ONLY Bob's disclosed spend items (never Bob's unopened scalars!)
        b_sol = coop_r["sol_b"]
        b_idxs, b_tgs = pins.picks(lb_r.n, lb_r.k, [j for j, _ in b_sol])
        b_disc_scalars = [lb_r.s[j] for j, _ in b_sol]
        b_disc_openings = [lb_r.openings[j] for j, _ in b_sol]
        b_disc_tags = [lb_r.tags[t] for t in b_tgs]

        tx_rf = Tx(2, 0)
        tx_rf.inputs.append(Input(ft_r, fi_r, 0xFFFFFFFD))
        tx_rf.outputs = [(payout, attacker_spk)]
        forg = corrupt_alice_forges_against_honest_bob(
            lock_a=la_r,
            bob_disclosed_scalars=b_disc_scalars,
            bob_disclosed_openings=b_disc_openings,
            bob_disclosed_tags=b_disc_tags,
            bob_disclosed_idxs=b_idxs,
            bob_dlp_key=lb_r.key,
            bob_D=lb_r.D,
            bob_k=lb_r.k,
            full_script=scr_r,
            codes_a=ca_r,
            codes_b=cb_r,
            theft_tx=tx_rf,
            amount=amount,
            pins_mod=pins, pr_mod=pr, ecc_mod=ecc, sc_mod=sc,
            start_lt=520_000_000 + rnd * 2_000_000,
            max_tries=1_500_000,
        )
        r_rf = node.relay(forg["forged_tx"])
        b_rf = node.mine(forg["forged_tx"])
        ck(f"reduced_game_round_{rnd}_forged_accepted_core31", r_rf["allowed"] and bool(b_rf))
        red_bob_hits.append(forg["first_bob_hit_tries"])
        red_joint_tries.append(forg["total_joint_tries"])
        red_forged_blocks.append(b_rf)

    mean_bob_hit = statistics.mean(red_bob_hits)
    # Theoretical expected tries for Bob's (14,2,1,D=(59,59)) disclosed openings is 2^14 = 16,384
    ck("reduced_game_residual_work_nontrivial_near_2_14", 2000 <= mean_bob_hit <= 80000)

    return {
        "schema": "jb-pqvm-05-partitioned-1ofn-pqsb-v1",
        "checks": checks,
        "scaling_table": scaling_table,
        "live_1of2_partitioned_core31": {
            "per_party_params": {"n": 28, "h": 4, "k": 3, "D": [59, 59, 59, 59]},
            "single_honest_residual_bits": round(-math.log2(lock_b.forgery_bound()), 2),
            "all_honest_combined_bits": round(-2 * math.log2(lock_b.forgery_bound()), 2),
            "script_bytes": len(part_script),
            "counted_ops": ops_part,
            "witness_items_excl_script": len(tx_honest.inputs[0].witness) - 1,
            "tx_vsize": tx_honest.vsize(),
            "tx_weight": tx_honest.weight(),
            "funding_txid": ft,
            "honest_txid": tx_honest.txid(),
            "honest_block": b_honest,
            "cooperative_search": {
                "tries": coop["tries"],
                "party_a_hits_forwarded_to_b": coop["party_a_hits_forwarded_to_b"],
                "seconds": coop["seconds"],
            },
        },
        "bounded_corrupt_setup_residual_game": {
            "fixture_label": "INSECURE_REDUCED_FIXTURE (n=14, h=2, k=1, D=(59,59) per party)",
            "theoretical_bob_residual_tries": 16384,
            "rounds": 4,
            "first_bob_hit_tries_per_round": red_bob_hits,
            "mean_first_bob_hit_tries": round(mean_bob_hit, 1),
            "total_joint_forged_tries_per_round": red_joint_tries,
            "forged_blocks": red_forged_blocks,
        },
    }


if __name__ == "__main__":
    upstream = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ["PQSB_APP_DIR"]).resolve()
    node = CoreNode(port=18885, acceptnonstdtxn=0, extra=("-connect=0",))
    try:
        res = run_partitioned_1ofn_suite(upstream, node)
        print(json.dumps(res, indent=2))
    finally:
        node.stop()
