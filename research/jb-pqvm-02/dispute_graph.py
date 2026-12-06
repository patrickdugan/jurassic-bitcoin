#!/usr/bin/env python3
"""JB-PQVM-02: Shared-Gate Dual-Pool PQSB BitVM Dispute Graph on Stock Core 31.1.

Combines:
  - Track A: Historical confirmed payment proof with full BIP141 witness commitment
    and 4-step transparent SHA-256 state-transition / conservation verifier.
  - Track B: 3-edge finite presigned PQSB BitVM dispute graph (AssertTx, TakeTx,
    DisproveTx) on a shared contested reserve UTXO (U_assert) using THREE completely
    independent one-time PQSB commitment pools (P_reserve, P_release, P_disprove)
    at REAL signature lengths (58, 59*7) -> 2^-63.00 per-trial forgery bound!
  - P2A (Pay-to-Anchor, 0-sat) CPFP fee sponsorship tested via Core 31.1 submitpackage.
  - Timeout / unspent-reserve recovery audit (PQ-safe dual-pool U_reserve_timeout).
  - Explicit Track C obstruction audit (proof-conditioned release remains OPEN).

Stock Bitcoin Core 31.1 consensus ONLY, -acceptnonstdtxn=0 explicitly enforced.
No soft forks, no Taproot key paths, no OP_CAT/TXCOMMIT/P2MR, synthetic regtest only.
"""
from __future__ import annotations

import copy
import hashlib
import math
import struct
import sys
import time
from pathlib import Path

from core_node import CoreNode, sha256, sha256d
from pqvm_relation import (
    BITVM_GRAPH,
    CHALLENGER_LIVENESS,
    CONSENSUS,
    SETUP_ASSUMPTION,
    TRANSPARENT_ONLY,
    TRUSTED_ANCHOR,
    bip143_sighash,
    compute_transparent_trace,
    parse_raw_tx,
    verify_historical_payment_bip141,
    verify_transparent_relation,
)

# Bitcoin Script opcodes not in qsb2.script
OP_IF = 0x63
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_TOALTSTACK = 0x6B
OP_FROMALTSTACK = 0x6C
OP_CSV = 0xB2

# Pay-to-Anchor (BIP-P2A, standard in Bitcoin Core 28+/31.1).
# Note: 0-sat P2A is an ephemeral dust output (requires 0-fee parent + child package),
# whereas 240-sat P2A is above P2A dust limit so BOTH standalone relay and CPFP work!
P2A_SPK = bytes.fromhex("51024e73")
P2A_SATS = 240


def _shared_pqsb_body(sc, n: int, limits: tuple[int, ...], k: int, use_altstack_pub: bool, pub: bytes | None = None) -> bytes:
    """Shared PQSB pick + pin + drop + gate tail (identical stack convention to qsb2.p2wsh_pins.script_of,
    assuming the n commitments C_n..C_1 are ALREADY pushed onto the stack on entry).
    """
    h = len(limits)
    below = []
    for i in reversed(range(h)):
        below += [("tag", i)] if i < k else []
        below += [("T", i), ("A", i), ("H", i), ("B", i), ("idx", i)]
    pool, top = n, 0
    depth = lambda label: top + pool + len(below) - 1 - below.index(label)
    s = bytearray()
    if use_altstack_pub:
        s += bytes([OP_TOALTSTACK])
    for i in range(h):
        if i < k:
            s += sc.num(depth(("idx", i))) + bytes([sc.OP_PICK])
        else:
            s += sc.num(depth(("idx", i))) + bytes([sc.OP_ROLL])
            below.remove(("idx", i))
        s += bytes([sc.OP_ROLL])
        pool -= 1
        top = 1
        s += sc.num(depth(("H", i))) + bytes([sc.OP_PICK, sc.OP_HASH160, sc.OP_EQUALVERIFY])
        top = 0
        if i < k:
            s += sc.num(depth(("idx", i))) + bytes([sc.OP_ROLL])
            below.remove(("idx", i))
            if i:
                s += sc.num(i) + bytes([sc.OP_ADD])
            s += bytes([sc.OP_ROLL])
            pool -= 1
            top = 1
            s += sc.num(depth(("tag", i))) + bytes([sc.OP_ROLL, sc.OP_RIPEMD160, sc.OP_EQUALVERIFY])
            below.remove(("tag", i))
            top = 0
    s += bytes([sc.OP_2DROP]) * (pool // 2) + bytes([sc.OP_DROP]) * (pool % 2)
    for i in range(h):
        s += bytes([sc.OP_OVER]) + sc.num(3) + bytes([sc.OP_PICK, sc.OP_CHECKSIGVERIFY])
        s += sc.num(3) + bytes([sc.OP_PICK, sc.OP_SIZE]) + sc.num(limits[i]) + bytes([sc.OP_EQUALVERIFY, sc.OP_OVER, sc.OP_CHECKSIGVERIFY])
        s += bytes([sc.OP_CODESEPARATOR, sc.OP_CHECKSIGVERIFY, sc.OP_CHECKSIGVERIFY])
    if use_altstack_pub:
        s += bytes([OP_FROMALTSTACK, sc.OP_CHECKSIG])
    else:
        assert pub is not None
        s += sc.push(pub) + bytes([sc.OP_CHECKSIG])
    return bytes(s)


def build_reserve_script(sc, lamport_pk: dict, lock_res) -> bytes:
    """U_reserve (201 ops, ~1,670B): forces operator to commit Lamport bits (x, y)
    AND satisfies independent PQSB pool P_reserve (n=64, h=8, k=6, real lengths (58,59*7)).

    Witness (bottom -> top): [PQSB_res_wit..., pre_y, bit_y, pre_x, bit_x, script]
    """
    s = bytearray()
    # Check bit_x (6 counted ops)
    s += bytes([OP_IF]) + sc.push(lamport_pk["Hx1"]) + bytes([OP_ELSE]) + sc.push(lamport_pk["Hx0"]) + bytes([OP_ENDIF])
    s += bytes([sc.OP_SWAP, sc.OP_SHA256, sc.OP_EQUALVERIFY])
    # Check bit_y (6 counted ops)
    s += bytes([OP_IF]) + sc.push(lamport_pk["Hy1"]) + bytes([OP_ELSE]) + sc.push(lamport_pk["Hy0"]) + bytes([OP_ENDIF])
    s += bytes([sc.OP_SWAP, sc.OP_SHA256, sc.OP_EQUALVERIFY])
    # Push P_reserve commitments (0 ops) + shared PQSB body (189 ops)
    for j in range(lock_res.n, 0, -1):
        s += sc.push(lock_res.coms[j - 1])
    s += _shared_pqsb_body(sc, lock_res.n, lock_res.D, lock_res.k, use_altstack_pub=False, pub=lock_res.pub)
    return bytes(s)


def build_shared_gate_dual_pool_assert_script(sc, lamport_pk: dict, delta: int, lock_dis, lock_rel) -> bytes:
    """U_assert (201 ops, ~2,730B): Shared-Gate Dual-Pool P2WSH contested reserve output.

    Branch OP_IF (Disprove / Safe Recovery):
      - Verifies operator signed invalid (x=0,y=0) or (x=1,y=1) under Lamport PK_op (10 ops)
      - Pushes independent PQSB pool P_disprove (n=54) + pub_dis (0 ops)
    Branch OP_ELSE (Delayed Release):
      - Enforces <delta> OP_CHECKSEQUENCEVERIFY OP_DROP (2 ops)
      - Pushes independent PQSB pool P_release (n=54) + pub_rel (0 ops)
    Shared tail (186 ops):
      - OP_TOALTSTACK + shared PQSB picks/pins/drops/8-gates + OP_FROMALTSTACK OP_CHECKSIG
    """
    assert lock_dis.n == lock_rel.n and lock_dis.D == lock_rel.D and lock_dis.k == lock_rel.k
    s = bytearray()
    s += bytes([OP_IF])
    # 10-op dynamic 2-bit single-fraud disprove gate: rejects valid (0,1)/(1,0), accepts invalid (0,0)/(1,1)
    # Stack top on entry (below b'\x01'): [..., case_bit, pre_x, pre_y]
    s += bytes([sc.OP_SHA256, sc.OP_SWAP, sc.OP_SHA256, sc.OP_ROT, OP_IF])
    s += sc.push(lamport_pk["Hy1"]) + sc.push(lamport_pk["Hx1"])
    s += bytes([OP_ELSE])
    s += sc.push(lamport_pk["Hy0"]) + sc.push(lamport_pk["Hx0"])
    s += bytes([OP_ENDIF, sc.OP_ROT, sc.OP_EQUALVERIFY, sc.OP_EQUALVERIFY])
    for j in range(lock_dis.n, 0, -1):
        s += sc.push(lock_dis.coms[j - 1])
    s += sc.push(lock_dis.pub)
    s += bytes([OP_ELSE])
    s += sc.num(delta) + bytes([OP_CSV, sc.OP_DROP])
    for j in range(lock_rel.n, 0, -1):
        s += sc.push(lock_rel.coms[j - 1])
    s += sc.push(lock_rel.pub)
    s += bytes([OP_ENDIF])
    s += _shared_pqsb_body(sc, lock_rel.n, lock_rel.D, lock_rel.k, use_altstack_pub=True)
    return bytes(s)


def build_timeout_safe_reserve_script(sc, lamport_pk: dict, recovery_delay: int, lock_rec, lock_res) -> bytes:
    """Audit artifact: U_reserve WITH a post-quantum CSV recovery timeout (no ECDSA bypass!).
    OP_IF <T_rec> CSV DROP <P_recovery (n=44)> <pub_rec>
    OP_ELSE <12-op Lamport (x,y)> <P_reserve (n=44)> <pub_res>
    OP_ENDIF + shared PQSB tail (176 ops) = 201 ops, ~2,450 bytes!
    """
    assert lock_rec.n == lock_res.n and lock_rec.D == lock_res.D and lock_rec.k == lock_res.k
    s = bytearray()
    s += bytes([OP_IF])
    s += sc.num(recovery_delay) + bytes([OP_CSV, sc.OP_DROP])
    for j in range(lock_rec.n, 0, -1):
        s += sc.push(lock_rec.coms[j - 1])
    s += sc.push(lock_rec.pub)
    s += bytes([OP_ELSE])
    s += bytes([OP_IF]) + sc.push(lamport_pk["Hx1"]) + bytes([OP_ELSE]) + sc.push(lamport_pk["Hx0"]) + bytes([OP_ENDIF])
    s += bytes([sc.OP_SWAP, sc.OP_SHA256, sc.OP_EQUALVERIFY])
    s += bytes([OP_IF]) + sc.push(lamport_pk["Hy1"]) + bytes([OP_ELSE]) + sc.push(lamport_pk["Hy0"]) + bytes([OP_ENDIF])
    s += bytes([sc.OP_SWAP, sc.OP_SHA256, sc.OP_EQUALVERIFY])
    for j in range(lock_res.n, 0, -1):
        s += sc.push(lock_res.coms[j - 1])
    s += sc.push(lock_res.pub)
    s += bytes([OP_ENDIF])
    s += _shared_pqsb_body(sc, lock_res.n, lock_res.D, lock_res.k, use_altstack_pub=True)
    return bytes(s)


def search_pqsb_for_custom_script(
    *,
    lock,
    full_script: bytes,
    tx,
    amount: int,
    fixed_sequence: int,
    pr_mod,
    pins_mod,
    ecc_mod,
    sc_mod,
    limit: int = 12_000_000,
    start_lt: int = 500_000_000,
) -> tuple[list[bytes], int, float, int]:
    """Solve PQSB for an arbitrary P2WSH script sharing `lock`'s pool/pins/gates,
    preserving `fixed_sequence` (critical for BIP68 CSV-gated inputs!).
    Returns (pqsb_witness_items_without_script, tries, elapsed_s, arrangements_left).
    """
    codes = [0] + sc_mod.separators_after(full_script)
    assert len(codes) == lock.h + 1
    tx.inputs[0].sequence = fixed_sequence

    first = min(range(lock.h), key=lambda i: lock.D[i])
    nb, prefixes = pr_mod.near_keys(lock._table()[1], pr_mod.bounds(lock.D[first])[1])
    shift = 256 - 8 * nb
    sha = hashlib.sha256
    pack = struct.Struct("<II").pack
    from_bytes = int.from_bytes

    h1 = sha(tx.bip143_preimage(0, full_script[codes[first] :], amount)[:-8])
    h0 = sha(tx.bip143_preimage(0, full_script[codes[first + 1] :], amount)[:-8])

    def try_custom():
        dig = {}

        def D(idx):
            if idx not in dig:
                dig[idx] = tx.bip143_digest(0, full_script[codes[idx] :], amount)
            return dig[idx]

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

    t0 = time.perf_counter()
    tries = 0
    for lt in range(start_lt, start_lt + limit):
        tries += 1
        end = pack(lt, 1)
        x = h1.copy(); x.update(end)
        y = h0.copy(); y.update(end)
        z1 = from_bytes(sha(x.digest()).digest(), "big")
        z0 = from_bytes(sha(y.digest()).digest(), "big")
        if ((z1 - z0) % ecc_mod.N) >> shift not in prefixes:
            continue
        tx.locktime = lt
        sol, dig_all = try_custom()
        if sol is not None:
            dt = time.perf_counter() - t0
            idx, tags = pins_mod.picks(lock.n, lock.k, [j for j, _ in sol])
            arr = pins_mod.arrangements(lock.n, lock.h, lock.k, [j for j, _ in sol], tags)
            assert arr <= lock.cutoff
            groups = []
            for i, (j, e) in enumerate(sol):
                T, A, B = pr_mod.items(dig_all[i + 1], dig_all[i], lock.s[j], e)
                groups.append(([lock.tags[tags[i]]] if i < lock.k else []) + [T, A, lock.openings[j], B, sc_mod.encode_num(idx[i])])
            last = ecc_mod.der(*ecc_mod.sign(lock.key, dig_all[-1]))
            wit_body = [last] + [x for g in reversed(groups) for x in g]
            return wit_body, tries, dt, arr
    raise RuntimeError(f"search_pqsb_for_custom_script hit limit {limit}")


def make_lamport_keypair(seed: bytes) -> tuple[dict, dict]:
    sk = {
        "x0": sha256(b"JB-PQVM-02/lamport/x0/" + seed),
        "x1": sha256(b"JB-PQVM-02/lamport/x1/" + seed),
        "y0": sha256(b"JB-PQVM-02/lamport/y0/" + seed),
        "y1": sha256(b"JB-PQVM-02/lamport/y1/" + seed),
    }
    pk = {
        "Hx0": sha256(sk["x0"]),
        "Hx1": sha256(sk["x1"]),
        "Hy0": sha256(sk["y0"]),
        "Hy1": sha256(sk["y1"]),
    }
    return sk, pk


def setup_dispute_graph_instance(
    *,
    node: CoreNode,
    pins_mod,
    pr_mod,
    ecc_mod,
    sc_mod,
    Tx_cls,
    Input_cls,
    p2wsh_address_fn,
    parse_tx_fn,
    seed: bytes,
    reserve_amount: int,
    assert_amount: int,
    reimburse_amount: int,
    recovery_amount: int,
    reimburse_spk: bytes,
    recovery_spk: bytes,
    delta: int,
    limits: tuple[int, ...],
) -> dict:
    """Compile a fresh 3-edge PQSB BitVM dispute graph backwards using THREE
    completely independent one-time PQSB commitment pools (n=64 on U_reserve,
    n=54 each on U_assert's OP_IF and OP_ELSE branches).
    """
    sk_op, pk_op = make_lamport_keypair(seed)

    # Three independent one-time PQSB pools (never shared across edges or branches!)
    lock_res = pins_mod.PinLock.generate(limits, 64, 6)
    lock_dis = pins_mod.PinLock.generate(limits, 54, 6)
    lock_rel = pins_mod.PinLock.generate(limits, 54, 6)

    reserve_script = build_reserve_script(sc_mod, pk_op, lock_res)
    assert_script = build_shared_gate_dual_pool_assert_script(sc_mod, pk_op, delta, lock_dis, lock_rel)
    assert_spk = b"\x00\x20" + sha256(assert_script)

    ops_res = sc_mod.count_ops(reserve_script)
    ops_assert = sc_mod.count_ops(assert_script)
    assert ops_res == 201, f"U_reserve ops={ops_res}"
    assert ops_assert == 201, f"U_assert ops={ops_assert}"
    assert len(reserve_script) <= 3600 and len(assert_script) <= 3600

    # Fund U_reserve on regtest (SegWit txid is witness-independent)
    ft_res, fi_res, res_spk, fund_raw, fund_block = node.fund_p2wsh(
        reserve_script, reserve_amount, p2wsh_address_fn, parse_tx_fn
    )

    # Edge 1: AssertTx (spends U_reserve -> creates U_assert + 240-sat P2A anchor!)
    assert_tx = Tx_cls(2, 0)
    assert_tx.inputs.append(Input_cls(ft_res, fi_res, 0xFFFFFFFD))
    assert_tx.outputs = [(assert_amount, assert_spk), (P2A_SATS, P2A_SPK)]
    wit_res_pqsb, tries_res, dt_res, arr_res = search_pqsb_for_custom_script(
        lock=lock_res, full_script=reserve_script, tx=assert_tx, amount=reserve_amount,
        fixed_sequence=0xFFFFFFFD, pr_mod=pr_mod, pins_mod=pins_mod, ecc_mod=ecc_mod, sc_mod=sc_mod,
    )
    presigned_assert_txid = assert_tx.txid()

    # Edge 2: TakeTx (spends U_assert via OP_ELSE + CSV(delta) + P_release -> reimburse_spk)
    take_tx = Tx_cls(2, 0)
    take_tx.inputs.append(Input_cls(presigned_assert_txid, 0, delta))
    take_tx.outputs = [(reimburse_amount, reimburse_spk)]
    wit_rel_pqsb, tries_rel, dt_rel, arr_rel = search_pqsb_for_custom_script(
        lock=lock_rel, full_script=assert_script, tx=take_tx, amount=assert_amount,
        fixed_sequence=delta, pr_mod=pr_mod, pins_mod=pins_mod, ecc_mod=ecc_mod, sc_mod=sc_mod,
    )
    # Complete TakeTx witness (OP_ELSE takes empty selector b"")
    take_tx.inputs[0].witness = wit_rel_pqsb + [b"", assert_script]

    # Edge 3: DisproveTx (spends U_assert via OP_IF + Lamport disprove + P_disprove -> recovery_spk + 240-sat P2A anchor!)
    disprove_tx = Tx_cls(2, 0)
    disprove_tx.inputs.append(Input_cls(presigned_assert_txid, 0, 0xFFFFFFFD))
    disprove_tx.outputs = [(recovery_amount, recovery_spk), (P2A_SATS, P2A_SPK)]
    wit_dis_pqsb, tries_dis, dt_dis, arr_dis = search_pqsb_for_custom_script(
        lock=lock_dis, full_script=assert_script, tx=disprove_tx, amount=assert_amount,
        fixed_sequence=0xFFFFFFFD, pr_mod=pr_mod, pins_mod=pins_mod, ecc_mod=ecc_mod, sc_mod=sc_mod,
    )

    return {
        "sk_op": sk_op,
        "pk_op": pk_op,
        "lock_res": lock_res,
        "lock_dis": lock_dis,
        "lock_rel": lock_rel,
        "reserve_script": reserve_script,
        "assert_script": assert_script,
        "reserve_spk": res_spk,
        "assert_spk": assert_spk,
        "funding": {"txid": ft_res, "vout": fi_res, "raw": fund_raw, "block": fund_block},
        "assert_tx_template": assert_tx,
        "wit_res_pqsb": wit_res_pqsb,
        "presigned_assert_txid": presigned_assert_txid,
        "take_tx": take_tx,
        "wit_rel_pqsb": wit_rel_pqsb,
        "disprove_tx_template": disprove_tx,
        "wit_dis_pqsb": wit_dis_pqsb,
        "metrics": {
            "limits": list(limits),
            "forgery_bound_log2_per_edge": round(math.log2(lock_dis.forgery_bound()), 3),
            "u_reserve_script_bytes": len(reserve_script),
            "u_reserve_ops": ops_res,
            "u_assert_script_bytes": len(assert_script),
            "u_assert_ops": ops_assert,
            "assert_solve": {"tries": tries_res, "seconds": round(dt_res, 3), "arrangements": arr_res},
            "take_solve": {"tries": tries_rel, "seconds": round(dt_rel, 3), "arrangements": arr_rel, "vsize": take_tx.vsize(), "weight": take_tx.weight()},
            "disprove_solve": {"tries": tries_dis, "seconds": round(dt_dis, 3), "arrangements": arr_dis},
        },
    }


def attach_operator_assertion(inst: dict, x_bit: int, y_bit: int):
    """Runtime operator step: attach Lamport signature for (x_bit, y_bit) to presigned AssertTx."""
    tx = copy.deepcopy(inst["assert_tx_template"])
    sk = inst["sk_op"]
    pre_x = sk["x1"] if x_bit else sk["x0"]
    pre_y = sk["y1"] if y_bit else sk["y0"]
    bx = b"\x01" if x_bit else b""
    by = b"\x01" if y_bit else b""
    tx.inputs[0].witness = inst["wit_res_pqsb"] + [pre_y, by, pre_x, bx, inst["reserve_script"]]
    return tx


def extract_assertion_from_onchain_assert_tx(raw_assert_bytes: bytes, pk_op: dict) -> tuple[int, bytes, int, bytes]:
    """Honest challenger parses AssertTx directly from the confirmed block (ZERO challenger secrets!)."""
    parsed = parse_raw_tx(raw_assert_bytes)
    wit = parsed.inputs[0].witness
    # Top 5 witness items are [pre_y, bit_y, pre_x, bit_x, script]
    pre_y, by, pre_x, bx = wit[-5], wit[-4], wit[-3], wit[-2]
    x_bit = 1 if bx == b"\x01" else 0
    y_bit = 1 if by == b"\x01" else 0
    assert sha256(pre_x) == (pk_op["Hx1"] if x_bit else pk_op["Hx0"])
    assert sha256(pre_y) == (pk_op["Hy1"] if y_bit else pk_op["Hy0"])
    return x_bit, pre_x, y_bit, pre_y


def build_disprove_from_extracted(inst: dict, x_bit: int, pre_x: bytes, y_bit: int, pre_y: bytes):
    """Honest challenger builds DisproveTx using ONLY extracted on-chain preimages + presigned P_disprove witness."""
    assert x_bit == y_bit, "cannot build valid disprove for honest claim (x != y)"
    tx = copy.deepcopy(inst["disprove_tx_template"])
    case_bit = b"\x01" if x_bit == 1 else b""
    tx.inputs[0].witness = inst["wit_dis_pqsb"] + [case_bit, pre_x, pre_y, b"\x01", inst["assert_script"]]
    return tx


def run_dispute_graph_suite(upstream_dir: Path, node: CoreNode) -> dict:
    sys.path.insert(0, str(upstream_dir))
    from qsb2 import ecc, model, p2wsh_pins as pins, predicate as pr, script as sc
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    checks: dict[str, bool] = {}

    def ck(name: str, ok: bool) -> None:
        checks[name] = bool(ok)
        if not ok:
            raise AssertionError(f"Check failed: {name}")

    genesis = node.call("getblockhash", 0)
    user_addr, user_spk = node.new_spk("user_recipient", "bech32")
    _, reimburse_spk = node.new_spk("operator_reimburse", "bech32")
    _, recovery_spk = node.new_spk("safe_treasury_recovery", "bech32")
    _, attacker_spk = node.new_spk("attacker", "bech32")

    reserve_amount = 200_000
    assert_amount = 195_000
    reimburse_amount = 190_000
    recovery_amount = 190_000
    user_payment_sats = 188_000
    delta = 6
    # REAL signature lengths (58, 59*7) -> 2^-63.00 per-trial forgery bound on EVERY graph edge!
    real_limits = (58,) + (59,) * 7

    report: dict = {
        "schema": "jb-pqvm-02-dispute-graph-v1",
        "checks": checks,
        "track_a_historical_bip141": {},
        "track_b_honest_graph": {},
        "track_b_adversarial_dispute": {},
        "track_b_timeout_and_p2a_audit": {},
        "track_c_obstruction": {
            "status": "OPEN",
            "summary": (
                "Proof-conditioned release of PQSB openings without setup deletion remains OPEN under "
                "stock Bitcoin consensus. Publicly derivable pools collapse to unrestrictedOwnerCannotEnforce; "
                "stock P2WSH lacks introspection (no TXCOMMIT/CAT/CSFS) and caps all branches at 201 ops; "
                "P2TR is broken under DLP via key-path spends."
            ),
        },
    }

    # =========================================================================
    # SCENARIO 1: Track A (Historical Payment + Full BIP141 Witness Commitment)
    #             + Track B Honest Path (Valid Claim -> Delayed Reimbursement)
    # =========================================================================
    # 1a. Operator pays user dynamically from operator's own funds (confirmed on-chain)
    pay_txid = node.call("sendtoaddress", user_addr, user_payment_sats / 1e8)
    pay_block = node.call("generatetoaddress", 1, node.addr)[0]
    hist_bundle = node.get_block_proof_bundle(pay_txid, pay_block, parse_tx)

    hist_ok = verify_historical_payment_bip141(
        trusted_blockhash=pay_block,
        bundle=hist_bundle,
        expected_recipient_spk=user_spk,
        expected_payout_sats=user_payment_sats,
    )
    ck("trackA_bip141_honest_payment_valid", hist_ok["valid"])

    # 1b. Track A negative controls (including witness-only mutation separating txid vs wtxid!)
    # Witness-only mutation: flip 1 bit inside payment_tx's witness -> txid unchanged, BIP141 REJECTS!
    pay_raw_mut = bytearray(bytes.fromhex(hist_bundle["payment_tx_hex"]))
    pay_raw_mut[-6] ^= 0x01
    mut_wit_bundle = dict(hist_bundle, payment_tx_hex=pay_raw_mut.hex())
    hist_wit_mut = verify_historical_payment_bip141(
        trusted_blockhash=pay_block,
        bundle=mut_wit_bundle,
        expected_recipient_spk=user_spk,
        expected_payout_sats=user_payment_sats,
    )
    wit_txid_ok = next(c["ok"] for c in hist_wit_mut["checks"] if c["name"] == "txid_merkle_inclusion")
    wit_bip141_ok = next(c["ok"] for c in hist_wit_mut["checks"] if c["name"] == "bip141_wtxid_commitment_matches")
    ck("trackA_witness_mutation_keeps_txid_but_fails_bip141", wit_txid_ok and (not wit_bip141_ok) and (not hist_wit_mut["valid"]))

    # Wrong recipient / wrong amount / corrupt txid branch / corrupt reserved value / wrong anchor
    ck("trackA_wrong_recipient_reject", not verify_historical_payment_bip141(
        trusted_blockhash=pay_block, bundle=hist_bundle,
        expected_recipient_spk=attacker_spk, expected_payout_sats=user_payment_sats)["valid"])
    ck("trackA_wrong_amount_reject", not verify_historical_payment_bip141(
        trusted_blockhash=pay_block, bundle=hist_bundle,
        expected_recipient_spk=user_spk, expected_payout_sats=user_payment_sats + 1)["valid"])
    bad_cb_res = dict(hist_bundle, witness_reserved_hex="ff" * 32)
    ck("trackA_corrupt_witness_reserved_reject", not verify_historical_payment_bip141(
        trusted_blockhash=pay_block, bundle=bad_cb_res,
        expected_recipient_spk=user_spk, expected_payout_sats=user_payment_sats)["valid"])
    ck("trackA_wrong_trusted_anchor_reject", not verify_historical_payment_bip141(
        trusted_blockhash="00" * 32, bundle=hist_bundle,
        expected_recipient_spk=user_spk, expected_payout_sats=user_payment_sats)["valid"])

    report["track_a_historical_bip141"] = {
        "payment_txid": hist_ok["payment_txid"],
        "payment_wtxid": hist_ok["payment_wtxid"],
        "payment_block": pay_block,
        "witness_sha256": hist_ok["witness_sha256"],
        "txid_passes_on_witness_mutation": wit_txid_ok,
        "bip141_rejects_witness_mutation": not wit_bip141_ok,
    }

    # 1c. Setup fresh Track B graph #1 (honest claim flow)
    inst1 = setup_dispute_graph_instance(
        node=node, pins_mod=pins, pr_mod=pr, ecc_mod=ecc, sc_mod=sc,
        Tx_cls=Tx, Input_cls=Input, p2wsh_address_fn=p2wsh_address, parse_tx_fn=parse_tx,
        seed=b"JB-PQVM-02/graph-honest-01",
        reserve_amount=reserve_amount, assert_amount=assert_amount,
        reimburse_amount=reimburse_amount, recovery_amount=recovery_amount,
        reimburse_spk=reimburse_spk, recovery_spk=recovery_spk,
        delta=delta, limits=real_limits,
    )

    # Compute transparent state transition trace for inst1
    prev_state = sha256(b"JB-PQVM-02/initial-reserve-state-v1")
    outpoint_assert = bytes.fromhex(inst1["presigned_assert_txid"])[::-1] + struct.pack("<I", 0)
    trace1 = compute_transparent_trace(
        prev_state=prev_state, genesis_hex=genesis, trusted_blockhash=pay_block,
        payment_txid_hex=hist_ok["payment_txid"], payment_wtxid_hex=hist_ok["payment_wtxid"],
        reserve_outpoint=outpoint_assert, reserve_amount=assert_amount,
        recipient_spk=reimburse_spk, payout_sats=reimburse_amount, fee_sats=assert_amount - reimburse_amount,
    )
    policy1 = {
        "genesis": genesis,
        "reserve_txid": inst1["presigned_assert_txid"],
        "reserve_vout": 0,
        "reserve_amount": assert_amount,
        "reserve_spk_hex": inst1["assert_spk"].hex(),
        "reimburse_sats": reimburse_amount,
        "reimburse_spk_hex": reimburse_spk.hex(),
        "reimburse_fee_sats": assert_amount - reimburse_amount,
        "user_recipient_spk_hex": user_spk.hex(),
        "user_payment_sats": user_payment_sats,
        "expected_payment_witness_sha256": hist_ok["witness_sha256"],
        "prev_state_hex": prev_state.hex(),
        "expected_next_state_hex": trace1["next_state"],
    }

    # Operator submits HONEST assertion (x_bit, y_bit = 1 - x_bit)
    assert_tx1 = attach_operator_assertion(inst1, trace1["x_bit"], trace1["honest_y_bit"])
    ck("trackB_honest_assert_txid_witness_independent", assert_tx1.txid() == inst1["presigned_assert_txid"])
    r_a1 = node.relay(assert_tx1)
    ck("trackB_honest_assert_relay_accept_std", r_a1["allowed"])
    b_a1 = node.mine(assert_tx1)
    ck("trackB_honest_assert_block_accept", bool(b_a1))

    # Full transparent relation check on TakeTx against confirmed AssertTx + PaymentTx
    rel1 = verify_transparent_relation(
        policy=policy1,
        funding_tx_hex=assert_tx1.serialize().hex(),
        candidate_tx_hex=inst1["take_tx"].serialize().hex(),
        historical_bundle=hist_bundle,
        trusted_blockhash=pay_block,
        codesep_offsets=[0] + sc.separators_after(inst1["assert_script"]),
        witness_script=inst1["assert_script"],
    )
    ck("transparent_relation_accepts_honest_reimbursement", rel1["valid"])

    # Anti-framing control: challenger CANNOT trigger DisproveTx on an honest claim (only (x, 1-x) revealed!)
    ex_x1, ex_px1, ex_y1, ex_py1 = extract_assertion_from_onchain_assert_tx(assert_tx1.serialize(), inst1["pk_op"])
    ck("trackB_honest_claim_extracted_valid", ex_x1 != ex_y1)
    for fake_case in (b"", b"\x01"):
        fake_dis = copy.deepcopy(inst1["disprove_tx_template"])
        fake_dis.inputs[0].witness = inst1["wit_dis_pqsb"] + [fake_case, ex_px1, ex_py1, b"\x01", inst1["assert_script"]]
        ck(f"trackB_honest_claim_disprove_case_{len(fake_case)}_relay_reject", not node.relay(fake_dis)["allowed"])
        ck(f"trackB_honest_claim_disprove_case_{len(fake_case)}_block_reject", node.mine(fake_dis) is None)

    # Premature TakeTx rejected by CSV(delta=6)
    ck("trackB_honest_premature_take_relay_reject", not node.relay(inst1["take_tx"])["allowed"])
    ck("trackB_honest_premature_take_block_reject", node.mine(inst1["take_tx"]) is None)

    # Advance delta-1 empty blocks -> still premature at delta-1, mature at delta!
    node.mine_empty(delta - 2)
    ck("trackB_honest_take_still_premature_at_delta_minus_1", node.mine(inst1["take_tx"]) is None)
    node.mine_empty(1)
    r_t1 = node.relay(inst1["take_tx"])
    ck("trackB_honest_mature_take_relay_accept_std", r_t1["allowed"])
    b_t1 = node.mine(inst1["take_tx"])
    ck("trackB_honest_mature_take_block_accept", bool(b_t1))

    report["track_b_honest_graph"] = {
        "metrics": inst1["metrics"],
        "assert_txid": assert_tx1.txid(),
        "assert_vsize": assert_tx1.vsize(),
        "assert_witness_items": len(assert_tx1.inputs[0].witness) - 1,
        "assert_block": b_a1,
        "take_txid": inst1["take_tx"].txid(),
        "take_vsize": inst1["take_tx"].vsize(),
        "take_witness_items": len(inst1["take_tx"].inputs[0].witness) - 1,
        "take_block": b_t1,
        "statement_hash": rel1["statement_hash"],
        "trace_root": rel1["trace"]["trace_root"],
        "prev_state": rel1["trace"]["prev_state"],
        "next_state": rel1["trace"]["next_state"],
    }

    # =========================================================================
    # SCENARIO 2: Track B Adversarial Dispute — INVALID Claim Blocked BEFORE Release!
    #             Fresh independent instance #2 (3 fresh independent pools!)
    # =========================================================================
    inst2 = setup_dispute_graph_instance(
        node=node, pins_mod=pins, pr_mod=pr, ecc_mod=ecc, sc_mod=sc,
        Tx_cls=Tx, Input_cls=Input, p2wsh_address_fn=p2wsh_address, parse_tx_fn=parse_tx,
        seed=b"JB-PQVM-02/graph-adversarial-02",
        reserve_amount=reserve_amount, assert_amount=assert_amount,
        reimburse_amount=reimburse_amount, recovery_amount=recovery_amount,
        reimburse_spk=reimburse_spk, recovery_spk=recovery_spk,
        delta=delta, limits=real_limits,
    )

    # 2a. Malicious DLP-trivial operator attempts to spend U_reserve directly to attacker
    #     by mutating AssertTx and re-signing classical pub_res with DLP oracle!
    evil_assert_redirect = attach_operator_assertion(inst2, 0, 0)
    evil_assert_redirect.outputs = [(assert_amount, attacker_spk), (P2A_SATS, P2A_SPK)]
    codes_res2 = [0] + sc.separators_after(inst2["reserve_script"])
    z_res_last = evil_assert_redirect.bip143_digest(0, inst2["reserve_script"][codes_res2[-1] :], reserve_amount)
    evil_assert_redirect.inputs[0].witness[0] = ecc.der(*ecc.sign(inst2["lock_res"].key, z_res_last))
    ck("trackB_adv_dlp_redirect_u_reserve_relay_reject", not node.relay(evil_assert_redirect)["allowed"])
    ck("trackB_adv_dlp_redirect_u_reserve_block_reject", node.mine(evil_assert_redirect) is None)

    # 2b. Operator cannot spend U_reserve without revealing valid Lamport preimages!
    bad_lamport_assert = attach_operator_assertion(inst2, 0, 0)
    bad_lamport_assert.inputs[0].witness[-3] = sha256(b"fake-preimage")  # corrupt pre_x
    ck("trackB_adv_missing_lamport_assertion_block_reject", node.mine(bad_lamport_assert) is None)

    # 2c. Dishonest operator commits INVALID claim (x=0, y=0 -> violates y = 1 - x!) in AssertTx
    assert_tx2_bad = attach_operator_assertion(inst2, 0, 0)
    ck("trackB_adv_invalid_assert_same_witness_independent_txid", assert_tx2_bad.txid() == inst2["presigned_assert_txid"])
    r_a2 = node.relay(assert_tx2_bad)
    ck("trackB_adv_invalid_assert_relay_accept_std", r_a2["allowed"])
    b_a2 = node.mine(assert_tx2_bad)
    ck("trackB_adv_invalid_assert_block_accept", bool(b_a2))

    # 2d. Dishonest operator tries premature TakeTx -> REJECTED by CSV(delta)
    ck("trackB_adv_premature_take_blocked", not node.relay(inst2["take_tx"])["allowed"] and node.mine(inst2["take_tx"]) is None)

    # 2e. Dishonest operator uses DLP oracle (lock_rel.key) to try redirecting TakeTx -> REJECTED!
    evil_take_redirect = copy.deepcopy(inst2["take_tx"])
    evil_take_redirect.outputs = [(reimburse_amount, attacker_spk)]
    codes_as2 = [0] + sc.separators_after(inst2["assert_script"])
    z_rel_last = evil_take_redirect.bip143_digest(0, inst2["assert_script"][codes_as2[-1] :], assert_amount)
    evil_take_redirect.inputs[0].witness[0] = ecc.der(*ecc.sign(inst2["lock_rel"].key, z_rel_last))
    ck("trackB_adv_dlp_redirect_take_block_reject", node.mine(evil_take_redirect) is None)

    # 2f. Honest challenger reads AssertTx from block (ZERO secrets!), detects x == y (invalid!),
    #     extracts (pre_x, pre_y), and constructs DisproveTx!
    raw_onchain_a2 = bytes.fromhex(node.call("getrawtransaction", assert_tx2_bad.txid(), False, b_a2))
    ex_x2, ex_px2, ex_y2, ex_py2 = extract_assertion_from_onchain_assert_tx(raw_onchain_a2, inst2["pk_op"])
    ck("trackB_adv_challenger_detects_invalid_claim_from_block", ex_x2 == ex_y2 == 0)
    disprove_tx2 = build_disprove_from_extracted(inst2, ex_x2, ex_px2, ex_y2, ex_py2)

    # 2g. CRITICAL ANTI-FRONT-RUNNING DLP TEST:
    #     Miner/malicious operator sees DisproveTx in mempool, copies (pre_x, pre_y) + P_disprove
    #     witness, redirects output to attacker_spk, AND re-signs pub_dis using DLP oracle!
    frontrun_disprove = copy.deepcopy(disprove_tx2)
    frontrun_disprove.outputs = [(recovery_amount, attacker_spk), (P2A_SATS, P2A_SPK)]
    z_dis_last = frontrun_disprove.bip143_digest(0, inst2["assert_script"][codes_as2[-1] :], assert_amount)
    frontrun_disprove.inputs[0].witness[0] = ecc.der(*ecc.sign(inst2["lock_dis"].key, z_dis_last))
    ck("trackB_adv_dlp_frontrun_disprove_relay_reject", not node.relay(frontrun_disprove)["allowed"])
    ck("trackB_adv_dlp_frontrun_disprove_block_reject", node.mine(frontrun_disprove) is None)

    # 2h. P2A CPFP Fee Sponsorship test via Core 31.1 submitpackage (1p1c package)!
    #     Build a wallet-funded CPFP child spending DisproveTx's 240-sat P2A output (vout=1)!
    utxos = [u for u in node.call("listunspent") if u["spendable"] and int(round(u["amount"] * 1e8)) > 50_000]
    u_fee = utxos[0]
    fee_in_sats = int(round(u_fee["amount"] * 1e8))
    _, fee_chg_spk = node.new_spk("cpfp_change", "bech32")
    cpfp_fee = 15_000  # generous CPFP fee sponsoring DisproveTx!
    # Input 0 = P2A output of DisproveTx (empty witness!), Input 1 = wallet UTXO
    cpfp_raw = bytearray(struct.pack("<i", 2))
    cpfp_raw += b"\x02"
    cpfp_raw += bytes.fromhex(disprove_tx2.txid())[::-1] + struct.pack("<I", 1) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
    cpfp_raw += bytes.fromhex(u_fee["txid"])[::-1] + struct.pack("<I", u_fee["vout"]) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
    cpfp_raw += b"\x01"
    cpfp_raw += struct.pack("<q", fee_in_sats + P2A_SATS - cpfp_fee) + bytes([len(fee_chg_spk)]) + fee_chg_spk
    cpfp_raw += struct.pack("<I", 0)
    # Sign input 1 via wallet, supplying P2A prevtx metadata for input 0
    signed_cpfp = node.call(
        "signrawtransactionwithwallet",
        cpfp_raw.hex(),
        [{"txid": disprove_tx2.txid(), "vout": 1, "scriptPubKey": P2A_SPK.hex(), "amount": P2A_SATS / 1e8}],
    )
    # Note: wallet leaves P2A input 0 unsigned with empty witness (which IS valid for P2A!).
    pkg_res = node.submit_package([disprove_tx2.serialize().hex(), signed_cpfp["hex"]])
    ck("trackB_p2a_cpfp_package_accepted_std", pkg_res.get("package_msg") == "success")

    # Mine DisproveTx + CPFP child BEFORE CSV(delta) expires!
    b_dis2 = node.mine_many([disprove_tx2.serialize().hex(), signed_cpfp["hex"]])
    ck("trackB_adv_disprove_and_cpfp_mined_before_release", bool(b_dis2))

    # Verify reserve went to safe recovery_spk AND TakeTx is PERMANENTLY EXCLUDED after delta blocks!
    rec_utxo = node.call("gettxout", disprove_tx2.txid(), 0, False)
    ck(
        "trackB_adv_reserve_routed_to_safe_recovery",
        rec_utxo is not None
        and int(round(rec_utxo["value"] * 1e8)) == recovery_amount
        and rec_utxo["scriptPubKey"]["hex"] == recovery_spk.hex(),
    )
    node.mine_empty(delta)
    ck("trackB_adv_invalid_claim_take_permanently_excluded", node.mine(inst2["take_tx"]) is None)

    report["track_b_adversarial_dispute"] = {
        "metrics": inst2["metrics"],
        "assert_txid": assert_tx2_bad.txid(),
        "assert_block": b_a2,
        "disprove_txid": disprove_tx2.txid(),
        "disprove_vsize": disprove_tx2.vsize(),
        "disprove_witness_items": len(disprove_tx2.inputs[0].witness) - 1,
        "disprove_block": b_dis2,
        "p2a_cpfp_package_msg": pkg_res.get("package_msg"),
        "recovery_amount_sats": recovery_amount,
        "invalid_take_permanently_excluded": True,
    }

    # =========================================================================
    # SCENARIO 3: Censorship Negative Control, Reorg Audit, & PQ-Safe U_reserve Timeout Audit
    # =========================================================================
    # 3a. Censorship negative control: rollback DisproveTx, mine delta empty blocks
    #     (simulating challenger censorship for >= delta blocks) -> invalid TakeTx confirms!
    node.invalidate(b_dis2)
    ck("audit_reorg_restores_u_assert", node.call("gettxout", assert_tx2_bad.txid(), 0, False) is not None)
    node.mine_empty(delta)
    b_censored_take = node.mine(inst2["take_tx"])
    ck("audit_challenger_censorship_allows_invalid_take", bool(b_censored_take))

    # 3b. Reorg recovery: rollback censored TakeTx + empty blocks, prove DisproveTx wins again
    node.invalidate(b_censored_take)
    b_dis_reorg = node.mine(disprove_tx2)
    ck("audit_disprove_succeeds_after_reorg_rollback", bool(b_dis_reorg))

    # 3c. Audit of unspent U_reserve timeout / recovery path (PQ-safe Dual-Pool U_reserve_timeout)
    #     Use reduced all-59 lengths ONLY for this fast layout/consensus confirmation (labeled INSECURE_REDUCED_FIXTURE)
    #     while recording exact real-length metrics for (58, 59*7)!
    sk_t, pk_t = make_lamport_keypair(b"JB-PQVM-02/timeout-reserve-audit")
    lk_rec_t = pins.PinLock.generate((59,) * 8, 50, 6)
    lk_res_t = pins.PinLock.generate((59,) * 8, 50, 6)
    timeout_res_script = build_timeout_safe_reserve_script(sc, pk_t, delta, lk_rec_t, lk_res_t)
    ops_tres = sc.count_ops(timeout_res_script)
    ck("audit_pq_timeout_reserve_201_ops_std_size", ops_tres == 201 and len(timeout_res_script) <= 3600)
    ft_tr, fi_tr, _, _, _ = node.fund_p2wsh(timeout_res_script, reserve_amount, p2wsh_address, parse_tx)
    rec_tx = Tx(2, 0)
    rec_tx.inputs.append(Input(ft_tr, fi_tr, delta))
    rec_tx.outputs = [(recovery_amount, recovery_spk)]
    wit_rec_pqsb, tries_rec, dt_rec, arr_rec = search_pqsb_for_custom_script(
        lock=lk_rec_t, full_script=timeout_res_script, tx=rec_tx, amount=reserve_amount,
        fixed_sequence=delta, pr_mod=pr, pins_mod=pins, ecc_mod=ecc, sc_mod=sc,
    )
    rec_tx.inputs[0].witness = wit_rec_pqsb + [b"\x01", timeout_res_script]
    ck("audit_pq_timeout_reserve_premature_reject", node.mine(rec_tx) is None)
    node.mine_empty(delta - 1)
    r_rec = node.relay(rec_tx)
    b_rec = node.mine(rec_tx)
    ck("audit_pq_timeout_reserve_mature_relay_and_block_accept", r_rec["allowed"] and bool(b_rec))

    # Real-length metrics for n=50 timeout-safe U_reserve
    lk_rec_real_metrics = pins.PinLock.generate(real_limits, 50, 6)
    report["track_b_timeout_and_p2a_audit"] = {
        "challenger_censorship_confirmed_invalid_take": bool(b_censored_take),
        "reorg_recovery_disprove_block": b_dis_reorg,
        "pq_timeout_safe_u_reserve": {
            "consensus_test_label": "INSECURE_REDUCED_FIXTURE (all-59 lengths for fast Core 31.1 consensus verification)",
            "script_bytes": len(timeout_res_script),
            "opcount": ops_tres,
            "pool_size_per_branch": 50,
            "real_length_58_forgery_bound_log2": round(math.log2(lk_rec_real_metrics.forgery_bound()), 3),
            "real_length_58_expected_tries_log2": round(math.log2(lk_rec_real_metrics.owner_tries()), 2),
            "recovery_vsize": rec_tx.vsize(),
            "relay_accept_std": r_rec["allowed"],
            "block": b_rec,
        },
        "enforcement_classification": {
            "outpoint_mutual_exclusion": CONSENSUS,
            "csv_challenge_delay": CONSENSUS,
            "lamport_assertion_and_single_fraud_disprove": CONSENSUS,
            "p2a_cpfp_fee_sponsorship": CONSENSUS,
            "output_binding_anti_frontrunning": f"{BITVM_GRAPH} (PQSB P_disprove / P_release, conditional on {SETUP_ASSUMPTION})",
            "full_historical_bip141_and_4step_trace": f"{TRANSPARENT_ONLY} (anchored by {TRUSTED_ANCHOR}; full STARK/SHA256 verifier exceeds 201-op P2WSH cap)",
            "timely_disprove_inclusion": CHALLENGER_LIVENESS,
        },
    }
    return report
