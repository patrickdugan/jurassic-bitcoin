#!/usr/bin/env python3
"""Defensive two-choice claim isolation on synthetic, network-disabled regtest.

Uses the existing PQVM-02 signing and Script builders without modifying their
cryptographic predicates. Each choice is authorized once during setup. No
external UTXOs, real funds, or production-security claims.
"""
from __future__ import annotations

import copy
import hashlib
import json
import secrets
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
UPSTREAM = Path(sys.argv[1]).resolve()
OUT = Path(sys.argv[2]).resolve()
sys.path[:0] = [str(UPSTREAM), str(HERE.parent / "jb-pqvm-02")]

from core_node import CoreNode
from dispute_graph import (
    _shared_pqsb_body, build_shared_gate_dual_pool_assert_script,
    make_lamport_keypair, search_pqsb_for_custom_script,
    OP_IF, OP_ELSE, OP_ENDIF,
)
from qsb2 import ecc, p2wsh_pins as pins, predicate as pr, script as sc
from qsb2.tx import Tx, Input, parse_tx, p2wsh_address

LIMITS = (58,) + (59,) * 7
N, K, DELTA = 54, 6, 6
RESERVE, CONTEST, PAYOUT = 200000, 195000, 190000


def sha(b):
    return hashlib.sha256(b).digest()


def root_script(choices):
    # Entry: PQSB body, selected claim's y opening, x opening, branch selector.
    # Both branches enforce the exact fixed tuple for their own identity.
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
    out += _shared_pqsb_body(sc, N, LIMITS, K, True)
    return bytes(out)


def tx_for(txid, vout, sequence, amount, script_pubkey):
    tx = Tx(2, 0)
    tx.inputs.append(Input(txid, vout, sequence))
    tx.outputs = [(amount, script_pubkey)]
    return tx


def solve(lock, script, tx, amount, sequence):
    wit, trials, seconds, arrangements = search_pqsb_for_custom_script(
        lock=lock, full_script=script, tx=tx, amount=amount,
        fixed_sequence=sequence, pr_mod=pr, pins_mod=pins,
        ecc_mod=ecc, sc_mod=sc, limit=40_000_000,
    )
    return wit, {"trials": trials, "seconds": round(seconds, 3),
                 "arrangements": arrangements}


def shape(tx, script):
    items = tx.inputs[0].witness[:-1]
    return {"txid": tx.txid(), "vsize": tx.vsize(), "weight": tx.weight(),
            "script_bytes": len(script), "counted_ops": sc.count_ops(script),
            "items": len(items), "max_item": max(map(len, items), default=0)}


def disproof(c, x, y, case):
    # Fixture witness construction for the authorized recovery template only.
    t = copy.deepcopy(c["disprove"])
    t.inputs[0].witness = c["dis_wit"] + [
        b"\x01" if case else b"", x, y, b"\x01", c["script"],
    ]
    return t


def run():
    receipt = {"schema": "jb-pqvm03-claim-isolation-v1",
               "scope": "finite presigned alternatives; synthetic stock regtest",
               "profile": {"limits": LIMITS, "n": N, "h": len(LIMITS), "k": K,
                           "delay": DELTA, "setup_deletion_verified": False,
                           "production_security": False},
               "checks": {}, "scenarios": {}}
    node = None

    def ck(name, condition):
        receipt["checks"][name] = bool(condition)
        if not condition:
            raise AssertionError(name)

    def standard_shape(label, tx, script):
        s = shape(tx, script)
        ck(label + "_standard_shape",
           s["script_bytes"] <= 3600 and s["counted_ops"] <= 201
           and s["items"] <= 100 and s["max_item"] <= 80)
        return s

    try:
        node = CoreNode(port=18875, acceptnonstdtxn=0, extra=("-connect=0",))
        receipt["node"] = node.metadata()
        ck("standardness", node.verify_standardness_enforced()["nonstd_probe_rejected"])
        _, release_spk = node.new_spk("synthetic-release")
        _, recovery_spk = node.new_spk("synthetic-recovery")
        for label, bits_a, bits_b in [
            ("invalid_to_valid", (0, 0), (0, 1)),
            ("valid_to_valid", (0, 1), (1, 0)),
        ]:
            choices = []
            for bits in (bits_a, bits_b):
                sk, pk = make_lamport_keypair(secrets.token_bytes(32))
                c = {"bits": bits, "sk": sk, "pk": pk}
                for field in ("root", "release", "recovery"):
                    c[field] = pins.PinLock.generate(LIMITS, N, K)
                c["script"] = build_shared_gate_dual_pool_assert_script(
                    sc, pk, DELTA, c["recovery"], c["release"])
                c["spk"] = b"\x00\x20" + sha(c["script"])
                c["openings"] = (sk[f"x{bits[0]}"], sk[f"y{bits[1]}"])
                choices.append(c)
            a, b = choices
            all_commitments = [v for c in choices for f in ("root", "release", "recovery")
                               for v in c[f].coms]
            ck(label + "_distinct_pools", len(set(all_commitments)) == len(all_commitments))
            all_lamport = [v for c in choices for v in c["pk"].values()]
            ck(label + "_distinct_lamport_domains", len(set(all_lamport)) == 8)
            ck(label + "_distinct_successor_scripts", a["spk"] != b["spk"])
            root = root_script(choices)
            ck(label + "_root_budget", sc.count_ops(root) <= 201 and len(root) <= 3600)
            ft, fi, _, _, funding_block = node.fund_p2wsh(root, RESERVE, p2wsh_address, parse_tx)
            metrics = []
            for i, c in enumerate(choices):
                assert_tx = tx_for(ft, fi, 0xFFFFFFFD, CONTEST, c["spk"])
                rw, rs = solve(c["root"], root, assert_tx, RESERVE, 0xFFFFFFFD)
                x, y = c["openings"]
                assert_tx.inputs[0].witness = rw + [y, x, b"\x01" if i == 0 else b"", root]
                c["assert"] = assert_tx
                c["take"] = tx_for(assert_tx.txid(), 0, DELTA, PAYOUT, release_spk)
                tw, ts = solve(c["release"], c["script"], c["take"], CONTEST, DELTA)
                c["take"].inputs[0].witness = tw + [b"", c["script"]]
                c["disprove"] = tx_for(assert_tx.txid(), 0, 0xFFFFFFFD, PAYOUT, recovery_spk)
                c["dis_wit"], ds = solve(c["recovery"], c["script"], c["disprove"], CONTEST, 0xFFFFFFFD)
                disp = disproof(c, x, y, c["bits"][0])
                metrics.append({
                    "bits": c["bits"],
                    "assert": standard_shape(f"{label}_{i}_assert", assert_tx, root),
                    "take": standard_shape(f"{label}_{i}_take", c["take"], c["script"]),
                    "recovery": standard_shape(f"{label}_{i}_recovery", disp, c["script"]),
                    "search": {"assert": rs, "take": ts, "recovery": ds},
                    "successor_program": c["spk"].hex(),
                })

            ck(label + "_distinct_assert_txids", a["assert"].txid() != b["assert"].txid())
            ck(label + "_both_choices_same_funding_outpoint",
               a["assert"].inputs[0].outpoint() == b["assert"].inputs[0].outpoint())
            ck(label + "_a_relay", node.relay(a["assert"])["allowed"])
            ba = node.mine(a["assert"])
            ck(label + "_a_mined", ba is not None)
            ck(label + "_competing_choice_rejected", node.mine(b["assert"]) is None)
            if bits_a[0] == bits_a[1]:
                ra = disproof(a, *a["openings"], bits_a[0])
                ck(label + "_a_recovery_relay", node.relay(ra)["allowed"])
                ca = node.mine(ra)
                ck(label + "_a_recovery_mined", ca is not None)
            else:
                node.mine_empty(DELTA)
                ck(label + "_a_release_mined", node.mine(a["take"]) is not None)

            node.invalidate(ba)
            ck(label + "_a_orphaned", node.call("getblockheader", ba)["confirmations"] == -1)
            ck(label + "_funding_restored",
               node.call("gettxout", ft, fi, False) is not None)
            # A different witness cannot select a different root domain while
            # retaining this choice's signed transaction and authorized pool.
            swapped = copy.deepcopy(b["assert"])
            swapped.inputs[0].witness[-2] = b"\x01"
            ck(label + "_wrong_branch_rejected", node.mine(swapped) is None)
            mismatched = copy.deepcopy(b["assert"])
            mismatched.inputs[0].witness[-4] = a["openings"][1]
            mismatched.inputs[0].witness[-3] = a["openings"][0]
            ck(label + "_wrong_domain_at_assert_rejected", node.mine(mismatched) is None)
            bb = node.mine(b["assert"])
            ck(label + "_b_mined_after_reorg", bb is not None)
            ck(label + "_old_outpoint_absent", node.call("gettxout", a["assert"].txid(), 0, False) is None)

            # Authenticate the exact confirmed B assertion before the negative
            # controls. This intentionally relies only on its own fixed tuple.
            raw = node.call("getrawtransaction", b["assert"].txid(), False, bb)
            active = parse_tx(bytes.fromhex(raw))
            ck(label + "_b_assertion_matches_committed_domain",
               active.inputs[0].witness[-4] == b["openings"][1]
               and active.inputs[0].witness[-3] == b["openings"][0])
            # Replaying disclosed openings from another identity must fail at
            # B's recovery gate even using B's authorized recovery template.
            negs = [
                ("b_only", b["openings"]),
                ("a_only", a["openings"]),
                ("a_x_b_y", (a["openings"][0], b["openings"][1])),
                ("b_x_a_y", (b["openings"][0], a["openings"][1])),
            ]
            for name, (px, py) in negs:
                for case in (0, 1):
                    t = disproof(b, px, py, case)
                    ck(f"{label}_{name}_{case}_relay_reject", not node.relay(t)["allowed"])
                    ck(f"{label}_{name}_{case}_block_reject", node.mine(t) is None)
            ck(label + "_b_premature_release_reject", node.mine(b["take"]) is None)
            node.mine_empty(DELTA)
            ck(label + "_b_mature_release_relay", node.relay(b["take"])["allowed"])
            tb = node.mine(b["take"])
            ck(label + "_b_mature_release_mined", tb is not None)
            receipt["scenarios"][label] = {
                "funding_txid": ft, "funding_block": funding_block,
                "orphan_assert_block": ba, "active_assert_block": bb,
                "active_release_block": tb, "choices": metrics,
                "root_script_bytes": len(root), "root_counted_ops": sc.count_ops(root),
                "interpretation": "separate fixed claim domains across competing histories",
            }
    finally:
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(json.dumps(receipt, indent=2) + "\n")
        if node is not None:
            node.stop()
        print("::notice title=PQVM03 claim isolation::" + json.dumps(receipt))


if __name__ == "__main__":
    run()
