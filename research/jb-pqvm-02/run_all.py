#!/usr/bin/env python3
"""JB-PQVM-02 master native runner on stock Bitcoin Core 31.1 (-acceptnonstdtxn=0).

Executes:
  1. Full reproduction of the 34 JB-PQVM-01 checks on Core 31.1 with -acceptnonstdtxn=0.
  2. Real-length published level-64 PQSB measurements + DLP-break fixed-disclosure
     security game, noncanonical sighash audit, 1-time vs 2-time reuse degradation,
     Taproot key-path DLP bypass, and split-input CE3 / joint 2-input PQSB.
  3. Track A (historical confirmed payment + BIP141 witness commitment + 4-step
     transparent SHA-256 relation) + Track B (Shared-Gate Dual-Pool PQSB BitVM
     dispute graph at real (58, 59*7) lengths with P2A CPFP, anti-framing,
     anti-front-running, censorship negative control, reorg recovery, and PQ-safe
     timeout reserve audit).

Usage:
  python run_all.py <path-to-pqsb-implementation-app> <output-json-path>
"""
from __future__ import annotations

import copy
import hashlib
import json
import struct
import sys
import time
from pathlib import Path

from core_node import CoreNode, sha256, sha256d
from dispute_graph import run_dispute_graph_suite
from dlp_binding_game import run_dlp_and_level64_suite
from pqvm_relation import bip143_sighash, parse_raw_tx

PINNED_UPSTREAM_COMMIT = "944bc932151ea61bfd4774b6855a36a2b96b62bb"


def cs(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 65535:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def field(x: bytes) -> bytes:
    return cs(len(x)) + x


def statement_v1(tx, amount: int, spk: bytes, program: bytes, old: bytes, new: bytes, genesis: str) -> str:
    assert len(tx.inputs) == 1
    i = tx.inputs[0]
    return sha256(
        b"JB-PQVM/statement/v1"
        + b"".join(
            map(
                field,
                [
                    bytes.fromhex(genesis),
                    bytes.fromhex(i.txid)[::-1] + struct.pack("<I", i.vout),
                    struct.pack("<Q", amount),
                    spk,
                    program,
                    old,
                    new,
                    tx.serialize(False),
                    struct.pack("<Q", amount - sum(o[0] for o in tx.outputs)),
                ],
            )
        )
    ).hex()


def reproduce_pqvm01_34_checks(upstream_dir: Path, node: CoreNode) -> dict:
    """Reproduce all 34 native checks from JB-PQVM-01 on Core 31.1 with -acceptnonstdtxn=0.
    Reduced all-59 lengths are explicitly labeled INSECURE_REDUCED_FIXTURE.
    """
    sys.path.insert(0, str(upstream_dir))
    from qsb2 import model, p2wsh_pins as pins
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    checks: dict[str, bool] = {}

    def ck(name: str, ok: bool) -> None:
        checks[name] = bool(ok)
        if not ok:
            raise AssertionError(f"JB-PQVM-01 repro check failed: {name}")

    genesis = node.call("getblockhash", 0)
    _, good = node.new_spk("repro_good", "bech32")
    _, bad = node.new_spk("repro_bad", "bech32")
    amount, payout = 100_000, 97_000

    def unsigned(txid: str, idx: int, dest: bytes, value: int = payout, seq: int = 0xFFFFFFFD):
        tx = Tx(2, 0)
        tx.inputs.append(Input(txid, idx, seq))
        tx.outputs = [(value, dest)]
        return tx

    lock = pins.PinLock.level(64, test=True)
    ck("upstream_layout_201_ops", lock.ops() == 201)
    ft, fi, spk, _, _ = node.fund_p2wsh(lock.script, amount, p2wsh_address, parse_tx)

    def signed(dest: bytes, label: str):
        tx = unsigned(ft, fi, dest)
        sol, tries = lock.search(tx, amount, limit=2_000_000)
        if sol is None:
            raise RuntimeError("reduced upstream signer hit trial limit")
        tx.inputs[0].witness = lock.witness(tx, amount, sol)
        raw_t = parse_raw_tx(tx.serialize())
        ck(
            f"digest_contexts_match_{label}",
            all(
                int.from_bytes(bip143_sighash(raw_t, 0, lock.script[at:], amount, 0x01), "big")
                == tx.bip143_digest(0, lock.script[at:], amount)
                for at in lock.codes
            ),
        )
        return tx, tries

    honest, tries_h = signed(good, "good")
    fresh, tries_f = signed(bad, "bad")
    ck("honest_output_policy", honest.outputs == [(payout, good)])
    ck("fresh_owner_policy_invalid", fresh.outputs != [(payout, good)])
    for name, tx in [("honest", honest), ("fresh_invalid", fresh)]:
        ck(name + "_upstream_model_accept", model.run(lock.script, tx.inputs[0].witness[:-1], tx, 0, amount, legacy=False)[0])
        ck(name + "_relay_accept", node.relay(tx)["allowed"])

    for name, mutate in [
        ("recipient", lambda t: t.outputs.__setitem__(0, (payout, bad))),
        ("one_sat", lambda t: t.outputs.__setitem__(0, (payout - 1, good))),
        ("locktime", lambda t: setattr(t, "locktime", t.locktime + 1)),
        ("sequence", lambda t: setattr(t.inputs[0], "sequence", t.inputs[0].sequence + 1)),
    ]:
        twin = copy.deepcopy(honest)
        mutate(twin)
        ck(f"fixed_witness_{name}_relay_reject", not node.relay(twin)["allowed"])
        ck(f"fixed_witness_{name}_block_reject", node.mine(twin) is None)

    program, old, new = sha256(b"synthetic-program"), sha256(b"old"), sha256(b"new")
    stmt_h = statement_v1(honest, amount, spk, program, old, new, genesis)
    ck("statement_changes_for_false_output", stmt_h != statement_v1(fresh, amount, spk, program, old, new, genesis))
    ck("statement_changes_for_state", stmt_h != statement_v1(honest, amount, spk, program, old, sha256(b"wrong"), genesis))

    block = node.mine(honest)
    ck("honest_block_accept", bool(block))
    proof = node.call("gettxoutproof", [honest.txid()], block)
    ck("historical_inclusion", node.call("verifytxoutproof", proof) == [honest.txid()])
    mined = parse_tx(bytes.fromhex(node.call("getrawtransaction", honest.txid(), False, block)))
    ck("historical_output", mined.txid() == honest.txid() and mined.outputs == [(payout, good)])

    mutated_proof = bytearray.fromhex(proof)
    mutated_proof[36] ^= 1
    try:
        valid = node.call("verifytxoutproof", mutated_proof.hex())
    except RuntimeError:
        valid = []
    ck("historical_corrupt_proof_reject", honest.txid() not in valid)

    node.invalidate(block)
    ck("reorg_restores_funding", node.call("gettxout", ft, fi, False) is not None)
    try:
        old_valid = node.call("verifytxoutproof", proof)
    except RuntimeError:
        old_valid = []
    ck("historical_stale_anchor_reject", honest.txid() not in old_valid)
    other_block = node.mine(fresh)
    ck("fresh_invalid_block_accept", bool(other_block))

    # Hash-only same-outpoint contest baseline
    fraud, release = sha256(b"synthetic-fraud-opening"), sha256(b"synthetic-release-opening")
    script = b"\x63\xa8\x20" + sha256(fraud) + b"\x87\x67\x5c\xb2\x75\xa8\x20" + sha256(release) + b"\x87\x68"
    ct, ci, _, _, _ = node.fund_p2wsh(script, amount, p2wsh_address, parse_tx)

    def claim(secret: bytes, branch: bytes, dest: bytes, seq: int):
        tx = unsigned(ct, ci, dest, seq=seq)
        tx.inputs[0].witness = [secret, branch, script]
        return tx

    challenge = claim(fraud, b"\x01", good, 0xFFFFFFFD)
    redirected = claim(fraud, b"\x01", bad, 0xFFFFFFFD)
    wrong = claim(sha256(b"wrong"), b"\x01", good, 0xFFFFFFFD)
    delayed = claim(release, b"", good, 12)
    ck("wrong_hash_opening_rejected", (not node.relay(wrong)["allowed"]) and node.mine(wrong) is None)
    ck("premature_release_rejected", (not node.relay(delayed)["allowed"]) and node.mine(delayed) is None)
    ck("same_opening_two_destinations_relay", node.relay(challenge)["allowed"] and node.relay(redirected)["allowed"])
    b = node.mine(challenge)
    ck("challenge_block_accept", bool(b))
    ck("competing_spend_excluded", node.mine(redirected) is None)
    node.invalidate(b)
    b = node.mine(redirected)
    ck("redirected_challenge_block_accept_after_rollback", bool(b))
    node.invalidate(b)
    node.mine_empty(11)
    b = node.mine(delayed)
    ck("mature_release_block_accept", bool(b))
    ck("contest_excludes_late_challenge", node.mine(challenge) is None)

    assert len(checks) == 34, f"Expected 34 baseline checks, got {len(checks)}"
    return {
        "schema": "jb-pqvm-01-repro-on-core31-std-v1",
        "label": "INSECURE_REDUCED_FIXTURE (reproduces JB-PQVM-01 all-59 baseline with -acceptnonstdtxn=0)",
        "check_count": len(checks),
        "all_passed": all(checks.values()),
        "solve_trials": {"honest": tries_h, "fresh_invalid": tries_f},
        "checks": checks,
    }


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("Usage: python run_all.py <pqsb_implementation_app_dir> <out_json>")
    upstream = Path(sys.argv[1]).resolve()
    out_path = Path(sys.argv[2]).resolve()

    t_start = time.perf_counter()
    node = CoreNode(port=18875, acceptnonstdtxn=0)
    try:
        meta = node.metadata()
        part1 = reproduce_pqvm01_34_checks(upstream, node)
        part2 = run_dlp_and_level64_suite(upstream, node)
        part3 = run_dispute_graph_suite(upstream, node)
        elapsed = round(time.perf_counter() - t_start, 2)

        total_checks = len(part1["checks"]) + len(part2["checks"]) + len(part3["checks"])
        all_ok = (
            all(part1["checks"].values())
            and all(part2["checks"].values())
            and all(part3["checks"].values())
        )
        receipt = {
            "schema": "jb-pqvm-02-native-receipt-v1",
            "upstream_pqsb_commit": PINNED_UPSTREAM_COMMIT,
            "core_node": meta,
            "policy_flags": ["-regtest", "-acceptnonstdtxn=0"],
            "elapsed_seconds": elapsed,
            "summary": {
                "total_checks": total_checks,
                "all_passed": all_ok,
                "pqvm01_repro_checks": len(part1["checks"]),
                "dlp_and_level64_checks": len(part2["checks"]),
                "dispute_graph_checks": len(part3["checks"]),
            },
            "part1_pqvm01_repro": part1,
            "part2_dlp_and_level64": part2,
            "part3_dispute_graph": part3,
        }
    finally:
        node.stop()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(receipt, indent=2) + "\n"
    out_path.write_text(payload, encoding="utf-8")
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    notice = {
        "core": receipt["core_node"]["subversion"],
        "acceptnonstdtxn": receipt["core_node"]["acceptnonstdtxn"],
        "summary": receipt["summary"],
        "elapsed_seconds": receipt["elapsed_seconds"],
        "receipt_sha256": digest,
        "level64_vsize": receipt["part2_dlp_and_level64"]["measurements"]["level64_real_profile"]["tx_vsize"],
        "level64_solve_s": receipt["part2_dlp_and_level64"]["measurements"]["level64_real_profile"]["measured_solve_s"],
        "dispute_u_assert_bytes": receipt["part3_dispute_graph"]["track_b_adversarial_dispute"]["metrics"]["u_assert_script_bytes"],
        "dispute_u_assert_ops": receipt["part3_dispute_graph"]["track_b_adversarial_dispute"]["metrics"]["u_assert_ops"],
        "dispute_forge_bound_log2": receipt["part3_dispute_graph"]["track_b_adversarial_dispute"]["metrics"]["forgery_bound_log2_per_edge"],
    }
    print("::notice title=JB-PQVM-02 native::" + json.dumps(notice))
    if not receipt["summary"]["all_passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
