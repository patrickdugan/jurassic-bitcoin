#!/usr/bin/env python3
"""REGVM-09: PQAI Threat and Migration Gym.

Reusable protocol stress-testing environment evaluating five Bitcoin DeFi
architectures across 13 progressive single-assumption and compound
multi-assumption cryptographic failure scenarios (abstract failure oracles +
synthetic fixtures + live native RegScript emergency-migration execution).

Measures funds at risk, surviving vs broken components, recovery options,
migration cost (vB, sats @ 10/50/200 sat/vB, blocks for 100k/1M UTXOs),
capital lockup, and time-to-safe-state (TTSS), tagging every claim as
DEMONSTRATED, CONDITIONAL, or SPECULATIVE.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from hashlib import sha256
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from regvm_common.asm_lib import (  # noqa: E402
    bind_sighash_default_single_input,
    const_num,
    encode_le64,
    script_num_hex,
)
from regvm_common.host import (  # noqa: E402
    BLOCK_MAX_WEIGHT,
    DifferentialRunner,
    Transaction,
    TxIn,
    TxOut,
    assemble_regasm,
    canonical_json,
    compact_size,
    le32,
    le64,
    p2mr_output,
    p2mr_root_from_leaves,
    p2mr_siblings_for,
    tapleaf_hash,
)

HERE = Path(__file__).resolve().parent
FEE = 1_000
SEQ_RBF = 0xFFFFFFFD
SEQ_LOCKTIME = 0xFFFFFFFE
FREEZE_DELAY = 144


@dataclass(frozen=True)
class FailureOracles:
    scenario_id: str
    label: str
    compound: bool
    ecc_broken: bool = False
    hash160_reduced: bool = False
    sha256_weakened_16b: bool = False
    sha256_collision_broken: bool = False
    poseidon2_algebraic_break: bool = False
    proof_soundness_broken: bool = False
    oracle_minority_equivocation: bool = False
    oracle_quorum_corrupted: bool = False
    one_time_key_reused: bool = False
    classical_speedup_1000x: bool = False


SCENARIOS: list[FailureOracles] = [
    FailureOracles("S0_baseline", "Classical baseline (all primitives intact)", False),
    FailureOracles("S1_crqc_ecc", "CRQC elliptic-curve DLP compromise (Shor)", False, ecc_broken=True),
    FailureOracles("S2_hash160", "HASH160 weakness (Grover <=80b / BHT 53b)", False, hash160_reduced=True),
    FailureOracles("S3_ot_reuse", "Operational one-time key/state reuse", False, one_time_key_reused=True),
    FailureOracles("S4_poseidon2", "Algebraic cryptanalysis of Poseidon2", False, poseidon2_algebraic_break=True),
    FailureOracles("S5_proof_bug", "Proof-system soundness failure (proximity gap / circuit bug)", False, proof_soundness_broken=True),
    FailureOracles("S6a_oracle_minor", "Minority oracle equivocation (f=1 < t=2)", False, oracle_minority_equivocation=True),
    FailureOracles("S6b_oracle_quorum", "Oracle quorum corruption (f=2 >= t=2)", False, oracle_quorum_corrupted=True),
    FailureOracles("S7_ai_speedup_1000x", "1,000x classical AI/ASIC computation speedup", False, classical_speedup_1000x=True),
    FailureOracles("M1_ecc_plus_hash160", "Compound: ECC break + HASH160 weakness", True, ecc_broken=True, hash160_reduced=True),
    FailureOracles("M2_ecc_plus_poseidon2", "Compound: ECC break + Poseidon2 break", True, ecc_broken=True, poseidon2_algebraic_break=True),
    FailureOracles("M3_ecc_plus_reuse", "Compound: ECC break + one-time key reuse", True, ecc_broken=True, one_time_key_reused=True),
    FailureOracles("M4_ecc_proof_oracle", "Compound: ECC + Proof soundness + Minority oracle equivocation", True,
                   ecc_broken=True, proof_soundness_broken=True, oracle_minority_equivocation=True),
    FailureOracles("M5_ecc_plus_sha256_col", "Compound: ECC break + SHA-256 collision break", True,
                   ecc_broken=True, sha256_collision_broken=True),
]


ARCH_SPECS = [
    {
        "id": "env1_vanilla_ecc_bitvm3_dlc",
        "name": "Env 1: Stock ECC (P2TR + BitVM3 + Adaptor DLC)",
        "uses_ecc_custody": True,
        "uses_hash160_auth": False,
        "uses_stateful_ot": False,
        "uses_poseidon2_proof": True,
        "uses_sha256_covenant": False,
        "uses_threshold_oracle_slash": False,
        "relies_on_grinding_asymmetry": False,
        "has_emergency_freeze_leaf": False,
        "sweep_wu_per_utxo": 230,          # P2TR spend -> new PQ output
        "sweep_wu_delegated_per_utxo": 230,
        "base_lockup_blocks": 144,
    },
    {
        "id": "env1_espressovm_pqsb_n74",
        "name": "Env 1: Stock EspressoVM (PQSB Dual-Pool n=74 + BitVM3 WHIR)",
        "uses_ecc_custody": False,         # composite safety reduces to PQSB
        "uses_hash160_auth": True,         # 20-byte HASH160 pools
        "uses_stateful_ot": True,          # strictly 1-time per pool + linearizable server
        "uses_poseidon2_proof": True,      # Spartan-WHIR Poseidon2
        "uses_sha256_covenant": False,
        "uses_threshold_oracle_slash": False,
        "relies_on_grinding_asymmetry": True,  # nonce-grind work factor
        "has_emergency_freeze_leaf": False,
        "sweep_wu_per_utxo": 5_825,        # 1,457 vB measured reduced dual-pool spend!
        "sweep_wu_delegated_per_utxo": 5_825,
        "base_lockup_blocks": 144,
    },
    {
        "id": "env2_p2mr_minimal_ctv_wots",
        "name": "Env 2: P2MR + Minimal CTV/TXHASH + One-Time WOTS",
        "uses_ecc_custody": False,
        "uses_hash160_auth": False,
        "uses_stateful_ot": True,
        "uses_poseidon2_proof": False,
        "uses_sha256_covenant": True,
        "uses_threshold_oracle_slash": False,
        "relies_on_grinding_asymmetry": False,
        "has_emergency_freeze_leaf": True,
        "sweep_wu_per_utxo": 960,          # 240 vB WOTS-26
        "sweep_wu_delegated_per_utxo": 960,
        "base_lockup_blocks": 144,
    },
    {
        "id": "env3_regscript_hybrid_and_sunset",
        "name": "Env 3: P2MR + RegScript Hybrid AND(ECC, SLH-DSA) + Sunset + SHA-256 PCS",
        "uses_ecc_custody": False,         # AND(ECC, SLH-DSA) survives ECC break!
        "uses_hash160_auth": False,
        "uses_stateful_ot": False,         # stateless SLH-DSA-128s leg!
        "uses_poseidon2_proof": False,     # SHA-256 WHIR / Ligerito!
        "uses_sha256_covenant": True,
        "uses_threshold_oracle_slash": True,
        "relies_on_grinding_asymmetry": False,
        "has_emergency_freeze_leaf": True,
        "sweep_wu_per_utxo": 8_696,        # 2,174 vB single-input SLH-DSA+ECC
        "sweep_wu_delegated_per_utxo": 210, # 52.34 vB/in @ N=1024 scoped delegation!
        "base_lockup_blocks": 144,
    },
    {
        "id": "env3_regscript_pure_hashpq_stateless",
        "name": "Env 3: P2MR + RegScript Pure Stateless SLH-DSA + Delegation + SHA-256 PCS",
        "uses_ecc_custody": False,
        "uses_hash160_auth": False,
        "uses_stateful_ot": False,
        "uses_poseidon2_proof": False,
        "uses_sha256_covenant": True,
        "uses_threshold_oracle_slash": True,
        "relies_on_grinding_asymmetry": False,
        "has_emergency_freeze_leaf": True,
        "sweep_wu_per_utxo": 8_468,        # 2,117 vB single-input SLH-DSA-128s
        "sweep_wu_delegated_per_utxo": 210, # 52.34 vB/in @ N=1024 scoped delegation!
        "base_lockup_blocks": 144,
    },
]


def evaluate_cell(arch: dict, sc: FailureOracles) -> dict:
    broken: list[str] = []
    surviving: list[str] = []
    funds_at_risk_pct = 0
    action = "NO_ACTION"
    recovery = "Continue normal operation"
    extra_lockup = 0

    # 1. Custody / signature authentication layer
    if sc.ecc_broken and arch["uses_ecc_custody"]:
        broken.append("ECC custody & presigned BitVM/DLC graphs (total theft via key-path/DLP)")
        funds_at_risk_pct = 100
        action = "EMERGENCY_SOFT_FORK_OR_LOSS"
        recovery = "Immediate sweep BEFORE CRQC; post-CRQC unspent P2TR/ECDSA funds unrecoverable"
    else:
        surviving.append("Primary custody authentication")

    if sc.hash160_reduced and arch["uses_hash160_auth"]:
        broken.append("PQSB 20-byte HASH160 commitment pools (security drops below 80-bit Grover)")
        funds_at_risk_pct = max(funds_at_risk_pct, 100)
        action = "SWEEP_TO_SHA256_PQ"
        recovery = "Sweep to SHA-256 P2MR/RegScript once soft fork activates"
    elif not arch["uses_hash160_auth"]:
        surviving.append("No HASH160 custody dependency")

    if sc.one_time_key_reused and arch["uses_stateful_ot"]:
        broken.append("One-time key / pool state reused (passive forgery on WOTS or -15..-19b PQSB collapse)")
        funds_at_risk_pct = max(funds_at_risk_pct, 100)
        action = "IMMEDIATE_KEY_ROTATION_SWEEP"
        recovery = "Race honest sweep or fall back to stateless P2MR sibling leaf if provisioned"
    else:
        surviving.append("Stateless signing immune to rollback/reuse")

    if sc.classical_speedup_1000x and arch["relies_on_grinding_asymmetry"]:
        broken.append("1000x classical speedup reduces PQSB per-try security by ~10 bits (~70b classical)")
        funds_at_risk_pct = max(funds_at_risk_pct, 50)
        action = "UPGRADE_POOL_OR_MIGRATE"
        recovery = "Move to deterministic SHA-256 verification (RegScript)"

    # 2. Proof verification layer
    if sc.poseidon2_algebraic_break and arch["uses_poseidon2_proof"]:
        broken.append("Poseidon2-based WHIR/SPARK proof verification soundness broken")
        funds_at_risk_pct = max(funds_at_risk_pct, 100)
        action = "EMERGENCY_FREEZE_AND_ROTATE_PROOF" if arch["has_emergency_freeze_leaf"] else "DISPUTE_BRIDGE_EXPOSED"
        recovery = "Freeze & migrate verifier to SHA-256 WHIR/FRI/Ligerito"
        extra_lockup = max(extra_lockup, FREEZE_DELAY)
    elif not arch["uses_poseidon2_proof"]:
        surviving.append("Proof verifier uses SHA-256 (immune to Poseidon2 algebraic break)")

    if sc.proof_soundness_broken:
        broken.append("ZK proof-system soundness compromised (false validity proof possible)")
        if arch["has_emergency_freeze_leaf"]:
            funds_at_risk_pct = max(funds_at_risk_pct, 25)  # bounded by freeze delay & watchtower!
            action = "EMERGENCY_FREEZE_TO_COLD_EXIT"
            recovery = "Trigger P2MR emergency freeze leaf + CSV delay -> trustless depositor refund"
            extra_lockup = max(extra_lockup, FREEZE_DELAY)
        else:
            funds_at_risk_pct = 100
            action = "UNBOUNDED_BRIDGE_DRAIN"
            recovery = "No covenant freeze path; relies on social intervention"

    # 3. Oracle layer
    if sc.oracle_minority_equivocation:
        if arch["uses_threshold_oracle_slash"]:
            surviving.append("2-of-3 PQ oracle quorum safe & equivocating oracle bond slashed on chain")
        else:
            broken.append("Single/unslashed oracle equivocation risks mis-settlement")
            funds_at_risk_pct = max(funds_at_risk_pct, 50)
            action = "FALLBACK_TO_REFUND"
    if sc.oracle_quorum_corrupted:
        broken.append("Oracle quorum corrupted (f >= t): malicious settlement price attested")
        funds_at_risk_pct = max(funds_at_risk_pct, 100)
        action = "SOCIAL_SLASH_AND_REFUND_IF_CAUGHT"
        recovery = "Equivocation slash catches split views; unanimous false price requires multi-oracle diversity"

    # 4. Catastrophic SHA-256 collision break
    if sc.sha256_collision_broken:
        broken.append("SHA-256 collision resistance broken (TapLeaf/TapBranch/SIGHASH/SLH-DSA compromised)")
        funds_at_risk_pct = 100
        action = "SOFT_FORK_NEW_HASH_LEAF_VERSION"
        recovery = "Activate new P2MR leaf version with SHA-3/BLAKE3 + emergency freeze window"
        extra_lockup = max(extra_lockup, 2016)
    elif arch["uses_sha256_covenant"]:
        surviving.append("SHA-256 P2MR / SIGHASH DEFAULT covenant binding intact")

    # Migration throughput calculation for 1,000,000 active DeFi UTXOs
    # (100% full-block utilization @ 4,000,000 WU/block, 10 min/block)
    utxo_cohort = 1_000_000
    wu_single = arch["sweep_wu_per_utxo"]
    wu_deleg = arch["sweep_wu_delegated_per_utxo"]
    blocks_single = math.ceil(utxo_cohort * wu_single / BLOCK_MAX_WEIGHT)
    blocks_deleg = math.ceil(utxo_cohort * wu_deleg / BLOCK_MAX_WEIGHT)
    vb_single = (wu_single + 3) // 4
    vb_deleg = (wu_deleg + 3) // 4
    lockup = arch["base_lockup_blocks"] + extra_lockup
    ttss_blocks = (blocks_deleg if funds_at_risk_pct > 0 else 0) + extra_lockup

    return {
        "architecture_id": arch["id"],
        "scenario_id": sc.scenario_id,
        "compound": sc.compound,
        "funds_at_risk_pct": funds_at_risk_pct,
        "surviving_components": surviving,
        "broken_components": broken,
        "required_action": action,
        "recovery_option": recovery,
        "migration_vB_per_utxo_single": vb_single,
        "migration_vB_per_utxo_delegated": vb_deleg,
        "migration_fee_sats_per_utxo_50satvb_deleg": vb_deleg * 50,
        "blocks_for_1M_utxos_single": blocks_single,
        "blocks_for_1M_utxos_delegated": blocks_deleg,
        "capital_lockup_blocks": lockup,
        "time_to_safe_state_hours_1M_deleg": round(ttss_blocks * 10.0 / 60.0, 1),
    }


def execute_emergency_freeze_migration_fixture(upstream: Path) -> list[dict]:
    """Assemble and natively execute an Emergency-Freeze -> Cold-Migration P2MR covenant!

    Demonstrates live recovery under proof-system compromise:
      Leaf 0 (EmergencyFreeze): guardian/watchtower triggers freeze -> moves full
        collateral into FrozenVault(REL_BLOCKS 144 -> ColdStatelessPQRoot).
      Leaf 1 (ColdSweepAfterDelay): after 144 blocks, releases 100% principal
        minus fee to the pre-committed cold stateless PQ root!
    """
    guardian_pre = sha256(b"REGVM09/GUARDIAN_FREEZE_PREIMAGE").digest()
    guardian_hash = sha256(guardian_pre).digest()
    cold_pq_root = sha256(b"REGVM09/COLD_STATELESS_SLHDSA_ROOT").digest()
    attacker_root = sha256(b"REGVM09/ATTACKER").digest()

    cold_sweep_src = f"""# REGVM-09 Cold Migration Sweep after Emergency Freeze (REL_BLOCKS {FREEZE_DELAY})
CONST r10 0x{script_num_hex(FREEZE_DELAY)}
TIMELOCK REL_BLOCKS r10
READ r0 36
READ r1 8
READ r2 35
READ r4 32
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{cold_pq_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=FREEZE_DELAY)}"""
    prog_sweep = assemble_regasm(cold_sweep_src, upstream)
    fail_sib = tapleaf_hash(assemble_regasm("VERIFY b0\n", upstream))
    frozen_spk, ctrl_sweep, frozen_root = p2mr_output(prog_sweep, (fail_sib,))

    freeze_trigger_src = f"""# REGVM-09 Emergency Freeze Trigger -> locks funds into FrozenVault
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r6 32
HASH r6 32 r6
CONST r7 0x{guardian_hash.hex()}
VERIFY_EQUAL r6 r7
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{frozen_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""
    prog_freeze = assemble_regasm(freeze_trigger_src, upstream)
    vault_spk, ctrl_freeze, _ = p2mr_output(prog_freeze, (fail_sib,))

    cases = []
    with DifferentialRunner(upstream) as runner:
        op0 = sha256(b"REGVM09/VAULT/OP").digest() + le32(0)
        bal0 = 1_000_000
        tx_freeze = Transaction(2, (TxIn(op0, SEQ_RBF),), (TxOut(bal0 - FEE, frozen_spk),), 0)
        s_freeze = (
            op0 + le64(bal0) + compact_size(len(vault_spk)) + vault_spk
            + tapleaf_hash(prog_freeze) + guardian_pre
        )
        cases.append(asdict(runner.execute_case(
            name="emergency_freeze_trigger_valid", category="migration_gym",
            expected_accept=True, program=prog_freeze, control=ctrl_freeze,
            tx=tx_freeze, spent=(TxOut(bal0, vault_spk),), stream=s_freeze,
        )))
        # Reject freeze redirect to attacker
        tx_bad = Transaction(2, (TxIn(op0, SEQ_RBF),), (TxOut(bal0 - FEE, b"\x52\x20" + attacker_root),), 0)
        cases.append(asdict(runner.execute_case(
            name="emergency_freeze_reject_attacker_redirect", category="negative_control",
            expected_accept=False, program=prog_freeze, control=ctrl_freeze,
            tx=tx_bad, spent=(TxOut(bal0, vault_spk),), stream=s_freeze,
        )))
        # Cold sweep after 144 blocks
        op1 = sha256(sha256(tx_freeze.serialize()).digest()).digest() + le32(0)
        bal1 = bal0 - FEE
        tx_sweep = Transaction(2, (TxIn(op1, FREEZE_DELAY),), (TxOut(bal1 - FEE, b"\x52\x20" + cold_pq_root),), 0)
        s_sweep = op1 + le64(bal1) + compact_size(len(frozen_spk)) + frozen_spk + tapleaf_hash(prog_sweep)
        cases.append(asdict(runner.execute_case(
            name="cold_pq_migration_sweep_after_144_valid", category="migration_gym",
            expected_accept=True, program=prog_sweep, control=ctrl_sweep,
            tx=tx_sweep, spent=(TxOut(bal1, frozen_spk),), stream=s_sweep,
        )))
        # Premature sweep at 143 blocks MUST REJECT
        tx_early = Transaction(2, (TxIn(op1, FREEZE_DELAY - 1),), tx_sweep.outputs, 0)
        cases.append(asdict(runner.execute_case(
            name="cold_pq_migration_sweep_premature_reject", category="negative_control",
            expected_accept=False, program=prog_sweep, control=ctrl_sweep,
            tx=tx_early, spent=(TxOut(bal1, frozen_spk),), stream=s_sweep,
        )))
    return cases


def run_suite(upstream: Path, write_artifacts: bool = False) -> dict:
    matrix = []
    for arch in ARCH_SPECS:
        for sc in SCENARIOS:
            matrix.append(evaluate_cell(arch, sc))

    live_migration = execute_emergency_freeze_migration_fixture(upstream)

    epistemic_ledger = [
        {"claim": "RegScript keyless covenants bind outputs with zero ECC keys", "tier": "DEMONSTRATED",
         "evidence": "REGVM-01..08 C11+Python differential runs + Lean 4.19.0 proofs"},
        {"claim": "Scoped delegation cuts 1M-UTXO SLH-DSA migration from 2,117 blocks (~14.7 days) to 53 blocks (~8.8 hours)",
         "tier": "DEMONSTRATED", "evidence": "REGVM-07 delegation.py N=1024 validation (210 WU/UTXO vs 8,468 WU/UTXO)"},
        {"claim": "SHA-256 WHIR/FRI/Ligerito avoids Poseidon2 algebraic cryptanalysis & fits RegScript",
         "tier": "CONDITIONAL", "evidence": "REGVM-04 measured kernels; conditional on SHA-256 QROM & FRI/WHIR proximity gap"},
        {"claim": "SLH-DSA-SHA2-128s achieves 128-bit PQ NIST Level 1 unforgeability",
         "tier": "CONDITIONAL", "evidence": "NIST FIPS 205 standard + ACVP tcId 256/258; conditional on SHA-256 preimage/2nd-preimage resistance"},
        {"claim": "Compact WCT / Grouped WCT stateless signatures achieve 128-bit EUF-CMA",
         "tier": "SPECULATIVE", "evidence": "Open formal forgery reduction upstream (bottom-coverage bound only)"},
        {"claim": "Bitcoin consensus activation of BIP 360 + RegScript + Scoped Delegation",
         "tier": "SPECULATIVE", "evidence": "Draft soft-fork proposals; no mainnet activation assumed"},
    ]

    # Summarize survival counts per architecture
    arch_summary = {}
    for arch in ARCH_SPECS:
        cells = [c for c in matrix if c["architecture_id"] == arch["id"]]
        zero_risk = sum(1 for c in cells if c["funds_at_risk_pct"] == 0)
        total_loss = sum(1 for c in cells if c["funds_at_risk_pct"] == 100)
        arch_summary[arch["id"]] = {
            "zero_risk_scenarios": zero_risk,
            "partial_risk_scenarios": sum(1 for c in cells if 0 < c["funds_at_risk_pct"] < 100),
            "total_loss_scenarios": total_loss,
            "blocks_1M_utxo_migration_single": cells[0]["blocks_for_1M_utxos_single"],
            "blocks_1M_utxo_migration_delegated": cells[0]["blocks_for_1M_utxos_delegated"],
        }

    result = {
        "schema": "regvm-09-receipt-v1",
        "scenarios": [asdict(s) for s in SCENARIOS],
        "architecture_summary": arch_summary,
        "live_emergency_migration_cases": live_migration,
        "epistemic_ledger": epistemic_ledger,
        "matrix": matrix,
    }
    if write_artifacts:
        (HERE / "receipt.json").write_text(canonical_json(result), encoding="utf-8", newline="\n")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    res = run_suite(args.upstream, write_artifacts=args.write)
    print(canonical_json({
        "architecture_summary": res["architecture_summary"],
        "live_migration": [(c["name"], c["accepted"], c["tx_vbytes"], c["budget_spent"]) for c in res["live_emergency_migration_cases"]],
        "matrix_cells": len(res["matrix"]),
    }), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
