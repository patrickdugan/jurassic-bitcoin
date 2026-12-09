#!/usr/bin/env python3
"""REGVM-10: Minimal Soft-Fork Frontier Analyzer & Upstream Proposal Matrix.

Aggregates executable receipts from REGVM-01 through REGVM-09 and maps every
Bitcoin DeFi application to its smallest coherent consensus surface across
six candidate consensus tiers:
  T0: Stock Bitcoin Consensus (Core 31.1 + Espresso PQSB + BitVM2/3)
  T1: P2MR Alone (BIP 360 + PR 2388 depth-0 execution)
  T2: P2MR + Direct Transaction-Digest Access (`SIGHASH` + `OP_CAT`/`SHA256` or `CTV`/`TXHASH`/`CSFS`)
  T3: T2 + Additional Introspection (`TXGET`, `GETP2MRPATH`, `TAPBRANCH`/`REPLACERELATIVEATDEPTH` or `OP_VAULT`/`CCV`)
  T4: T2/T3 + Scoped Authorization Delegation (`V_DELEGATION`)
  T5: Full P2MR + RegScript (`0xe8`) + Scoped Delegation (`0xea`)

Documents exact C11 consensus LOC, DoS ceilings, formal verification scope,
empirical ISA findings (e.g. REPEAT 255B body cap, PATH vs raw HASH 3x delta,
SHA-256 vs Poseidon2 3,925x delta), and prioritized upstream discussion items.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from regvm_common.host import canonical_json  # noqa: E402

HERE = Path(__file__).resolve().parent


def load_receipt(tranche: str) -> dict:
    p = ROOT / tranche / "receipt.json"
    return json.loads(p.read_text(encoding="utf-8"))


def build_frontier(upstream: Path) -> dict:
    # Measure exact C11 interpreter LOC in pinned upstream
    interp_files = [
        "interpreter/verify.c", "interpreter/workspace.c", "interpreter/memory.c",
        "interpreter/values.c", "interpreter/policy.c", "interpreter/hash.c",
        "interpreter/register_script.h",
    ]
    c_loc = {f: len((upstream / f).read_text(encoding="utf-8").splitlines()) for f in interp_files}
    deleg_loc = len((upstream / "demo/delegation.py").read_text(encoding="utf-8").splitlines())

    r01 = load_receipt("regvm-01")
    r02 = load_receipt("regvm-02")
    r03 = load_receipt("regvm-03")
    r04 = load_receipt("regvm-04")
    r05 = load_receipt("regvm-05")
    r06 = load_receipt("regvm-06")
    r07 = load_receipt("regvm-07")
    r08 = load_receipt("regvm-08")
    r09 = load_receipt("regvm-09")

    tiers = [
        {
            "tier": "T0_Stock_Consensus",
            "name": "Stock Bitcoin Core 31.1 (P2WSH + Espresso PQSB + BitVM2/3)",
            "activation_status": "DEPLOYED_MAINNET",
            "new_consensus_loc_est": 0,
            "dos_ceiling": "BIP 141/342: 4M WU/block, 201 ops/P2WSH, 3,600 B std witnessScript, <80k sigops",
            "key_capabilities": [
                "ECC Taproot/SegWit custody (broken under CRQC)",
                "One-time Espresso PQSB (<=80b HASH160 Grover cap, 201/201 ops wall)",
                "ECC-presigned BitVM2/BitVM3 & Adaptor DLCs (19,105 CETs)",
            ],
            "blocking_obstructions": [
                "JB-KLVM-02 OutputBlind & SSI obstructions block keyless covenants",
                "Zero P2TR quantum safety (key-path DLP bypass)",
                "No trustless PQ-DLC refund or permissionless front-run-proof disprove",
            ],
        },
        {
            "tier": "T1_P2MR_Alone",
            "name": "BIP 360 P2MR (+ PR 2388 depth-0 execution)",
            "activation_status": "DRAFT_PROPOSAL_UNACTIVATED",
            "new_consensus_loc_est": 250,
            "dos_ceiling": "Same as Tapscript (4M WU/block, max 128 Merkle siblings)",
            "key_capabilities": [
                "Eliminates Taproot internal key-path quantum exposure",
                "Compact 1-byte depth-0 control block (0xe9) & witness-segregated Merkle trees",
            ],
            "blocking_obstructions": [
                "Still lacks PQ signature primitives (only secp256k1 CHECKSIG + hashlocks)",
                "Still lacks transaction digest access (no keyless covenants)",
            ],
        },
        {
            "tier": "T2_P2MR_Plus_Digest",
            "name": "P2MR + Direct Tx-Digest Access (SIGHASH/TXHASH + OP_CAT/SHA256, or CTV+CSFS)",
            "activation_status": "DRAFT_PROPOSAL_UNACTIVATED",
            "new_consensus_loc_est": 450,
            "dos_ceiling": "Inherits Tapscript/varops hashing & stack bounds (needs OP_CAT 520B bound)",
            "key_capabilities": [
                "Breaks JB-KLVM-02 OutputBlind & JB-PQVM-04 digestUniform: unlocks keyless covenants!",
                "Supports REGVM-01/02 single/multi-recipient & recursive state-leaf rollover",
                "Supports REGVM-05 Keyless BitVM state transitions & REGVM-06 trustless refund",
            ],
            "blocking_obstructions": [
                "No loops or native MUL/CHAIN/PATH -> SLH-DSA / SHRINCS / native ZK verifiers blow script size",
                "Vault trigger + withdraw heavier (~1,104 B witness vs 502 B w/ TXGET)",
                "No cross-input PQ signature amortization (1,024 SLH-DSA inputs exceed 4M WU block!)",
            ],
        },
        {
            "tier": "T3_P2MR_Plus_Introspection",
            "name": "T2 + Direct Field & Tree Introspection (TXGET, GETP2MRPATH, TAPBRANCH / OP_VAULT / CCV)",
            "activation_status": "DRAFT_PROPOSAL_UNACTIVATED",
            "new_consensus_loc_est": 800,
            "dos_ceiling": "Per-level TapBranch work pricing required (BIP 345 flat 60-sigop gap noted)",
            "key_capabilities": [
                "Cuts vault trigger+withdraw witness from 1,104 B -> 502 B (55% savings)",
                "Eliminates 111 B input-opening witness boilerplate on every covenant spend",
                "Clean multi-input conservation without manual sha_prevouts/sha_amounts reconstruction",
            ],
            "blocking_obstructions": [
                "Still cannot express compact stateless PQ signatures (SLH-DSA/SHRINCS) without loops/CHAIN/PATH",
                "Still cannot run native M31/KoalaBear Sumcheck/FRI/WHIR without MUL + REPEAT",
            ],
        },
        {
            "tier": "T4_P2MR_Plus_Delegation",
            "name": "T2/T3 + Scoped Authorization Delegation (V_DELEGATION)",
            "activation_status": "DRAFT_PROPOSAL_UNACTIVATED",
            "new_consensus_loc_est": 900,
            "dos_ceiling": "O((N + M + D) log(D + 2)) backward scan; 37 B (depth 1) or 69 B (depth 2 blinded) per delegate",
            "key_capabilities": [
                "40.05x SLH-DSA witness amortization at N=1,024 inputs (52.34 vB/in vs 2,096.6 vB/in!)",
                "40x faster emergency PQ migration (53 blocks vs 2,117 blocks per 1M UTXOs!)",
                "Unlocks 100-contract SatsHedgeZero portfolio batching at 135.3 vB/contract",
            ],
            "blocking_obstructions": [
                "Requires a PQ signature leaf (or full RegScript) on input 0 to originate PQ authorization",
            ],
        },
        {
            "tier": "T5_Full_P2MR_RegScript_Delegation",
            "name": "Full P2MR + RegScript (0xe8) + Scoped Delegation (0xea)",
            "activation_status": "DRAFT_PROPOSAL_UNACTIVATED",
            "new_consensus_loc_est": sum(c_loc.values()) + deleg_loc,
            "dos_ceiling": "13,632,876 work units/block (571 + W per input); 531.9 KB max VM workspace (37.7 KB hash-backed); max 4 nested REPEAT (<=255 B body), max 32 IF",
            "key_capabilities": [
                "199 B stateless NIST FIPS 205 SLH-DSA-128s, 224 B SHRINCS, 93 B WOTS-26, 144 B Hybrid AND(ECC, WOTS)",
                "Native M31/KoalaBear/Goldilocks MUL + SHA-256 PATH -> Sumcheck (504 vB), FRI (3,013 vB), WHIR (1,761 vB), Ligerito (2,498 vB) directly in 1 Bitcoin tx!",
                "Keyless BitVM (354 vB happy / 896 vB full native-MUL dispute, ZERO setup keys)",
                "SatsHedgeZero zero-CET PQ-DLC (329–462 vB) + on-chain PQ oracle equivocation slash (286 vB)",
                "Lightninger O(1)-watchtower symmetric PQ channels (319 vB) + 1,024-input delegated batching (52.34 vB/in)",
                "TradeLayer atomic DEX (292 vB) + recursive state-root rollover (305 vB)",
            ],
            "blocking_obstructions": [
                "Poseidon2-based ZK verifiers remain INFEASIBLE (3,925x worse than SHA-256 -> >14M work)",
                "REPEAT body length capped at 255 bytes (forces compact witness-quotient idioms or unrolling)",
                "Full C-level MUL / explicit-curve timing calibration & Bitcoin Core full-block benchmark remain open",
            ],
        },
    ]

    # Exact minimal coherent consensus surface per Bitcoin DeFi application
    app_matrix = [
        {
            "application": "PQ Cold Custody (Stateless SLH-DSA / SHRINCS)",
            "minimal_tier": "T5 (or T1 + dedicated PQ sig opcode)",
            "t0_stock": "UNVERIFIED PQSB (1,061–1,180 vB, 1-time, <=80b HASH160)",
            "t2_minimal": "Not compact without loops/CHAIN/PATH",
            "t5_regscript": "2,117 vB (SLH-DSA stateless) / 326 vB (SHRINCS stateful) / 240 vB (WOTS 1-time)",
            "key_gain": "Eliminates ECC key-path & HASH160 80b cap; 199 B programmable verifier",
        },
        {
            "application": "Generalized Keyless Vaults & Covenants (REGVM-01/02)",
            "minimal_tier": "T2 (P2MR + SIGHASH/TXHASH + OP_CAT + SHA256); T3 saves ~55% witness",
            "t0_stock": "IMPOSSIBLE keylessly (JB-KLVM-02 OutputBlind / SSI)",
            "t2_minimal": "219–453 vB via SIGHASH DEFAULT reconstruction (371 vB recursive rollover)",
            "t5_regscript": "Same 219–453 vB natively today + PATH Merkle transition tables + bounded fees",
            "key_gain": "Zero ECC keys, zero presigned tx graphs, dynamic multi-recipient & rollover",
        },
        {
            "application": "Keyless BitVM Optimistic Dispute Bridge (REGVM-05)",
            "minimal_tier": "T2 for covenant hops + T5 (MUL + PATH) for compact native fraud proofs",
            "t0_stock": "BitVM3 ECC (494 vB, CRQC-broken) or EspressoVM (4,287 vB, UNVERIFIED, linearizable server)",
            "t2_minimal": "Covenant hops keyless, but fraud disprove needs large tapscript or BitVM3 garbled leaf",
            "t5_regscript": "354 vB happy / 896 vB full 4-hop native-MUL dispute (ZERO setup keys, front-run-proof!)",
            "key_gain": "12.1x smaller than EspressoVM; permissionless & front-run-proof disprove",
        },
        {
            "application": "Native PQ ZK Proof Verification (WHIR/FRI/Ligerito, REGVM-04)",
            "minimal_tier": "T5 (RegScript MUL + REPEAT + PATH + SHA-256) — requires SHA-256 PCS (NOT Poseidon2!)",
            "t0_stock": "Direct Tapscript WHIR = 735 MB / 3.215M vB; BitVM3 = 49.7M–20.19B garbled gates (0.76–320 GB)",
            "t2_minimal": "Infeasible without loops + 64x64 MUL",
            "t5_regscript": "504 vB (20-rd Sumcheck), 1,761 vB (WHIR), 2,498 vB (Ligerito), 3,013 vB (FRI Q=32) — 0 B annex!",
            "key_gain": ">1,800x smaller than Tapscript WHIR; zero garbled circuits, zero challenge period",
        },
        {
            "application": "SatsHedgeZero PQ-DLCs & Portfolio Settlement (REGVM-06)",
            "minimal_tier": "T2+T5 (direct arithmetic zero-CET needs MUL; threshold quorum + equivocation slash uses PATH)",
            "t0_stock": "ECC DLC: 19,105 CETs/contract (124 MB/100); PQ-DLC-02: 1,492 vB, trusted custody, no refund",
            "t2_minimal": "CTV still needs 1,022+ pre-committed templates per contract",
            "t5_regscript": "329 vB (direct zero-CET) / 462 vB (2-of-3 threshold) / 135.3 vB/contract batched + 286 vB equivocation slash",
            "key_gain": "Eliminates 1.91M CETs per 100 contracts; unlocks trustless PQ refund & on-chain equivocation slash",
        },
        {
            "application": "Lightninger PQ Payment Channels & 1,024-Input Batching (REGVM-07)",
            "minimal_tier": "T4 + T5 (Scoped Delegation mandatory for >64-input stateless PQ batching!)",
            "t0_stock": "ECC channels broken under CRQC; 1,024 SLH-DSA inputs without delegation = 8.59M WU (>2.1x block limit!)",
            "t2_minimal": "Symmetric state updates work, but unamortized PQ signatures hit block weight wall",
            "t5_regscript": "319 vB symmetric update (O(1) watchtower), 52.34 vB/in at N=1,024 inputs (40.05x savings!)",
            "key_gain": "Makes 1,024-input stateless PQ clearing & emergency migration fit in 1 standard tx!",
        },
        {
            "application": "TradeLayer Atomic Spot DEX & State-Root Rollover (REGVM-08)",
            "minimal_tier": "T5 (MUL needed for exact cross-product `buy_offer*sell_offer >= sell_want*buy_want`)",
            "t0_stock": "Off-chain indexer / unverified OP_RETURN checkpoints only",
            "t2_minimal": "Cannot verify exact integer cross-product or ceiling maker price on chain without MUL",
            "t5_regscript": "292 vB atomic spot exchange + 305 vB recursive state-root rollover + 271 B solvency fraud leaf",
            "key_gain": "100% consensus-enforced dual-asset conservation & zero-residual solvency",
        },
    ]

    upstream_proposals = [
        {
            "priority": 1,
            "target": "BIP 360 + PR 2388 (P2MR + Depth-0 Execution)",
            "summary": "Prerequisite foundation eliminating Taproot internal key-path quantum exposure.",
            "activation_assumption": "Draft BIP; unactivated.",
        },
        {
            "priority": 2,
            "target": "RegScript (0xe8) — Core ISA Calibration & 2-Byte REPEAT Body Length Study",
            "summary": (
                "REGVM-04 empirical finding: 1-byte REPEAT body length (max 255 B) is tight for "
                "Sumcheck/FRI inner loops (295 B naive -> 195 B after JOIN b0 optimization). "
                "Recommend benchmarking native C MUL (2 units) and evaluating CompactSize REPEAT "
                "body length before leaf 0xe8 freeze."
            ),
            "activation_assumption": "Draft proposal; pre-freeze technical feedback only.",
        },
        {
            "priority": 3,
            "target": "Scoped Authorization Delegation (V_DELEGATION, 0xea)",
            "summary": (
                "REGVM-07/09 demonstrate 40.05x witness reduction at N=1,024 SLH-DSA inputs and "
                "40x faster emergency PQ UTXO migration (53 vs 2,117 blocks per 1M UTXOs) with "
                "only 65 LOC reference logic and O((N+M+D) log(D+2)) scan complexity. Recommend "
                "co-shipping or prioritizing right after RegScript for PQ fee-market viability."
            ),
            "activation_assumption": "Draft proposal; unactivated.",
        },
        {
            "priority": 4,
            "target": "Direct Introspection Follow-On (TXGET / SIGHASH CTV / TAPBRANCH)",
            "summary": (
                "Eliminates the 111-byte input-opening witness overhead on every keyless covenant "
                "and cuts recursive rollover programs from ~640 B down to ~300 B without expanding "
                "trust boundaries."
            ),
            "activation_assumption": "Future optional soft-fork extension after base RegScript.",
        },
        {
            "priority": 5,
            "target": "SHA-256-First PQ Proof Systems (STARK/WHIR/Ligerito Prover Ecosystem)",
            "summary": (
                "REGVM-04 proves a 3,925x work cliff between Poseidon2 and native SHA-256 PATH "
                "inside RegScript. Ecosystem provers (SatsHedgeZero, zk-rusto-no-bitcoino, Stwo, "
                "Spartan-WHIR) should offer SHA-256 Merkle/Fiat-Shamir profiles alongside Poseidon2 "
                "to unlock single-transaction native L1 verification and avoid algebraic-hash risk."
            ),
            "activation_assumption": "Zero consensus change required beyond RegScript; off-chain prover engineering.",
        },
    ]

    result = {
        "schema": "regvm-10-receipt-v1",
        "implementation_complexity": {
            "regscript_c11_files_loc": c_loc,
            "regscript_c11_total_loc": sum(c_loc.values()),
            "delegation_reference_py_loc": deleg_loc,
            "vm_max_workspace_bytes_inmem": 531_880,
            "vm_max_workspace_bytes_hashbacked": 37_656,
            "block_max_work_units": 13_632_876,
            "repeat_body_max_bytes_empirical": 255,
        },
        "consensus_tiers": tiers,
        "application_capability_matrix": app_matrix,
        "upstream_technical_contributions": upstream_proposals,
        "suite_totals_snapshot": {
            "regvm01_cases": r01["totals"]["vm_cases"],
            "regvm02_cases": r02["totals"]["cases"],
            "regvm03_schemes": r03["summary"]["schemes_evaluated"],
            "regvm04_kernels": r04["totals"]["kernels_executed"],
            "regvm05_cases": r05["totals"]["cases"],
            "regvm06_cases": r06["totals"]["cases"],
            "regvm07_cases": r07["totals"]["channel_cases"],
            "regvm07_delegation_sizes": r07["totals"]["delegation_sizes_verified"],
            "regvm08_cases": r08["totals"]["cases"],
            "regvm09_matrix_cells": len(r09["matrix"]),
            "regvm09_live_cases": len(r09["live_emergency_migration_cases"]),
        },
    }
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    res = build_frontier(args.upstream.resolve())
    if args.write:
        (HERE / "receipt.json").write_text(canonical_json(res), encoding="utf-8", newline="\n")
    print(canonical_json({
        "implementation_complexity": res["implementation_complexity"],
        "suite_totals_snapshot": res["suite_totals_snapshot"],
        "tiers": [t["tier"] for t in res["consensus_tiers"]],
        "apps_mapped": len(res["application_capability_matrix"]),
        "proposals": len(res["upstream_technical_contributions"]),
    }), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
