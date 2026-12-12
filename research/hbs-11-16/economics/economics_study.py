#!/usr/bin/env python3
"""HBS-15: Measured Lease & Proof Economics for EspressoVM + Compact Post-Quantum Bitcoin Authorization.

Strictly separates:
  1. MEASURED service, proof, garbled-verifier, and settlement figures imported directly from
     HBS-13, HBS-14, HBS-16, and parent HBS-05-10 receipts.
  2. MODELED matched-workload simulations (10,000 wallets across realistic spend/churn/outage
     regimes) and hypothetical in-circuit recursive compression comparators.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import random
import statistics
import sys

HERE = Path(__file__).resolve().parent
HBS_ROOT = HERE.parent
REPO = HBS_ROOT.parent.parent

RECEIPT_HBS13 = HBS_ROOT / "service/hbs13-service-receipt.json"
RECEIPT_HBS14_V1 = HBS_ROOT / "whir_auth/receipts/hbs14-v1-receipt.json"
RECEIPT_HBS14_V2 = HBS_ROOT / "whir_auth/receipts/hbs14-v2-scaling-receipt.json"
RECEIPT_HBS14_SPLIT = HBS_ROOT / "whir_auth/receipts/split-verifier-receipt.json"
RECEIPT_HBS14_GARBLE = HBS_ROOT / "whir_auth/receipts/hbs14-garbled-verifier-receipt.json"
RECEIPT_HBS14_GPU = HBS_ROOT / "whir_auth/receipts/hbs14-gpu-cuda-receipt.json"
RECEIPT_HBS16 = HBS_ROOT / "settlement/hbs16-settlement-receipt.json"
RECEIPT_HBS0510_BATCHES = REPO / "research/hbs-05-10/results/batches.json"

MLDSA_SIG_BYTES = 2420
MLDSA_PK_BYTES = 1312
STATELESS_SHRINCS_FALLBACK_BYTES = 5777
STATELESS_SLH_DSA_128S_BYTES = 7856

PROFILES = {
    "direct_20_402B": {
        "name": "Direct 20-chain (practical wallet priority)",
        "chains": 20,
        "wire_bytes_16leaves": 402,
        "wire_bytes_128leaves": 450,
        "restricted_secret_bytes_per_leaf": 16 * (1 + 20),  # 336 B
        "sign_links": 1063,
        "verify_links": 1200,
    },
    "direct_16_338B": {
        "name": "Direct 16-chain (compactness priority)",
        "chains": 16,
        "wire_bytes_16leaves": 338,
        "wire_bytes_128leaves": 386,
        "restricted_secret_bytes_per_leaf": 16 * (1 + 16),  # 272 B
        "sign_links": 3152,
        "verify_links": 3200,
    },
    "threshold_20_404B": {
        "name": "Threshold 20-chain (grinding comparator)",
        "chains": 20,
        "wire_bytes_16leaves": 404,
        "wire_bytes_128leaves": 452,
        "restricted_secret_bytes_per_leaf": 16 * (1 + 20),
        "sign_links": 985,
        "verify_links": 835,
    },
    "compact_13_293B": {
        "name": "Compact 13-chain 10-bit padded (experimental extreme, ~116.6b cardinality)",
        "chains": 13,
        "wire_bytes_16leaves": 293,
        "wire_bytes_128leaves": 341,
        "restricted_secret_bytes_per_leaf": 16 * (1 + 13),
        "sign_links": 6650,
        "verify_links": 6651,
    },
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(math.ceil(q * len(sorted_vals))) - 1))
    return sorted_vals[idx]


def load_inputs() -> dict:
    inputs = {
        "hbs13": json.loads(RECEIPT_HBS13.read_text(encoding="utf-8")),
        "hbs14_v1": json.loads(RECEIPT_HBS14_V1.read_text(encoding="utf-8")),
        "hbs14_v2": json.loads(RECEIPT_HBS14_V2.read_text(encoding="utf-8")),
        "hbs14_split": json.loads(RECEIPT_HBS14_SPLIT.read_text(encoding="utf-8")),
        "hbs14_garble": json.loads(RECEIPT_HBS14_GARBLE.read_text(encoding="utf-8")),
        "hbs14_gpu": json.loads(RECEIPT_HBS14_GPU.read_text(encoding="utf-8")),
        "hbs16": json.loads(RECEIPT_HBS16.read_text(encoding="utf-8")),
        "hbs0510_batches": json.loads(RECEIPT_HBS0510_BATCHES.read_text(encoding="utf-8")),
    }
    return inputs


def extract_measured_service_costs(hbs13: dict) -> dict:
    """Derive exact per-operation measured service costs from HBS-13 live PBFT receipt."""
    by_cfg = {}
    commits = hbs13["commit_metrics"]
    sqlite_fp = hbs13["sqlite_storage_footprint"]
    for cfg_name, n, q, f, avg_db_key in [
        ("N4_Q3_f1", 4, 3, 1, "N4_Q3_f1_avg_db_bytes"),
        ("N7_Q5_f2", 7, 5, 2, "N7_Q5_f2_avg_db_bytes"),
        ("N10_Q7_f3", 10, 7, 3, "N10_Q7_f3_avg_db_bytes"),
    ]:
        rows = [c for c in commits if c["n"] == n]
        non_ho = [c for c in rows if c["op"] not in ("install_epoch", "freeze_epoch")]
        lease_rows = [c for c in rows if c["op"] == "lease_range"]
        res_rows = [c for c in rows if c["op"] == "reserve_leaf"]
        com_rows = [c for c in rows if c["op"] == "complete_leaf"]
        # Measured steady-state PBFT commit latency (excluding large handover installation)
        steady_ms = statistics.mean(r["commit_wall_ms"] for r in non_ho)
        lease_ms = statistics.mean(r["commit_wall_ms"] for r in lease_rows) if lease_rows else steady_ms
        reserve_ms = statistics.mean(r["commit_wall_ms"] for r in res_rows) if res_rows else steady_ms
        complete_ms = statistics.mean(r["commit_wall_ms"] for r in com_rows) if com_rows else steady_ms
        # Exact wire bytes per PBFT consensus round (PrepareCert + CommitCert + command)
        cmd_reserve = statistics.mean(r["cmd_bytes"] for r in res_rows) if res_rows else 5104.0
        cmd_lease = statistics.mean(r["cmd_bytes"] for r in lease_rows) if lease_rows else 10410.0
        quorum_sig_bytes = q * MLDSA_SIG_BYTES
        # 2 consensus signature quorums (PREPARE + COMMIT) transmitted over wire in 3-phase PBFT
        pbft_votes_wire_bytes = 2 * quorum_sig_bytes
        # Measured SQLite write footprint per committed op per replica
        avg_db_bytes = sqlite_fp[avg_db_key]
        sqlite_bytes_per_commit_per_replica = avg_db_bytes / max(1, len(rows))
        by_cfg[cfg_name] = {
            "n": n,
            "q": q,
            "f": f,
            "measured_steady_commit_ms": round(steady_ms, 3),
            "measured_lease_commit_ms": round(lease_ms, 3),
            "measured_reserve_commit_ms": round(reserve_ms, 3),
            "measured_complete_commit_ms": round(complete_ms, 3),
            "measured_cert_verify_ms": hbs13["measured_service_costs_by_config"][cfg_name]["mean_cert_verify_ms"],
            "quorum_commit_sig_bytes": quorum_sig_bytes,
            "pbft_prepare_plus_commit_sig_bytes": pbft_votes_wire_bytes,
            "measured_reserve_cmd_bytes": round(cmd_reserve, 1),
            "measured_lease_cmd_bytes": round(cmd_lease, 1),
            "measured_sqlite_bytes_per_commit_per_replica": round(sqlite_bytes_per_commit_per_replica, 1),
            "measured_cluster_sqlite_bytes_per_commit": round(sqlite_bytes_per_commit_per_replica * n, 1),
        }
    return by_cfg


def simulate_matched_workloads(measured_svc: dict, hbs16: dict) -> dict:
    """Matched 10,000-wallet Monte Carlo workload comparing per-sig vs 16-, 64-, and 256-leaf leases.

    Explicitly labeled MODELED_WORKLOAD_PARAMETERIZED_BY_MEASURED_HBS13_AND_HBS16_COSTS.
    """
    # Measured local direct signing time from HBS-16 (host_hbs_sign_verify_ms includes sign+verify; split ~60% sign)
    spends_map = {s["label"]: s for s in hbs16["isolated_core31_spends"]}
    local_sign_ms = {
        "direct_20_402B": round(spends_map["host_gated_p2wpkh_direct_402B"]["host_hbs_sign_verify_ms"] * 0.6, 3),
        "direct_16_338B": round(spends_map["host_gated_p2wpkh_direct_338B"]["host_hbs_sign_verify_ms"] * 0.6, 3),
    }

    # Three realistic 10,000-wallet lifetime spend distributions + device loss / outage rates
    # Seeded deterministically for exact reproducibility.
    rng = random.Random(20261212)
    n_wallets = 10_000
    # Heavy-tailed wallet lifetime spend count (mixture: 50% light retail [1..16], 35% regular [10..64], 15% power [50..220])
    wallet_spends = []
    for _ in range(n_wallets):
        u = rng.random()
        if u < 0.50:
            s = rng.randint(1, 16)
        elif u < 0.85:
            s = rng.randint(12, 64)
        else:
            s = rng.randint(50, 220)
        wallet_spends.append(s)

    # Outage probability on any given spend attempt (committee momentarily unreachable: 2.0%)
    p_committee_outage = 0.02
    # Annualized / lifetime device loss or compromise probability triggering lease revocation & abandonment
    churn_rates = [0.0, 0.02, 0.05, 0.10]
    key_capacity_leaves = 256  # depth-8 balanced tree (256 stateful leaves before stateless fallback)

    results = {
        "methodology": "MODELED_10000_WALLET_MONTE_CARLO_PARAMETERIZED_BY_LIVE_HBS13_HBS16_MEASUREMENTS",
        "rng_seed": 20261212,
        "wallets_simulated": n_wallets,
        "total_attempted_spends": sum(wallet_spends),
        "mean_spends_per_wallet": round(statistics.mean(wallet_spends), 2),
        "p50_spends_per_wallet": int(quantile(sorted(wallet_spends), 0.50)),
        "p95_spends_per_wallet": int(quantile(sorted(wallet_spends), 0.95)),
        "committee_transient_outage_rate": p_committee_outage,
        "key_stateful_capacity_leaves": key_capacity_leaves,
        "local_direct_sign_ms_from_hbs16": local_sign_ms,
        "scenarios": [],
    }

    for cfg_name in ("N4_Q3_f1", "N7_Q5_f2", "N10_Q7_f3"):
        svc = measured_svc[cfg_name]
        for profile_key in ("direct_20_402B", "direct_16_338B"):
            prof = PROFILES[profile_key]
            sign_ms = local_sign_ms[profile_key]
            # Per-leaf restricted provisioning bytes (starts + leaf_prf + depth-8 auth path 8*16=128B)
            prov_bytes_per_leaf = prof["restricted_secret_bytes_per_leaf"] + 8 * 16
            # On-chain / signature size at depth 8 (256 leaves): 18 + 16*(chains + 8)
            sig_wire_d8 = 18 + 16 * (prof["chains"] + 8)

            for p_loss in churn_rates:
                for lease_size in (1, 16, 64, 256):
                    mode_label = "per_sig_coordination" if lease_size == 1 else f"irreversible_lease_{lease_size}"
                    # Deterministic cross-process SHA-256-seeded sub-RNG (independent of PYTHONHASHSEED)
                    sub_seed = int.from_bytes(
                        hashlib.sha256(
                            f"20261212|{cfg_name}|{profile_key}|{p_loss}|{lease_size}".encode("utf-8")
                        ).digest()[:8],
                        "big",
                    )
                    sub_rng = random.Random(sub_seed)

                    latencies_ms: list[float] = []
                    total_pbft_commits = 0
                    total_service_wire_bytes = 0
                    total_provision_bytes = 0
                    total_cluster_sqlite_bytes = 0
                    total_leaves_allocated = 0
                    total_leaves_used_stateful = 0
                    total_leaves_stranded_churn = 0
                    total_leaves_stranded_unused_eol = 0
                    total_stateless_fallbacks_outage = 0
                    total_stateless_fallbacks_capacity = 0
                    total_sig_wire_bytes = 0

                    for n_spends in wallet_spends:
                        next_alloc_leaf = 0
                        lease_rem = 0
                        # Simulate device-loss event(s) distributed across wallet lifetime
                        # (at most 1 device loss event with probability p_loss at random spend index)
                        loss_at_spend = sub_rng.randint(1, n_spends) if sub_rng.random() < p_loss else -1

                        for sp_idx in range(1, n_spends + 1):
                            # Check device loss BEFORE this spend (strands any remaining leased leaves + revokes!)
                            if sp_idx == loss_at_spend and lease_rem > 0:
                                total_leaves_stranded_churn += lease_rem
                                lease_rem = 0
                                # Revoke abandoned grant on PBFT committee
                                total_pbft_commits += 1
                                total_service_wire_bytes += int(svc["pbft_prepare_plus_commit_sig_bytes"] + 4943)
                                total_cluster_sqlite_bytes += svc["measured_cluster_sqlite_bytes_per_commit"]

                            outage = sub_rng.random() < p_committee_outage

                            if lease_size == 1:
                                # Per-signature coordination: MUST contact PBFT committee on EVERY spend!
                                if outage:
                                    # Committee unavailable -> must use stateless fallback (or fail availability)!
                                    total_stateless_fallbacks_outage += 1
                                    total_sig_wire_bytes += STATELESS_SHRINCS_FALLBACK_BYTES
                                    latencies_ms.append(sign_ms + 18.0)  # stateless FORS+HT sign
                                    continue
                                if next_alloc_leaf >= key_capacity_leaves:
                                    total_stateless_fallbacks_capacity += 1
                                    total_sig_wire_bytes += STATELESS_SHRINCS_FALLBACK_BYTES
                                    latencies_ms.append(sign_ms + 18.0)
                                    continue
                                # Reserve + Complete PBFT commit (1 reserve on critical path before signing)
                                next_alloc_leaf += 1
                                total_leaves_allocated += 1
                                total_leaves_used_stateful += 1
                                total_pbft_commits += 2  # reserve + complete
                                total_service_wire_bytes += int(
                                    2 * svc["pbft_prepare_plus_commit_sig_bytes"]
                                    + svc["measured_reserve_cmd_bytes"]
                                    + 5261
                                )
                                total_provision_bytes += prov_bytes_per_leaf
                                total_cluster_sqlite_bytes += 2 * svc["measured_cluster_sqlite_bytes_per_commit"]
                                total_sig_wire_bytes += sig_wire_d8
                                # Critical-path latency: reserve PBFT commit + local sign (+ small jitter +/-15%)
                                jitter = 0.85 + 0.30 * sub_rng.random()
                                latencies_ms.append(svc["measured_reserve_commit_ms"] * jitter + sign_ms)
                            else:
                                # Irreversible L-leaf lease!
                                if lease_rem > 0:
                                    # LOCAL OFFLINE SIGNING — ZERO COMMITTEE RTT EVEN DURING OUTAGE!
                                    lease_rem -= 1
                                    total_leaves_used_stateful += 1
                                    total_sig_wire_bytes += sig_wire_d8
                                    latencies_ms.append(sign_ms * (0.95 + 0.10 * sub_rng.random()))
                                else:
                                    # Need to allocate a fresh irreversible lease of size min(lease_size, remaining_cap)
                                    avail = key_capacity_leaves - next_alloc_leaf
                                    if avail <= 0:
                                        total_stateless_fallbacks_capacity += 1
                                        total_sig_wire_bytes += STATELESS_SHRINCS_FALLBACK_BYTES
                                        latencies_ms.append(sign_ms + 18.0)
                                        continue
                                    if outage:
                                        total_stateless_fallbacks_outage += 1
                                        total_sig_wire_bytes += STATELESS_SHRINCS_FALLBACK_BYTES
                                        latencies_ms.append(sign_ms + 18.0)
                                        continue
                                    grant_len = min(lease_size, avail)
                                    next_alloc_leaf += grant_len
                                    total_leaves_allocated += grant_len
                                    total_pbft_commits += 1
                                    total_service_wire_bytes += int(
                                        svc["pbft_prepare_plus_commit_sig_bytes"] + svc["measured_lease_cmd_bytes"]
                                    )
                                    total_provision_bytes += grant_len * prov_bytes_per_leaf
                                    total_cluster_sqlite_bytes += svc["measured_cluster_sqlite_bytes_per_commit"]
                                    # Consume first leaf of new lease immediately
                                    lease_rem = grant_len - 1
                                    total_leaves_used_stateful += 1
                                    total_sig_wire_bytes += sig_wire_d8
                                    jitter = 0.85 + 0.30 * sub_rng.random()
                                    latencies_ms.append(svc["measured_lease_commit_ms"] * jitter + sign_ms)

                        # End-of-life unspent leaves inside an active lease are stranded if key retires
                        total_leaves_stranded_unused_eol += lease_rem

                    latencies_ms.sort()
                    total_spends = sum(wallet_spends)
                    total_fallbacks = total_stateless_fallbacks_outage + total_stateless_fallbacks_capacity
                    total_stranded = total_leaves_stranded_churn + total_leaves_stranded_unused_eol
                    # Device memory required to store active restricted lease material
                    signer_memory_bytes = lease_size * prov_bytes_per_leaf
                    # Recovery availability: fraction of spends that succeed WITHOUT falling back to stateless due to committee outage
                    recovery_avail_pct = 100.0 * (1.0 - total_stateless_fallbacks_outage / total_spends)

                    results["scenarios"].append({
                        "committee": cfg_name,
                        "profile": profile_key,
                        "device_loss_rate": p_loss,
                        "lease_size": lease_size,
                        "mode": mode_label,
                        "latency_p50_ms": round(quantile(latencies_ms, 0.50), 2),
                        "latency_p95_ms": round(quantile(latencies_ms, 0.95), 2),
                        "latency_p99_ms": round(quantile(latencies_ms, 0.99), 2),
                        "mean_latency_ms": round(statistics.mean(latencies_ms), 2),
                        "pbft_commits_per_100_spends": round(100.0 * total_pbft_commits / total_spends, 2),
                        "service_bandwidth_bytes_per_spend": round(total_service_wire_bytes / total_spends, 1),
                        "provision_bandwidth_bytes_per_spend": round(total_provision_bytes / total_spends, 1),
                        "cluster_sqlite_write_bytes_per_spend": round(total_cluster_sqlite_bytes / total_spends, 1),
                        "signer_active_lease_memory_bytes": signer_memory_bytes,
                        "recovery_availability_under_2pct_outage_pct": round(recovery_avail_pct, 4),
                        "stranded_leaves_churn_pct_of_allocated": round(
                            100.0 * total_leaves_stranded_churn / max(1, total_leaves_allocated), 2
                        ),
                        "stranded_leaves_total_pct_of_allocated": round(
                            100.0 * total_stranded / max(1, total_leaves_allocated), 2
                        ),
                        "stateless_fallback_total_pct": round(100.0 * total_fallbacks / total_spends, 4),
                        "stateless_fallback_outage_pct": round(
                            100.0 * total_stateless_fallbacks_outage / total_spends, 4
                        ),
                        "stateless_fallback_capacity_pct": round(
                            100.0 * total_stateless_fallbacks_capacity / total_spends, 4
                        ),
                        "effective_mean_sig_wire_bytes": round(total_sig_wire_bytes / total_spends, 2),
                    })

    return results


def extend_batch_and_proof_economics(inputs: dict) -> dict:
    """Extend the HBS-05-10 397.18 B/item batch result to real HBS-14 proof-backed workloads & multi-wallet amortization."""
    batches_0510 = {row["n"]: row for row in inputs["hbs0510_batches"]}
    # Verify exact historical baseline reproduction at B=256 (ML-DSA-44, N=4/Q=3)
    b256_hist = batches_0510[256]["arms"]["ML-DSA-44"]
    assert abs(b256_hist["per_item"] - 397.17578125) < 1e-6, f"unexpected baseline {b256_hist['per_item']}"

    v2 = inputs["hbs14_v2"]
    direct_by_b = {r["batch_size"]: r for r in v2["direct_monolithic_rows"]}
    tree100_by_b = {r["batch_size"]: r for r in v2["binary_tree_rows"] if r["security_bits"] == 100}
    tree116_by_b = {r["batch_size"]: r for r in v2["binary_tree_rows"] if r["security_bits"] == 116}
    garble_map = {f["name"]: f for f in inputs["hbs14_garble"]["fixtures"]}

    # Measure exact header / DA / path components from HBS-05-10 (ML-DSA-44, N=4/Q=3) and scale for N=7/Q=5, N=10/Q=7
    # In HBS-05-10 batch.py:
    #   header(N=4/Q=3) = 4 + len(msg) + owner_sig(2420) + device_sig(2420) + Q*2420
    #   For N=7/Q=5: +2*2420 = +4840 B; for N=10/Q=7: +4*2420 = +9680 B.
    batch_rows = []
    for b in (1, 16, 32, 64, 256, 1024, 8192):
        hrow = batches_0510[b]["arms"]["ML-DSA-44"]
        header_q3 = hrow["header"]
        header_q5 = header_q3 + 2 * MLDSA_SIG_BYTES
        header_q7 = header_q3 + 4 * MLDSA_SIG_BYTES
        da = hrow["da"]
        path = hrow["path"]
        hist_per_item_q3 = hrow["per_item"]  # (header + da)/b + path
        hist_full_all_paths_q3 = hrow["full_all_paths"]
        hist_standalone_first_q3 = hrow["standalone_first"]
        first_rec_bytes = 4 + int(round(da / b))  # framed single record

        row: dict = {
            "batch_size_B": b,
            "data_source": "MEASURED_HBS0510_AND_HBS14",
            "committee_only_baseline_N4_Q3": {
                "header_bytes": header_q3,
                "da_bytes": da,
                "merkle_path_bytes": path,
                "per_item_bytes": round(hist_per_item_q3, 4),
                "standalone_first_bytes": hist_standalone_first_q3,
                "full_all_paths_bytes": hist_full_all_paths_q3,
            },
            "committee_only_per_item_N7_Q5": round((header_q5 + da) / b + path, 4),
            "committee_only_per_item_N10_Q7": round((header_q7 + da) / b + path, 4),
        }

        if b in direct_by_b:
            dr = direct_by_b[b]
            m100 = dr["proof_100b_direct"]
            m116 = dr["proof_116b_direct"]
            p100 = m100["proof_bytes_bincode"]
            p116 = m116["proof_bytes_bincode"]
            row["direct_spartan_whir_measured"] = {
                "num_cons": dr["stats"]["constraints"],
                "proof_100b_bytes": p100,
                "proof_116b_bytes": p116,
                "prove_100b_ms": m100["prove_ms"],
                "verify_100b_ms": m100["verify_ms"],
                "prove_116b_ms": m116["prove_ms"],
                "verify_116b_ms": m116["verify_ms"],
                "peak_rss_mib": max(m100["peak_rss_mib"], m116["peak_rss_mib"]),
                # Exact four accounting views (N=4/Q=3 ML-DSA-44 + real WHIR proof)
                "shared_header_plus_proof_100b_per_item": round((header_q3 + p100) / b, 2),
                "shared_header_plus_proof_116b_per_item": round((header_q3 + p116) / b, 2),
                "amortized_full_da_plus_path_100b_per_item": round((header_q3 + p100 + da) / b + path, 2),
                "amortized_full_da_plus_path_116b_per_item": round((header_q3 + p116 + da) / b + path, 2),
                "amortized_full_da_plus_path_116b_N10_Q7_per_item": round((header_q7 + p116 + da) / b + path, 2),
                "standalone_single_recipient_100b_bytes": header_q3 + p100 + first_rec_bytes + path,
                "standalone_single_recipient_116b_bytes": header_q3 + p116 + first_rec_bytes + path,
                "full_publication_all_paths_100b_bytes": header_q3 + p100 + da + b * path,
                "full_publication_all_paths_116b_bytes": header_q3 + p116 + da + b * path,
            }

        if b in tree100_by_b:
            tr = tree100_by_b[b]
            tr116 = tree116_by_b[b]
            root_b = tr["root_proof_bytes_bincode"]
            tree_b = tr["total_tree_proof_bytes_bincode"]
            root_b_116 = tr116["root_proof_bytes_bincode"]
            tree_b_116 = tr116["total_tree_proof_bytes_bincode"]
            row["chunked_tree_spartan_whir_100b"] = {
                "leaf_chunks": tr["leaf_proofs_executed"],
                "fold_nodes": tr["fold_proofs_executed"],
                "total_wall_s": tr["total_wall_seconds"],
                "root_verify_ms": tr["root_native_verify_ms"],
                "root_proof_bytes_measured": root_b,
                "total_tree_proof_bytes_measured": tree_b,
                "root_proof_bytes_116b_measured": root_b_116,
                "total_tree_proof_bytes_116b_measured": tree_b_116,
                "in_circuit_recursive_verifier_arithmetized": False,
                # Honest non-recursive verification requires shipping & checking ALL tree proofs:
                "non_recursive_full_tree_per_item_bytes": round((header_q3 + tree_b + da) / b + path, 2),
                "non_recursive_full_tree_116b_per_item_bytes": round((header_q3 + tree_b_116 + da) / b + path, 2),
                # Explicitly MODELED conditional on future genuine in-circuit recursion compressing tree to 1 root proof:
                "MODELED_if_genuine_recursive_root_only_per_item_bytes": round((header_q3 + root_b + da) / b + path, 2),
                "MODELED_if_genuine_recursive_root_only_116b_per_item_bytes": round((header_q3 + root_b_116 + da) / b + path, 2),
                "MODELED_if_genuine_recursive_standalone_bytes": header_q3 + root_b + first_rec_bytes + path,
            }

        batch_rows.append(row)

    # Shared-proof amortization across W independent wallets (combining HBS-13 leases + HBS-14 real proofs + 402B/338B sigs!)
    # Compare per-spend total footprint against 7,856 B stateless SLH-DSA-128s and 5,777 B SHRINCS stateless fallback!
    # Also compute explicit multi-wallet shared-proof table where W independent wallets share ONE B=W proof batch
    # (1 grant/auth entry per wallet in the batch), and each wallet signs L in {1, 16, 64} Bitcoin transactions under that lease!
    shared_wallet_rows = []
    for w in (1, 16, 32, 64, 256, 1024, 8192):
        # Each independent wallet supplies its own owner/device auth (2,420 B ML-DSA-44) + 82 B record + Merkle path
        per_wallet_own_auth_da_path = MLDSA_SIG_BYTES + 82 + int(math.log2(max(2, w))) * 32
        quorum_cert_q3 = 3 * MLDSA_SIG_BYTES + 256  # shared committee quorum commit cert
        if w in direct_by_b:
            proof_100 = direct_by_b[w]["proof_100b_direct"]["proof_bytes_bincode"]
            proof_116 = direct_by_b[w]["proof_116b_direct"]["proof_bytes_bincode"]
            proof_kind = "MEASURED_DIRECT_SPARTAN_WHIR"
            proof_nonrec = proof_116
        else:
            # For W=1024, 8192: direct exceeds 8 GiB single-shot RAM -> report BOTH measured full-tree and modeled recursive root
            proof_100 = tree116_by_b[w]["total_tree_proof_bytes_bincode"]
            proof_116 = tree116_by_b[w]["root_proof_bytes_bincode"]  # modeled recursive root (116b)
            proof_kind = "MEASURED_FULL_TREE_116B_vs_MODELED_RECURSIVE_ROOT_116B"
            proof_nonrec = proof_100

        for lease_l in (1, 16, 64):
            # Amortized shared proof + shared quorum cert + wallet's own auth/DA/path, divided across lease_l Bitcoin spends!
            shared_per_wallet_100 = (quorum_cert_q3 + proof_100) / w + per_wallet_own_auth_da_path
            shared_per_wallet_116 = (quorum_cert_q3 + proof_116) / w + per_wallet_own_auth_da_path
            auth_overhead_per_sig_100 = shared_per_wallet_100 / lease_l
            auth_overhead_per_sig_116 = shared_per_wallet_116 / lease_l
            # Wire signature bytes for 16-leaf (402/338B) or 64-leaf (434/370B, depth 6)
            sig_402 = 402 if lease_l <= 16 else 18 + 16 * (20 + int(math.ceil(math.log2(lease_l))))
            sig_338 = 338 if lease_l <= 16 else 18 + 16 * (16 + int(math.ceil(math.log2(lease_l))))
            total_402_116 = sig_402 + auth_overhead_per_sig_116
            total_338_116 = sig_338 + auth_overhead_per_sig_116
            shared_wallet_rows.append({
                "independent_wallets_W": w,
                "lease_size_L": lease_l,
                "proof_accounting_kind": proof_kind,
                "shared_proof_bytes_per_wallet_colA": round(proof_100 / w, 2),
                "shared_proof_bytes_per_wallet_colB": round(proof_116 / w, 2),
                "amortized_auth_and_proof_per_spend_colA": round(auth_overhead_per_sig_100, 2),
                "amortized_auth_and_proof_per_spend_colB": round(auth_overhead_per_sig_116, 2),
                "total_end_to_end_bytes_per_spend_402B_profile_colB": round(total_402_116, 2),
                "total_end_to_end_bytes_per_spend_338B_profile_colB": round(total_338_116, 2),
                "savings_vs_7856B_slh_dsa_402B_x": round(STATELESS_SLH_DSA_128S_BYTES / total_402_116, 2),
                "savings_vs_7856B_slh_dsa_338B_x": round(STATELESS_SLH_DSA_128S_BYTES / total_338_116, 2),
            })

    # Garbled verifier & GPU primitive economics summary (MEASURED from HBS-14)
    garble_summary = {
        name: {
            "nonfree_gates": f["nonfree_gates"],
            "garbled_ciphertext_mib": round(f["garbled_ciphertext_bytes"] / (1024.0 * 1024.0), 2),
            "garble_eval_wall_ms": f["garble_eval_wall_ms"],
            "peak_rss_mib": f["peak_rss_mib"],
            "honest_accept": f["garble_eval_honest_accept"],
            "tampered_reject": f["garble_eval_tampered_reject"],
        }
        for name, f in garble_map.items()
    }

    return {
        "historical_baseline_reproduced": {
            "source": "research/hbs-05-10/results/batches.json",
            "batch_size": 256,
            "scheme": "ML-DSA-44 (N=4/Q=3, committee-only, NO ZK proof)",
            "per_item_bytes": round(b256_hist["per_item"], 2),
            "exact_per_item_bytes": b256_hist["per_item"],
        },
        "proof_backed_batch_scaling": batch_rows,
        "shared_proof_multi_wallet_amortization": shared_wallet_rows,
        "garbled_verifier_costs_measured": garble_summary,
        "gpu_whir_primitive_speedups_measured": {
            "device": inputs["hbs14_gpu"]["device_name"],
            "ntt_2_22_kernel_speedup_vs_cpu1t": inputs["hbs14_gpu"]["ntt_benchmarks"][-1]["kernel_speedup_vs_cpu1t"],
            "poseidon2_merkle_2_20_kernel_speedup_vs_cpu1t": inputs["hbs14_gpu"]["poseidon2_merkle_benchmarks"][-1]["kernel_speedup_vs_cpu1t"],
            "pow_22bit_mhash_per_s": inputs["hbs14_gpu"]["pow_grinding_benchmarks"][-1]["throughput_mhash_per_s"],
            "peak_vram_mib": inputs["hbs14_gpu"]["peak_device_vram_used_mib"],
        },
    }


def run_economics(out_path: Path) -> None:
    inputs = load_inputs()
    measured_svc = extract_measured_service_costs(inputs["hbs13"])
    workloads = simulate_matched_workloads(measured_svc, inputs["hbs16"])
    proof_econ = extend_batch_and_proof_economics(inputs)

    # Highlight key headline comparisons for executive synthesis
    sc = workloads["scenarios"]
    def find_sc(cfg: str, prof: str, loss: float, lease: int) -> dict:
        return next(s for s in sc if s["committee"] == cfg and s["profile"] == prof and s["device_loss_rate"] == loss and s["lease_size"] == lease)

    headline = {
        "n4_402B_5pct_churn": {
            "per_sig": find_sc("N4_Q3_f1", "direct_20_402B", 0.05, 1),
            "lease_16": find_sc("N4_Q3_f1", "direct_20_402B", 0.05, 16),
            "lease_64": find_sc("N4_Q3_f1", "direct_20_402B", 0.05, 64),
            "lease_256_stranded_control": find_sc("N4_Q3_f1", "direct_20_402B", 0.05, 256),
        },
        "n10_338B_5pct_churn": {
            "per_sig": find_sc("N10_Q7_f3", "direct_16_338B", 0.05, 1),
            "lease_16": find_sc("N10_Q7_f3", "direct_16_338B", 0.05, 16),
            "lease_64": find_sc("N10_Q7_f3", "direct_16_338B", 0.05, 64),
            "lease_256_stranded_control": find_sc("N10_Q7_f3", "direct_16_338B", 0.05, 256),
        },
    }

    receipt = {
        "schema": "hbs15-lease-and-proof-economics-receipt",
        "input_receipt_sha256": {
            "hbs13_service": sha256_file(RECEIPT_HBS13),
            "hbs14_v1": sha256_file(RECEIPT_HBS14_V1),
            "hbs14_v2_scaling": sha256_file(RECEIPT_HBS14_V2),
            "hbs14_split_verifier": sha256_file(RECEIPT_HBS14_SPLIT),
            "hbs14_garbled_verifier": sha256_file(RECEIPT_HBS14_GARBLE),
            "hbs14_gpu_cuda": sha256_file(RECEIPT_HBS14_GPU),
            "hbs16_settlement": sha256_file(RECEIPT_HBS16),
            "hbs0510_batches": sha256_file(RECEIPT_HBS0510_BATCHES),
        },
        "measured_service_costs": measured_svc,
        "matched_workload_simulation": workloads,
        "proof_backed_batch_and_amortization": proof_econ,
        "headline_comparisons": headline,
        "epistemic_boundaries": [
            "Service commit latency, ML-DSA wire sizes, SQLite writes, Spartan-WHIR proof bytes/times, garbled-verifier gate/ciphertext counts, and Core 31.1 spend weights are MEASURED directly from HBS-13/14/16 artifacts.",
            "10,000-wallet spend/churn/outage metrics are MODELED Monte Carlo simulations parameterized by those measured costs.",
            "Binary-tree chunked aggregation (B=64..8192) does NOT arithmetize a WHIR verifier inside fold circuits; full-tree verification requires shipping all proofs, while root-only numbers are explicitly labeled MODELED conditional on future genuine in-circuit recursion.",
        ],
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes((json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    p_s = headline["n4_402B_5pct_churn"]
    print(
        f"HBS-15 PASS: N4/402B @ 5% churn -> per-sig p50={p_s['per_sig']['latency_p50_ms']}ms "
        f"(avail={p_s['per_sig']['recovery_availability_under_2pct_outage_pct']}%, bw={p_s['per_sig']['service_bandwidth_bytes_per_spend']} B/spend) "
        f"vs lease-16 p50={p_s['lease_16']['latency_p50_ms']}ms (avail={p_s['lease_16']['recovery_availability_under_2pct_outage_pct']}%, bw={p_s['lease_16']['service_bandwidth_bytes_per_spend']} B/spend, churn_strand={p_s['lease_16']['stranded_leaves_churn_pct_of_allocated']}%) "
        f"vs lease-64 p50={p_s['lease_64']['latency_p50_ms']}ms (avail={p_s['lease_64']['recovery_availability_under_2pct_outage_pct']}%, bw={p_s['lease_64']['service_bandwidth_bytes_per_spend']} B/spend, churn_strand={p_s['lease_64']['stranded_leaves_churn_pct_of_allocated']}%)."
    )
    b256 = next(r for r in proof_econ["proof_backed_batch_scaling"] if r["batch_size_B"] == 256)
    print(
        f"HBS-15 Batch B=256: historical committee-only={b256['committee_only_baseline_N4_Q3']['per_item_bytes']} B/item -> "
        f"direct Spartan-WHIR 100b={b256['direct_spartan_whir_measured']['amortized_full_da_plus_path_100b_per_item']} B/item, "
        f"116b={b256['direct_spartan_whir_measured']['amortized_full_da_plus_path_116b_per_item']} B/item."
    )


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "hbs15-economics-receipt.json"
    run_economics(out)
