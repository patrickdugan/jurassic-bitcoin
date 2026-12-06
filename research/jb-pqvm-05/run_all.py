#!/usr/bin/env python3
"""JB-PQVM-05 master CI & local verification runner on stock Bitcoin Core 31.1.

Runs:
  1. real_level_solver_suite (--mode cpu-ci):
       - Compiles/uses Espresso SHA-NI / CPU solver to verify LIVE on Core 31.1:
         * REAL Level-64 P2WSH (2^-64.09, standard relayable -acceptnonstdtxn=0)
         * REAL Level-92 Legacy PQSB (2^-92.00, 9,987 B, 199 ops, + DLP + CE4)
         * REAL Level-100 Legacy PQSB (2^-100.00, 9,987 B, 199 ops, + DLP)
       - Independently cryptographically verifies all 4 archived RTX 5080 CUDA
         real-level proof vectors (P2WSH L80/L87, Legacy L124/L132) via qsb2.model.run.
  2. partitioned_1ofn_pqsb:
       - Single-UTXO 1-of-2 Partitioned Multi-Party PQSB (201/201 ops, 1,565 B,
         explicit OP_MIN consensus clamping, zero-secret-sharing cooperative signing,
         corrupt-(N-1)+DLP attacks, cross-partition reach rejection, sequential-hop
         negative control, and bounded residual-forgery game).

Usage:
  python run_all.py <pqsb-implementation-app> <solver-binary> <output-json>
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "jb-pqvm-02"))
sys.path.insert(0, str(HERE))

from core_node import CoreNode
from partitioned_1ofn_pqsb import run_partitioned_1ofn_suite
from real_level_solver_suite import run_suite

PINNED_UPSTREAM_COMMIT = "944bc932151ea61bfd4774b6855a36a2b96b62bb"


def main() -> None:
    if len(sys.argv) < 4:
        raise SystemExit("Usage: python run_all.py <pqsb-app-dir> <solver-bin> <output-json>")
    upstream_dir = Path(sys.argv[1]).resolve()
    solver_path = str(Path(sys.argv[2]).resolve())
    out_path = Path(sys.argv[3]).resolve()
    gpu_receipt = HERE / "rtx5080-real-levels-receipt.json"

    t0 = time.perf_counter()
    node = CoreNode(port=18888, acceptnonstdtxn=0, extra=("-connect=0",))
    try:
        meta = node.metadata()
        std_probe = node.verify_standardness_enforced()
        assert std_probe["nonstd_probe_rejected"], "Standardness enforcement check failed!"

        real_res = run_suite(
            mode="cpu-ci",
            upstream_dir=upstream_dir,
            solver_path=solver_path,
            node=node,
            gpu_receipt_path=gpu_receipt if gpu_receipt.exists() else None,
        )
        part_res = run_partitioned_1ofn_suite(upstream_dir, node)

        all_checks: dict[str, bool] = {"core31_standardness_enforced": std_probe["nonstd_probe_rejected"]}
        for prefix, sub in (("real", real_res["checks"]), ("part", part_res["checks"])):
            for k, v in sub.items():
                all_checks[f"{prefix}.{k}"] = bool(v)

        total = len(all_checks)
        passed = sum(1 for v in all_checks.values() if v)
        assert passed == total, f"Failed checks: {[k for k, v in all_checks.items() if not v]}"

        # Strip large raw hex from master summary receipt to keep CI receipt compact
        real_compact = copy_without_hex(real_res)
        receipt = {
            "schema": "jb-pqvm-05-master-receipt-v1",
            "pinned_upstream_commit": PINNED_UPSTREAM_COMMIT,
            "stock_consensus_only": True,
            "zk_layer_used": False,
            "elapsed_seconds": round(time.perf_counter() - t0, 2),
            "node": meta,
            "standardness_probe": std_probe,
            "summary": {
                "total_checks": total,
                "passed_checks": passed,
                "real_level_and_gpu_replay_checks": len(real_res["checks"]),
                "partitioned_1ofn_checks": len(part_res["checks"]),
            },
            "suites": {
                "real_levels_and_gpu_replay": real_compact,
                "partitioned_1ofn_pqsb": part_res,
            },
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(
            f"::notice title=JB-PQVM-05 Core 31.1::"
            f"{passed}/{total} checks PASSED in {receipt['elapsed_seconds']}s "
            f"(real+gpu_replay={len(real_res['checks'])}, part1ofn={len(part_res['checks'])})"
        )
    finally:
        node.stop()


def copy_without_hex(obj):
    if isinstance(obj, dict):
        return {k: copy_without_hex(v) for k, v in obj.items() if not k.endswith("_hex")}
    if isinstance(obj, list):
        return [copy_without_hex(v) for v in obj]
    return obj


if __name__ == "__main__":
    main()
