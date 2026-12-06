#!/usr/bin/env python3
"""JB-PQVM-04 master native runner on stock Bitcoin Core 31.1 (-acceptnonstdtxn=0).

Executes all three live Bitcoin Core 31.1 verification suites:
  1. keyless_binohash_symmetry: Live proof of the Keyless Grinding Symmetry
     Obstruction (W_attacker == W_honest) matching Signet Arm B's oracle +
     allowlist interface under stock consensus.
  2. legacy_pqsb_audit: Live audit of Espresso legacy_four.py (9,987 B,
     199/201 ops, levels 92..140), pinned mainnet legacy-124-1 verification,
     DLP-break separation, and 3 live Core 31.1 CE4 malleation proofs
     (OP_NOP prefix, OP_1 OP_DROP prefix, push-only high-S cosig).
  3. hybrid_option_b_dispute: Strongest achievable stock-consensus miner-opt-in
     hybrid combining JB-PQVM-03 Design B canonical two-choice P2WSH dispute
     (100% standard-relayable during the urgent CSV(delta) window + P2A CPFP)
     with asynchronous terminal sweep into a 124-bit Legacy PQSB vault at rest.

Usage:
  python run_all.py <path-to-pqsb-implementation-app> <output-json-path>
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
from hybrid_option_b_dispute import run_hybrid_dispute_suite
from keyless_binohash_symmetry import run_keyless_symmetry_suite
from legacy_pqsb_audit import run_legacy_pqsb_audit

PINNED_UPSTREAM_COMMIT = "944bc932151ea61bfd4774b6855a36a2b96b62bb"


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit("Usage: python run_all.py <pqsb-implementation-app-dir> <output-json>")
    upstream_dir = Path(sys.argv[1]).resolve()
    out_path = Path(sys.argv[2]).resolve()

    t0 = time.perf_counter()
    node = CoreNode(port=18884, acceptnonstdtxn=0, extra=("-connect=0",))
    try:
        meta = node.metadata()
        std_probe = node.verify_standardness_enforced()
        assert std_probe["nonstd_probe_rejected"], "Standardness enforcement check failed!"

        sym_res = run_keyless_symmetry_suite(upstream_dir, node)
        leg_res = run_legacy_pqsb_audit(upstream_dir, node)
        hyb_res = run_hybrid_dispute_suite(upstream_dir, node)

        all_checks: dict[str, bool] = {"core31_standardness_enforced": std_probe["nonstd_probe_rejected"]}
        for prefix, sub in (("sym", sym_res["checks"]), ("leg", leg_res["checks"]), ("hyb", hyb_res["checks"])):
            for k, v in sub.items():
                all_checks[f"{prefix}.{k}"] = bool(v)

        total = len(all_checks)
        passed = sum(1 for v in all_checks.values() if v)
        assert passed == total, f"Failed checks: {[k for k, v in all_checks.items() if not v]}"

        receipt = {
            "schema": "jb-pqvm-04-master-receipt-v1",
            "pinned_upstream_commit": PINNED_UPSTREAM_COMMIT,
            "stock_consensus_only": True,
            "soft_fork_opcodes_used": [],
            "elapsed_seconds": round(time.perf_counter() - t0, 2),
            "node": meta,
            "standardness_probe": std_probe,
            "summary": {
                "total_checks": total,
                "passed_checks": passed,
                "keyless_symmetry_checks": len(sym_res["checks"]),
                "legacy_pqsb_checks": len(leg_res["checks"]),
                "hybrid_option_b_checks": len(hyb_res["checks"]),
            },
            "suites": {
                "keyless_binohash_symmetry": sym_res,
                "legacy_pqsb_audit": leg_res,
                "hybrid_option_b_dispute": hyb_res,
            },
        }

        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(
            f"::notice title=JB-PQVM-04 Core 31.1::"
            f"{passed}/{total} checks PASSED in {receipt['elapsed_seconds']}s "
            f"(sym={len(sym_res['checks'])}, leg={len(leg_res['checks'])}, hyb={len(hyb_res['checks'])})"
        )
    finally:
        node.stop()


if __name__ == "__main__":
    main()
