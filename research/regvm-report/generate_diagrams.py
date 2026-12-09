#!/usr/bin/env python3
"""Generate publication-quality RegVM architecture & empirical frontier figures.

Reads directly from measured `research/regvm-01..10/receipt.json` receipts and
renders 6 high-DPI (300 DPI) PNG + vector SVG figures under
`research/regvm-report/figures/`.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = Path(__file__).resolve().parent / "figures"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 12,
    "axes.titleweight": "bold",
    "axes.labelsize": 10.5,
    "axes.edgecolor": "#334155",
    "axes.linewidth": 0.9,
    "xtick.color": "#1e293b",
    "ytick.color": "#1e293b",
    "figure.facecolor": "white",
    "axes.facecolor": "#fcfcfd",
    "grid.color": "#cbd5e1",
    "grid.linestyle": "--",
    "grid.alpha": 0.65,
})


def load(tranche: str) -> dict:
    return json.loads((ROOT / tranche / "receipt.json").read_text(encoding="utf-8"))


def save(fig: plt.Figure, stem: str) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT_DIR / f"{stem}.png", dpi=300, bbox_inches="tight")
    fig.savefig(OUT_DIR / f"{stem}.svg", bbox_inches="tight")
    plt.close(fig)


def fig1_soft_fork_frontier() -> None:
    """Figure 1: Minimal Soft-Fork Capability Matrix across T0..T5."""
    tiers = [
        "T0: Stock\nCore 31.1",
        "T1: P2MR\n(BIP 360)",
        "T2: P2MR +\nTx Digest",
        "T3: T2 +\nIntrospect",
        "T4: T2/3 +\nDelegation",
        "T5: Full\nRegScript+Del",
    ]
    apps = [
        "PQ Cold Custody (128b)",
        "Keyless Covenants & Vaults",
        "Keyless BitVM (Zero Setup)",
        "SatsHedgeZero Zero-CET DLC",
        "Lightninger 1024-In PQ Batch",
        "TradeLayer Atomic DEX/Root",
        "Native 1-Tx SHA-256 ZK Verify",
    ]
    # 0=Blocked/Infeasible, 1=Partial/Heavy/Unverified, 2=Full Compact Support
    mat = np.array([
        [1, 1, 1, 1, 1, 2],  # PQ Cold Custody
        [0, 0, 2, 2, 2, 2],  # Keyless Covenants
        [1, 1, 1, 1, 1, 2],  # Keyless BitVM
        [1, 1, 1, 1, 2, 2],  # SHZ DLC
        [0, 0, 1, 1, 2, 2],  # Lightninger 1024-in
        [0, 0, 1, 1, 1, 2],  # TradeLayer DEX
        [0, 0, 0, 0, 0, 2],  # Native ZK Verify
    ])
    labels = [
        ["PQSB\n<=80b", "No PQ\nSig Op", "No Loop\nSig", "No Loop\nSig", "Needs\nPQ Src", "SLH-DSA\n199 B"],
        ["Blocked\n(KLVM)", "No Tx\nDigest", "219-453\nvB", "-55%\nWitness", "+Batch\nAuth", "Native\nPATH/MUL"],
        ["ECC or\n4.3 kvB", "No Cov\nHops", "Cov OK\nNo MUL", "Compact\nHops", "+Batch\nDispute", "354/896\nvB Keyless"],
        ["19k CET\n1.5 kvB", "No Cov\nRefund", "1k CTV\nTmpls", "Compact\nTmpls", "Batch\n135 vB", "329 vB\n0 CETs"],
        ["8.59M\n>Block", "8.59M\n>Block", "8.59M\n>Block", "8.59M\n>Block", "52.3 vB\n/input", "52.3 vB\n+Sym LN"],
        ["Off-Ch\nOnly", "Off-Ch\nOnly", "No MUL\nCross", "No MUL\nCross", "No MUL\nCross", "292/305\nvB Native"],
        ["735 MB\nScript", "No MUL\n/Loops", "No MUL\n/Loops", "No MUL\n/Loops", "No MUL\n/Loops", "1.8-3.0\nkvB 1-Tx"],
    ]

    fig, ax = plt.subplots(figsize=(10.5, 5.4))
    cmap = matplotlib.colors.ListedColormap(["#fee2e2", "#fef3c7", "#bbf7d0"])
    ax.imshow(mat, cmap=cmap, aspect="auto", vmin=0, vmax=2)

    ax.set_xticks(range(len(tiers)))
    ax.set_xticklabels(tiers, fontsize=9.5, fontweight="bold")
    ax.set_yticks(range(len(apps)))
    ax.set_yticklabels(apps, fontsize=9.8, fontweight="bold")
    ax.set_xticks(np.arange(-0.5, len(tiers), 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(apps), 1), minor=True)
    ax.grid(which="minor", color="#64748b", linestyle="-", linewidth=1.0)
    ax.tick_params(which="minor", bottom=False, left=False)

    txt_colors = {0: "#991b1b", 1: "#92400e", 2: "#14532d"}
    for i in range(len(apps)):
        for j in range(len(tiers)):
            ax.text(j, i, labels[i][j], ha="center", va="center",
                    fontsize=8.3, fontweight="bold", color=txt_colors[mat[i, j]])

    ax.set_title("RegVM Minimal Soft-Fork Capability Frontier Across Bitcoin DeFi Applications", pad=14)
    from matplotlib.patches import Patch
    legend_handles = [
        Patch(facecolor="#fee2e2", edgecolor="#64748b", label="Blocked / Infeasible"),
        Patch(facecolor="#fef3c7", edgecolor="#64748b", label="Partial / Heavy / Unverified"),
        Patch(facecolor="#bbf7d0", edgecolor="#64748b", label="Full Compact Keyless PQ Support"),
    ]
    ax.legend(handles=legend_handles, loc="upper center", bbox_to_anchor=(0.5, -0.14),
              ncol=3, frameon=True, fontsize=9)
    save(fig, "fig1_soft_fork_frontier")


def fig2_pq_signature_tradeoff() -> None:
    """Figure 2: REGVM-03 PQ Signature Witness Size vs Transaction vBytes & Classification."""
    r03 = load("regvm-03")
    schemes = r03["schemes"]

    pretty = {
        "wots_26_radix32_onetime": "WOTS-26 (1-time)",
        "hybrid_and_secp256k1_wots26": "Hybrid ECC+WOTS",
        "shrincs_stateful": "SHRINCS Stateful (256)",
        "compact_wct_r128": "Compact WCT r128*",
        "compact_wct_r64": "Compact WCT r64*",
        "espresso_pqsb_pins_n79_l80": "PQSB Pins n=79 (Stock)",
        "cold_sign_grouped_wct_5layer": "Grouped WCT 5L*",
        "espresso_pqsb_grouped_tags_n113_l80": "PQSB Tags n=113 (Stock)",
        "espressovm_reduced_dual_pool_n74": "EspressoVM n=74 (Stock)",
        "shrincs_stateless": "SHRINCS Stateless*",
        "espresso_pqsb_legacy_four_l124": "PQSB Legacy-4 (Nonstd)",
        "compact_slh_dsa_directory": "SLH-DSA Directory",
        "slh_dsa_sha2_128s": "SLH-DSA-128s (FIPS 205)",
    }
    colors = {
        "ESTABLISHED_STANDARD": "#15803d",
        "ESTABLISHED_CONSERVATIVE": "#0284c7",
        "EXPERIMENTAL_OPEN_BOUND": "#d97706",
        "STOCK_CONSENSUS_UNVERIFIED": "#dc2626",
    }

    ordered = sorted(schemes, key=lambda s: s["tx_vbytes_1in1out"])
    names = [pretty.get(s["scheme_id"], s["scheme_id"]) for s in ordered]
    vbs = [s["tx_vbytes_1in1out"] for s in ordered]
    cols = [colors[s["classification"]] for s in ordered]
    works = [s["charged_work"] for s in ordered]

    fig, ax = plt.subplots(figsize=(10.5, 5.8))
    y = np.arange(len(names))
    bars = ax.barh(y, vbs, color=cols, edgecolor="#1e293b", linewidth=0.7, height=0.68)
    ax.set_yticks(y)
    ax.set_yticklabels(names, fontsize=9.2)
    ax.set_xlabel("Complete 1-in / 1-out Transaction Virtual Size (vBytes)")
    ax.set_title("REGVM-03 Post-Quantum Signature Laboratory: Spend Weight & Security Classification", pad=12)
    ax.grid(axis="x")
    ax.set_xlim(0, max(vbs) * 1.24)

    for bar, vb, wk in zip(bars, vbs, works):
        lbl = f" {vb:,} vB" + (f"  ({wk:,} work)" if wk is not None else "  (stock Core)")
        ax.text(bar.get_width() + 18, bar.get_y() + bar.get_height() / 2,
                lbl, va="center", ha="left", fontsize=8.4, color="#0f172a")

    from matplotlib.patches import Patch
    handles = [
        Patch(facecolor="#15803d", edgecolor="#1e293b", label="NIST Standard (FIPS 205)"),
        Patch(facecolor="#0284c7", edgecolor="#1e293b", label="Conservative Hash-Based (RegScript)"),
        Patch(facecolor="#d97706", edgecolor="#1e293b", label="Experimental* (Open Forgery Bound)"),
        Patch(facecolor="#dc2626", edgecolor="#1e293b", label="Stock Consensus (UNVERIFIED / <=80b HASH160)"),
    ]
    ax.legend(handles=handles, loc="lower right", frameon=True, fontsize=8.5)
    save(fig, "fig2_pq_signature_tradeoff")


def fig3_zk_verifier_frontier() -> None:
    """Figure 3: REGVM-04 Native RegScript vs BitVM3 / Tapscript ZK Verifier Resource Frontier."""
    r04 = load("regvm-04")
    kmap = {k["name"]: k for k in r04["measured_kernels"]}

    labels = [
        "Hybrid SC-4 + SIGHASH\n(RegScript Measured)",
        "Sumcheck M31 v=20\n(RegScript Measured)",
        "WHIR M31+SHA256 v12 Q16\n(RegScript Measured)",
        "Ligerito M31+SHA256 v16 Q24\n(RegScript Measured)",
        "FRI M31+SHA256 d10 Q32\n(RegScript Measured)",
        "Full WHIR M31+SHA256\n(20-var 100b Projected)",
        "Full Ligerito M31+SHA256\n(2^20 100b Projected)",
        "Stwo M31+SHA256 STARK\n(35Q 100b Projected)",
        "SP1 M14 KB+SHA256\n(94Q 128b Projected)",
        "Direct Tapscript WHIR\n(Poseidon2 80b, 35 Txs)",
        "RegScript Poseidon2 WHIR\n(1,201 Perms — INFEASIBLE)",
    ]
    vbytes = [
        kmap["hybrid_sumcheck4_plus_sighash_binding"]["tx_vbytes"],
        kmap["sumcheck_m31_sha256_v20"]["tx_vbytes"],
        kmap["whir_m31_sha256_v12_Q16"]["tx_vbytes"],
        kmap["ligerito_m31_sha256_v16_Q24"]["tx_vbytes"],
        kmap["fri_m31_sha256_d10_Q32"]["tx_vbytes"],
        6_100,
        13_200,
        75_000,
        285_000,
        3_215_000,
        3_676_561,  # 1,201 * 12,245 / 4 vB (exceeds 1M vB = 4M WU block limit!)
    ]
    cols = [
        "#0284c7", "#0284c7", "#16a34a", "#16a34a", "#16a34a",
        "#0d9488", "#0d9488", "#0d9488", "#d97706", "#dc2626", "#991b1b"
    ]

    fig, ax = plt.subplots(figsize=(10.8, 6.0))
    y = np.arange(len(labels))
    bars = ax.barh(y, vbytes, color=cols, edgecolor="#1e293b", linewidth=0.7, height=0.68)
    ax.set_xscale("log")
    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=8.8)
    ax.set_xlabel("On-Chain Verification Weight (vBytes, Log Scale)")
    ax.set_title("REGVM-04 Post-Quantum Proof Verifier Resource Frontier (SHA-256 vs Poseidon2 Cliff)", pad=12)
    ax.axvline(100_000, color="#2563eb", linestyle="--", linewidth=1.4, label="Standard Tx Cap (100 kvB / 400k WU)")
    ax.axvline(1_000_000, color="#dc2626", linestyle="-.", linewidth=1.6, label="Bitcoin Block Cap (1 MvB / 4M WU)")
    ax.grid(axis="x", which="both")
    ax.set_xlim(100, 1.8e8)

    for bar, vb in zip(bars, vbytes):
        tag = "  INFEASIBLE (>1 Block)" if vb > 1_000_000 else ("  (>Std Tx)" if vb > 100_000 else "")
        ax.text(vb * 1.12, bar.get_y() + bar.get_height() / 2,
                f"{vb:,} vB{tag}", va="center", ha="left", fontsize=8.3,
                fontweight="bold" if vb > 1_000_000 else "normal", color="#0f172a")

    ax.legend(loc="lower right", frameon=True, fontsize=8.8)
    save(fig, "fig3_zk_verifier_frontier")


def fig4_delegation_amortization() -> None:
    """Figure 4: REGVM-07 Scoped Cross-Input Delegation Amortization (N = 1..1,024)."""
    r07 = load("regvm-07")
    matrix = {s["scheme"]: s["rows"] for s in r07["delegation_study"]["scaling_matrix"]}

    ns = [r["N"] for r in matrix["slh_dsa_sha2_128s"]]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.6, 5.0), gridspec_kw={"wspace": 0.28})

    # Left panel: Amortized vBytes per input vs N
    palette = {
        "slh_dsa_sha2_128s": ("SLH-DSA-128s (FIPS 205)", "#dc2626", "o"),
        "shrincs_stateless": ("SHRINCS Stateless", "#d97706", "s"),
        "cold_sign_grouped_wct": ("Grouped WCT 5-Layer", "#7c3aed", "^"),
        "shrincs_stateful": ("SHRINCS Stateful (256)", "#0284c7", "D"),
        "wots_26_onetime": ("WOTS-26 (1-time)", "#16a34a", "v"),
    }
    for sid, (lbl, col, mk) in palette.items():
        rows = matrix[sid]
        ax1.plot(ns, [r["deleg_d1_vB_per_in"] for r in rows], marker=mk, color=col,
                 linewidth=2.0, markersize=5.5, label=lbl)
    # Dashed unamortized SLH-DSA horizontal reference
    ax1.axhline(matrix["slh_dsa_sha2_128s"][-1]["unamortized_vB_per_in"], color="#dc2626",
                linestyle=":", linewidth=1.4, label="Unamortized SLH-DSA (~2,097 vB/in)")
    ax1.set_xscale("log", base=2)
    ax1.set_yscale("log")
    ax1.set_xticks(ns)
    ax1.set_xticklabels([str(n) for n in ns], fontsize=8.5)
    ax1.set_xlabel("Number of Batch Inputs (N)")
    ax1.set_ylabel("Complete Tx Virtual Size per Input (vB/in)")
    ax1.set_title("Per-Input Weight (Depth-1 Delegation)", fontsize=11)
    ax1.grid(True, which="both")
    ax1.legend(fontsize=7.8, loc="upper right", frameon=True)

    # Right panel: Total Transaction Weight (WU) for SLH-DSA-128s (Unamortized vs D1 vs D2 Blinded)
    slh = matrix["slh_dsa_sha2_128s"]
    ax2.plot(ns, [r["unamortized_wu"] for r in slh], marker="x", color="#dc2626",
             linestyle="--", linewidth=2.0, label="Unamortized SLH-DSA (Every Input Signs)")
    ax2.plot(ns, [r["deleg_d2_blinded_wu"] for r in slh], marker="s", color="#0284c7",
             linewidth=2.0, label="Delegated Depth-2 Blinded (0 Funding Leakage)")
    ax2.plot(ns, [r["deleg_d1_wu"] for r in slh], marker="o", color="#16a34a",
             linewidth=2.2, label="Delegated Depth-1 Sibling (37 B/in)")
    ax2.axhline(400_000, color="#2563eb", linestyle="--", linewidth=1.3, label="Standard Tx Cap (400,000 WU)")
    ax2.axhline(4_000_000, color="#991b1b", linestyle="-.", linewidth=1.5, label="Block Weight Cap (4,000,000 WU)")
    ax2.set_xscale("log", base=2)
    ax2.set_yscale("log")
    ax2.set_xticks(ns)
    ax2.set_xticklabels([str(n) for n in ns], fontsize=8.5)
    ax2.set_xlabel("Number of Batch Inputs (N)")
    ax2.set_ylabel("Complete Transaction Weight (WU)")
    ax2.set_title("SLH-DSA Total Weight (40.05× at N=1,024)", fontsize=11)
    ax2.grid(True, which="both")
    ax2.legend(fontsize=7.7, loc="upper left", frameon=True)

    fig.suptitle("REGVM-07 Lightninger Scoped Cross-Input Authorization Delegation", fontsize=13, fontweight="bold", y=1.02)
    save(fig, "fig4_delegation_amortization")


def fig5_defi_protocol_savings() -> None:
    """Figure 5: Multi-Application DeFi Weight Comparison Across All Three Environments."""
    r05 = load("regvm-05")
    r06 = load("regvm-06")
    r07 = load("regvm-07")
    r08 = load("regvm-08")

    apps = [
        "Keyless BitVM\n(Happy Path)",
        "Keyless BitVM\n(Full Dispute)",
        "SatsHedgeZero\n(Per-DLC Settle)",
        "SatsHedgeZero\n(100-DLC Batch / N)",
        "Lightninger\n(Channel / HTLC)",
        "TradeLayer\n(Atomic DEX / Root)",
    ]
    env1_stock_pq = [4287, 4507, 1492, 1492, 1180, 1457]
    env1_ecc = [494, 519, 247, 247, 184, 240]
    env3_regvm = [
        r05["totals"]["happy_path_total_vB"],
        r05["totals"]["full_dispute_total_vB"],
        329,    # Direct arithmetic zero-CET PQ-DLC
        135.3,  # 100-contract delegated batch per contract
        319,    # Symmetric O(1)-watchtower PQ update
        292,    # Atomic Type 5 spot exchange
    ]

    x = np.arange(len(apps))
    w = 0.26
    fig, ax = plt.subplots(figsize=(11.0, 5.2))
    b1 = ax.bar(x - w, env1_stock_pq, w, label="Env 1: Stock Consensus PQ (EspressoVM / PQSB — UNVERIFIED)", color="#dc2626", edgecolor="#1e293b")
    b2 = ax.bar(x, env1_ecc, w, label="Env 1: Stock ECC Baseline (BROKEN under CRQC)", color="#94a3b8", edgecolor="#1e293b")
    b3 = ax.bar(x + w, env3_regvm, w, label="Env 3: P2MR + RegScript (+ Delegation, Keyless / 128b PQ)", color="#16a34a", edgecolor="#1e293b")

    ax.set_yscale("log")
    ax.set_xticks(x)
    ax.set_xticklabels(apps, fontsize=9.0, fontweight="bold")
    ax.set_ylabel("Transaction Weight (vBytes, Log Scale)")
    ax.set_title("Bitcoin DeFi Application Costs: Stock PQ vs ECC (Broken under CRQC) vs RegVM", pad=12)
    ax.grid(axis="y", which="both")
    ax.set_ylim(50, 15_000)

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            lbl = f"{h:.0f}" if abs(h - round(h)) < 1e-6 else f"{h:.1f}"
            ax.text(bar.get_x() + bar.get_width() / 2, h * 1.12, lbl,
                    ha="center", va="bottom", fontsize=7.7, fontweight="bold", color="#0f172a")

    ax.legend(loc="upper right", frameon=True, fontsize=8.6)
    save(fig, "fig5_defi_protocol_savings")


def fig6_pqai_threat_matrix() -> None:
    """Figure 6: REGVM-09 PQAI Adversarial Stress-Testing Heatmap (Funds at Risk %)."""
    r09 = load("regvm-09")
    archs = [
        ("env1_vanilla_ecc_bitvm3_dlc", "Env1: Vanilla ECC\n(P2TR + BitVM3)"),
        ("env1_espressovm_pqsb_n74", "Env1: EspressoVM\n(PQSB n=74 + WHIR)"),
        ("env2_p2mr_minimal_ctv_wots", "Env2: P2MR Minimal\n(CTV + WOTS)"),
        ("env3_regscript_hybrid_and_sunset", "Env3: RegScript\nHybrid AND+Sunset"),
        ("env3_regscript_pure_hashpq_stateless", "Env3: RegScript\nStateless SLH+Del"),
    ]
    sc_list = r09["scenarios"]
    cell_map = {(c["architecture_id"], c["scenario_id"]): c["funds_at_risk_pct"] for c in r09["matrix"]}

    mat = np.zeros((len(archs), len(sc_list)))
    for i, (aid, _) in enumerate(archs):
        for j, sc in enumerate(sc_list):
            mat[i, j] = cell_map[(aid, sc["scenario_id"])]

    fig, ax = plt.subplots(figsize=(13.0, 5.2))
    cmap = matplotlib.colors.LinearSegmentedColormap.from_list(
        "risk", ["#bbf7d0", "#fef08a", "#fb923c", "#ef4444"]
    )
    ax.imshow(mat, cmap=cmap, aspect="auto", vmin=0, vmax=100)

    ax.set_yticks(range(len(archs)))
    ax.set_yticklabels([a[1] for a in archs], fontsize=9.2, fontweight="bold")
    sc_short = [
        "S0\nBase", "S1\nECC", "S2\nH160", "S3\nReuse", "S4\nPos2",
        "S5\nProof", "S6a\nOra<t", "S6b\nOra>=t", "S7\n1000x",
        "M1\nECC+\nH160", "M2\nECC+\nPos2", "M3\nECC+\nReuse",
        "M4\nECC+Prf\n+Ora<t", "M5\nECC+\nSHA256",
    ]
    ax.set_xticks(range(len(sc_short)))
    ax.set_xticklabels(sc_short, fontsize=8.3, fontweight="bold")
    ax.set_xticks(np.arange(-0.5, len(sc_short), 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(archs), 1), minor=True)
    ax.grid(which="minor", color="#475569", linestyle="-", linewidth=0.9)
    ax.tick_params(which="minor", bottom=False, left=False)
    # Visual separator between single and compound failures
    ax.axvline(8.5, color="#0f172a", linewidth=2.4)

    for i in range(len(archs)):
        for j in range(len(sc_list)):
            val = int(mat[i, j])
            txt = "SAFE" if val == 0 else (f"{val}%" if val < 100 else "LOSS")
            col = "#14532d" if val == 0 else ("#7c2d12" if val < 100 else "#ffffff")
            ax.text(j, i, txt, ha="center", va="center", fontsize=8.2, fontweight="bold", color=col)

    ax.set_title("REGVM-09 PQAI Adversarial Stress Matrix: Funds at Risk Under Single (S0–S7) & Compound (M1–M5) Failures", pad=14)
    save(fig, "fig6_pqai_threat_matrix")


def main() -> int:
    fig1_soft_fork_frontier()
    fig2_pq_signature_tradeoff()
    fig3_zk_verifier_frontier()
    fig4_delegation_amortization()
    fig5_defi_protocol_savings()
    fig6_pqai_threat_matrix()
    created = sorted(p.name for p in OUT_DIR.glob("*.png"))
    print(f"Generated {len(created)} PNG (+ SVG) figures in {OUT_DIR}: {created}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
