"""Kernel verification, axiom audit, differential checker, and deterministic receipt generator for HBS-11."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PARENT_DIR = HERE.parent
TOOLCHAIN = "leanprover/lean4:v4.19.0"
STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
FORBIDDEN_TOKENS = (
    "sorryAx",
    "declaration uses 'sorry'",
    "Lean.ofReduceBool",
    "Lean.trustCompiler",
)

EXPECTED_MAIN_THEOREMS = [
    "HBS.coeff_symm",
    "HBS.capacity_eq_verify",
    "HBS.coeff_perm",
    "HBS.coeff_two_balance",
    "HBS.coeff_le_balanced",
    "HBS.feasible_orient_and_extend",
    "HBS.rankWords_mem",
    "HBS.rankWords_nodup",
    "HBS.rankWords_length",
    "HBS.rankWords_antichain",
    "HBS.scd_properties",
    "HBS.scd_unique_chain",
    "HBS.scd_disjoint_indices",
    "HBS.scd_nodup",
    "HBS.scd_rank_crossing",
    "HBS.scd_antichain_bound",
    "HBS.joint_capacity_upper",
    "HBS.joint_capacity_attained",
    "HBS.joint_capacity_exact",
    "HBS.capacity_mono_S",
    "HBS.capacity_mono_V",
    "HBS.capacity_mono_dim",
    "HBS.joint_capacity_upper_le_dim",
    "HBS.stars_and_bars_projection_bound",
    "HBS.feasible_stars_and_bars_bound",
    "HBS.capacity_le_stars_and_bars",
    "HBS.chooseFast_eq_choose",
    "HBS.capacity_eq_gieFast",
    "HBS.baseline_eq_coeff",
    "HBS.baseline_eq_capacity",
    "HBS.cap_31_240_240",
    "HBS.cap_31_240_240_lt_baseline",
    "HBS.necessity_32_chains",
    "HBS.sufficiency_32_chains",
    "HBS.cap_31_277_240",
    "HBS.cap_31_276_240",
    "HBS.min_sign_case1",
    "HBS.cap_20_985_835",
    "HBS.cap_20_984_835",
    "HBS.min_sign_case2",
    "HBS.cap_16_3079_2040",
    "HBS.cap_16_3078_2040",
    "HBS.min_sign_case3",
    "HBS.cap_32_259_300",
    "HBS.cap_32_258_300",
    "HBS.min_sign_case4",
    "HBS.cap_31_295_300",
    "HBS.cap_31_294_300",
    "HBS.min_sign_case5",
    "HBS.cap_20_1063_1200",
    "HBS.cap_20_1062_1200",
    "HBS.min_sign_case6",
    "HBS.cap_16_3152_3200",
    "HBS.cap_16_3151_3200",
    "HBS.min_sign_case7",
    "HBS.direct_profile_402B",
    "HBS.direct_profile_338B",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def lean_env(extra_lean_path: Path | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    elan_bin = Path.home() / ".elan" / "bin"
    if elan_bin.is_dir():
        env["PATH"] = str(elan_bin) + os.pathsep + env.get("PATH", "")
    if extra_lean_path is not None:
        existing = env.get("LEAN_PATH", "")
        env["LEAN_PATH"] = (
            str(extra_lean_path) + (os.pathsep + existing if existing else "")
        )
    return env


def run_cmd(cmd: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def parse_axioms(stdout: str) -> tuple[dict[str, list[str]], list[str]]:
    """Parse `#print axioms` output and fail closed on any non-standard axiom or unexpected line."""
    for tok in FORBIDDEN_TOKENS:
        if tok in stdout:
            raise AssertionError(f"Forbidden token found in Lean output: {tok}")

    axiom_re = re.compile(r"^'([^']+)' depends on axioms: \[([^\]]*)\]$")
    no_axiom_re = re.compile(r"^'([^']+)' does not depend on any axioms$")

    theorems: dict[str, list[str]] = {}
    all_axioms: set[str] = set()
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = axiom_re.match(line)
        if m:
            name = m.group(1)
            raw_list = m.group(2).strip()
            axioms = [a.strip() for a in raw_list.split(",") if a.strip()]
            non_standard = [a for a in axioms if a not in STANDARD_AXIOMS]
            if non_standard:
                raise AssertionError(
                    f"Non-standard axioms on {name}: {non_standard}"
                )
            theorems[name] = sorted(axioms)
            all_axioms.update(axioms)
            continue
        m2 = no_axiom_re.match(line)
        if m2:
            theorems[m2.group(1)] = []
            continue
        raise AssertionError(f"Unexpected non-axiom output from Lean: {line!r}")

    missing = [t for t in EXPECTED_MAIN_THEOREMS if t not in theorems]
    if missing:
        raise AssertionError(f"Missing audited theorems in #print axioms output: {missing}")

    return theorems, sorted(all_axioms)


def verify_differential(diff_json: dict) -> dict:
    """Cross-verify Lean `scd`, `coeff`, `rankWords`, `balanced`, `capacity`, `gieFast` against `scd.py`."""
    sys.path.insert(0, str(PARENT_DIR))
    import scd  # type: ignore

    # Confirm independent witness scd.py still matches scd-receipt.json.
    scd_run = scd.run()
    assert scd_run["status"] == "PASS"

    # 1. Verify all 340 products from scd.py.
    p340 = diff_json["products_340"]
    assert len(p340) == 340, f"Expected 340 products, got {len(p340)}"

    words_340 = 0
    crossings_340 = 0
    coeff_checks_340 = 0
    for item in p340:
        caps = item["caps"]
        lean_chains = item["chains"]
        lean_coeffs = item["coeffs"]
        lean_rw_lens = item["rank_word_lengths"]

        # Exact structural identity between Lean prepending scd(caps) and Python appending decompose(reversed(caps)).
        py_rev_chains = scd.decompose(list(reversed(caps)))
        expected_chains = [[list(reversed(w)) for w in ch] for ch in py_rev_chains]
        assert lean_chains == expected_chains, (
            f"SCD mismatch on caps={caps}: lean={lean_chains} vs expected={expected_chains}"
        )

        # Independently check partition invariants directly on Lean's output chains.
        lean_tuple_chains = [[tuple(w) for w in ch] for ch in lean_chains]
        words_340 += scd.check_partition(tuple(caps), lean_tuple_chains)

        total = sum(caps)
        for m in range(total // 2 + 1):
            for ch in lean_tuple_chains:
                if sum(ch[0]) <= m:
                    assert any(sum(w) == m for w in ch)
                    crossings_340 += 1

        assert len(lean_coeffs) == total + 1
        assert len(lean_rw_lens) == total + 1
        for r in range(total + 1):
            py_c = scd.coefficient(tuple(caps), r)
            assert lean_coeffs[r] == py_c, f"coeff mismatch caps={caps} r={r}"
            assert lean_rw_lens[r] == py_c, f"rankWords.length mismatch caps={caps} r={r}"
            coeff_checks_340 += 1

    assert words_340 == 11110, f"Expected 11110 words, got {words_340}"
    assert crossings_340 == 6190, f"Expected 6190 crossings, got {crossings_340}"
    assert coeff_checks_340 == 2218, f"Expected 2218 coeff checks, got {coeff_checks_340}"

    # 2. Verify dedicated zero-cap suite.
    zc_items = diff_json["zero_cap_cases"]
    assert len(zc_items) == 7
    zc_words = 0
    zc_coeff_checks = 0
    for item in zc_items:
        caps = item["caps"]
        assert 0 in caps
        lean_chains = item["chains"]
        py_rev_chains = scd.decompose(list(reversed(caps)))
        expected_chains = [[list(reversed(w)) for w in ch] for ch in py_rev_chains]
        assert lean_chains == expected_chains, f"Zero-cap SCD mismatch on caps={caps}"
        lean_tuple_chains = [[tuple(w) for w in ch] for ch in lean_chains]
        zc_words += scd.check_partition(tuple(caps), lean_tuple_chains)
        total = sum(caps)
        for r in range(total + 1):
            py_c = scd.coefficient(tuple(caps), r)
            assert item["coeffs"][r] == py_c
            assert item["rank_word_lengths"][r] == py_c
            zc_coeff_checks += 1

    # 3. Verify small budget grid (including S=0, V=0, S<V, S=V, S>V).
    small_budgets = diff_json["small_budgets"]
    assert len(small_budgets) == 180
    asymmetric_count = 0
    for row in small_budgets:
        n, s, v = row["n"], row["s"], row["v"]
        if s != v:
            asymmetric_count += 1
        assert tuple(row["balanced"]) == scd.balanced(n, s + v)
        py_cap = scd.capacity(n, s, v)
        assert int(row["capacity_direct"]) == py_cap
        assert int(row["capacity_fast"]) == py_cap

    # 4. Verify large concrete targets & asymmetric transposes.
    large_budgets = diff_json["large_budgets"]
    assert len(large_budgets) == 20
    for row in large_budgets:
        n, s, v = row["n"], row["s"], row["v"]
        if s != v:
            asymmetric_count += 1
        assert tuple(row["balanced"]) == scd.balanced(n, s + v)
        py_cap = scd.capacity(n, s, v)
        assert int(row["capacity_fast"]) == py_cap

    return {
        "asymmetric_budget_checks": asymmetric_count,
        "coeff_checks_340": coeff_checks_340,
        "crossings_340": crossings_340,
        "large_budget_checks": len(large_budgets),
        "products_340": len(p340),
        "small_budget_checks": len(small_budgets),
        "words_340": words_340,
        "zero_cap_coeff_checks": zc_coeff_checks,
        "zero_cap_products": len(zc_items),
        "zero_cap_words": zc_words,
    }


def main() -> int:
    write_mode = sys.argv[1:] == ["--write"]
    if sys.argv[1:] not in ([], ["--write"]):
        print("Usage: python -B check_lean.py [--write]", file=sys.stderr)
        return 2

    env = lean_env()

    # 0. Record OS-independent Lean version and commit so receipt replays identically on Windows and Linux.
    ver_proc = run_cmd(["elan", "run", TOOLCHAIN, "lean", "--version"], HERE, env)
    if ver_proc.returncode != 0:
        print(ver_proc.stderr, file=sys.stderr)
        return ver_proc.returncode
    raw_ver = ver_proc.stdout.strip().splitlines()[0].strip()
    m_ver = re.search(r"version\s+([^,]+),.*commit\s+([^,]+)", raw_ver)
    assert m_ver is not None, f"Could not parse lean --version output: {raw_ver!r}"
    lean_version = f"Lean 4 (version {m_ver.group(1).strip()}, commit {m_ver.group(2).strip()})"

    # 1. Verify CapacityTheorem.lean directly with the Lean 4.19.0 kernel
    #    and serialize temporary .olean so DifferentialCheck.lean imports the exact verified definitions.
    with tempfile.TemporaryDirectory(prefix="hbs11_lean_") as tmpdir:
        tmp_path = Path(tmpdir)
        olean_path = tmp_path / "CapacityTheorem.olean"

        t0 = time.perf_counter()
        lean_proc = run_cmd(
            ["elan", "run", TOOLCHAIN, "lean", "-o", str(olean_path), "CapacityTheorem.lean"],
            HERE,
            env,
        )
        t_kernel = time.perf_counter() - t0

        if lean_proc.returncode != 0:
            print("CapacityTheorem.lean verification FAILED:", file=sys.stderr)
            print(lean_proc.stdout, file=sys.stderr)
            print(lean_proc.stderr, file=sys.stderr)
            return lean_proc.returncode
        if lean_proc.stderr.strip():
            print("Unexpected stderr/warnings from CapacityTheorem.lean:", file=sys.stderr)
            print(lean_proc.stderr, file=sys.stderr)
            return 1

        theorems, all_axioms = parse_axioms(lean_proc.stdout)
        axioms_text = "\n".join(line.strip() for line in lean_proc.stdout.splitlines() if line.strip()) + "\n"

        # 2. Run DifferentialCheck.lean against the compiled CapacityTheorem.olean.
        t1 = time.perf_counter()
        diff_proc = run_cmd(
            ["elan", "run", TOOLCHAIN, "lean", "--run", "DifferentialCheck.lean"],
            HERE,
            lean_env(extra_lean_path=tmp_path),
        )
        t_diff = time.perf_counter() - t1

        if diff_proc.returncode != 0:
            print("DifferentialCheck.lean execution FAILED:", file=sys.stderr)
            print(diff_proc.stdout, file=sys.stderr)
            print(diff_proc.stderr, file=sys.stderr)
            return diff_proc.returncode
        if diff_proc.stderr.strip():
            print("Unexpected stderr from DifferentialCheck.lean:", file=sys.stderr)
            print(diff_proc.stderr, file=sys.stderr)
            return 1

        diff_data = json.loads(diff_proc.stdout)

    diff_summary = verify_differential(diff_data)

    # Load scd-receipt.json for cross-checked certified values.
    scd_receipt = json.loads((PARENT_DIR / "scd-receipt.json").read_text(encoding="utf-8"))

    axioms_path = HERE / "axioms.txt"
    receipt_path = HERE / "lean-receipt.json"

    receipt = {
        "axiom_inventory": {
            "allowed_standard_axioms": sorted(STANDARD_AXIOMS),
            "forbidden_axioms_found": [],
            "observed_axioms": all_axioms,
            "only_standard_axioms": all(a in STANDARD_AXIOMS for a in all_axioms),
        },
        "certified_values": {
            "baseline_32_240_240": "5181241160064611531897369560287267312",
            "capacity_31_240_240": "792281269671342175969537518050107040",
            "direct_profiles_16_leaves": [
                {
                    "chains": 20,
                    "depth": 4,
                    "min_sign": 1063,
                    "target": "340282366920938463463374607431768211456",
                    "verify": 1200,
                    "wire_bytes": 402,
                },
                {
                    "chains": 16,
                    "depth": 4,
                    "min_sign": 3152,
                    "target": "340282366920938463463374607431768211456",
                    "verify": 3200,
                    "wire_bytes": 338,
                },
            ],
            "minimum_sign": scd_receipt["minimum_sign"],
        },
        "dependencies": ["Lean 4.19.0 core", "Std"],
        "differential_checks": diff_summary,
        "files": {
            "CapacityTheorem.lean": sha256_file(HERE / "CapacityTheorem.lean"),
            "DifferentialCheck.lean": sha256_file(HERE / "DifferentialCheck.lean"),
            "axioms.txt": sha256_bytes(axioms_text.encode("utf-8")),
        },
        "lean_version": lean_version,
        "scope": (
            "Kernel-checked exact combinatorial joint signing and verification capacity "
            "theorem in the fixed product of independent finite hash chains model "
            "(one word per label, forward-only hashing). Proves upper bound, exact "
            "attainability, constructive rectangle-peeling SCD partition/crossing, "
            "coefficient balancing, stars-and-bars projection bound, 32-chain necessity "
            "at S=V=240, all seven exact integer minima, and 402 B / 338 B direct-profile "
            "capacities with zero sorry and zero compiler-trust axioms. Does NOT prove "
            "cryptographic unforgeability, QROM security, or a general post-quantum "
            "signature lower bound."
        ),
        "status": "PASS",
        "theorem_count": len(theorems),
        "theorem_inventory": theorems,
        "toolchain": TOOLCHAIN,
    }

    receipt_bytes = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
    axioms_bytes = axioms_text.encode("utf-8")

    if write_mode:
        axioms_path.write_bytes(axioms_bytes)
        receipt_path.write_bytes(receipt_bytes)
    else:
        assert axioms_path.read_bytes() == axioms_bytes, "axioms.txt mismatch on replay"
        assert receipt_path.read_bytes() == receipt_bytes, "lean-receipt.json mismatch on replay"

    print(
        json.dumps(
            {
                "status": "PASS",
                "mode": "write" if write_mode else "verify",
                "kernel_check_seconds": round(t_kernel, 3),
                "differential_check_seconds": round(t_diff, 3),
                "theorems_audited": len(theorems),
                "observed_axioms": all_axioms,
                "capacity_theorem_sha256": receipt["files"]["CapacityTheorem.lean"],
                "receipt_sha256": sha256_bytes(receipt_bytes),
                "differential_checks": diff_summary,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
