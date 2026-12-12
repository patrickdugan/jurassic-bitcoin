# HBS-11–16 Qualification Campaign: Authenticated Statefulness for Compact Post-Quantum Bitcoin Authorization

Branch: `research/hbs-11-16-qualification-20261212` (stacked on parent prep commit `f0890becc723116df2444d676775c92b82a2145b` / `research/hbs-05-10-authenticated-state`, draft PR #20).

Read the companion paper: [`PAPER.md`](PAPER.md).

## Campaign Overview & Verified Deliverables

| Workstream | Directory / Key Files | Verification Status & Key Outcome |
| :--- | :--- | :--- |
| **Gate 0 (Prep & Parent)** | [`scd.py`](scd.py), [`relation.py`](relation.py), `../hbs-05-10/`, `../utxo-hbs-04/` | **PASS** — `scd.py` & `relation.py` exact replay; parent `Bounds.lean` + 15 unit tests + `joint/study.py` + `joint/direct.py` + `bundle/make.py`; HBS-04 WSL2 Linux 55/55 unit tests + 3 receipts; `EspressoVM@07cb0048` 25/25; `shrincs@4a01ad55` 18/18. |
| **HBS-11 (Lean Theorem)** | [`lean/CapacityTheorem.lean`](lean/CapacityTheorem.lean), [`lean/DifferentialCheck.lean`](lean/DifferentialCheck.lean), [`lean/check_lean.py`](lean/check_lean.py), [`lean/axioms.txt`](lean/axioms.txt), [`lean/lean-receipt.json`](lean/lean-receipt.json) | **PASS** — Complete Lean 4.19.0 kernel-checked joint capacity theorem (`57` audited theorems, zero `sorry`, zero `ofReduceBool`/`trustCompiler`, axioms strictly `["Classical.choice", "Quot.sound", "propext"]`, pure Lean core+Std). Certifies 32-chain necessity, all 7 exact minima, 402 B & 338 B direct profiles, and 340-product differential parity vs `scd.py`. |
| **HBS-12 (Security Bounds)** | [`security/security_bounds.py`](security/security_bounds.py), [`security/security_report.md`](security/security_report.md), [`security/independent_review.md`](security/independent_review.md), [`security/security-receipt.json`](security/security-receipt.json), [`security/test_security.py`](security/test_security.py) | **PASS (`14/14` tests; Independent Review: `SOUND_AFTER_REVISIONS`)** — Explicit Classical ROM & exact squared-amplitude Adaptive Multi-User QROM + full MAXDEPTH bounds, real-code `shrincs.py` audit (cross-profile same-seed overlap, counter non-minimality), 293 B $2^{116.60}$ trade-off confirmed, and revised direct-rank candidates (`502–582 B` for $\ge 128$ b CL MU; `1,186–1,442 B` for $>96$ b concrete / ~125 b tight QROM on SHA-256). |
| **HBS-13 (PBFT Leases)** | [`service/ordered_bft_service.py`](service/ordered_bft_service.py), [`service/hbs13-service-receipt.json`](service/hbs13-service-receipt.json), [`service/test_service.py`](service/test_service.py) | **PASS (`26` ordered commits, `22/22` controls, `5/5` tests)** — Live multi-process ML-DSA-44 PBFT (`4/3/1 -> 7/5/2 -> 10/7/3`), irreversible 16-leaf (402 B) & 64-leaf (338 B) leases, restricted leaf-only material, distinct strict-cancellation vs relaxed-retirement receipts, equivocation fraud proof, stale-snapshot NV rollback quarantine, read-only hardware probe (`hardware_qualification = False`). |
| **HBS-14 (WHIR Circuit)** | [`whir_auth/`](whir_auth/), [`whir_auth/split_verifier.py`](whir_auth/split_verifier.py), [`whir_auth/relation_v2_sparse.py`](whir_auth/relation_v2_sparse.py), [`whir_auth/gpu_cuda/koalabear_whir_gpu.cu`](whir_auth/gpu_cuda/koalabear_whir_gpu.cu), [`whir_auth/receipts/`](whir_auth/receipts/), [`whir_auth/test_whir_auth.py`](whir_auth/test_whir_auth.py) | **PASS** — Real `spartan-whir@14d6da42` KoalaBear R1CS proofs for exact `HBS14/v1` SHA-256 (`768k` cons, ~175–182 ms prove, `441–484 KB` at 100/116 b, `27/27` negative controls rejected, ML-DSA-44 split verifier `10/10` controls + in-circuit 256-bit WOTS arm); `HBS14/sparse/v2` depth-13 Poseidon2-24 direct (`B=1..256`, `6.31M` cons, `1.35 s` at 116 b) & chunked tree (`B=64..8192`, bit-exact Python oracle parity, `in_circuit_recursive_whir_verifier_arithmetized = False`); external GPL-3.0 `whir-bitvm` streaming garbled-verifier measurements; RTX 5080 CUDA WHIR-primitive benchmarks (`504.7x` NTT, `615.1x` Merkle, bit-exact). |
| **HBS-15 (Economics)** | [`economics/economics_study.py`](economics/economics_study.py), [`economics/hbs15-economics-receipt.json`](economics/hbs15-economics-receipt.json), [`economics/test_economics.py`](economics/test_economics.py) | **PASS** — Matched 10,000-wallet Monte Carlo parameterized by live HBS-13/16 measurements comparing per-sig vs 16/64/256-leaf leases; extends `397.18 B/item` (`B=256`) to real HBS-14 proof-backed batches and shared-proof multi-wallet amortization. |
| **HBS-16 (Settlement)** | [`settlement/settlement_study.py`](settlement/settlement_study.py), [`settlement/hbs16-settlement-receipt.json`](settlement/hbs16-settlement-receipt.json), [`settlement/test_settlement.py`](settlement/test_settlement.py) | **PASS (`4/4` tests)** — Isolated Bitcoin Core 31.1 regtest controls proving live ECC bypass of host-gated P2WPKH, live SegWit v2 relay rejection vs anyone-can-spend block acceptance, live destination redirection on pure hash-lock P2WSH, Core 31.1 boundary & reduced-wrapper controls (`UNVERIFIED` preserved), 4-rule ECC retirement matrix, and experimental native-PQ weights (`968 WU` @ 402 B, `904 WU` @ 338 B vs `8,358 WU` SLH-DSA). |
| **Bundle & CI** | [`bundle/make.py`](bundle/make.py), [`bundle/hbs-11-16.zip`](bundle/hbs-11-16.zip), [`bundle/SHA256SUMS`](bundle/SHA256SUMS), [`.github/workflows/hbs-11-16.yml`](../../.github/workflows/hbs-11-16.yml) | Deterministic LF-normalized reproducibility archive with verified `SHA256SUMS` and 4-job GitHub Actions CI. |

## Reproducible Verification Commands

All tests use public synthetic fixtures and disposable network-isolated regtest only (`PYTHONDONTWRITEBYTECODE=1`). Never use production signing keys or public-chain funds.

```sh
# 1. Dependency-free prep gates
python3 -B research/hbs-11-16/scd.py
python3 -B research/hbs-11-16/relation.py

# 2. HBS-11 Lean 4.19.0 kernel verification, axiom audit, and differential check
(cd research/hbs-11-16/lean && python3 -B check_lean.py)

# 3. HBS-12 ROM/QROM bounds & 14-test live audit suite (requires pinned shrincs@4a01ad55 in HBS_REF)
(cd research/hbs-11-16/security && python3 -B security_bounds.py && python3 -B test_security.py -v)

# 4. HBS-14 Rust Spartan-WHIR prover, independent Python sparse oracle, and receipt tests
(cd research/hbs-11-16/whir_auth && cargo test --release && cargo run --release -- all receipts)
(cd research/hbs-11-16/whir_auth && python3 -B relation_v2_sparse.py receipts/hbs14-v2-scaling-receipt.json && python3 -B test_whir_auth.py -v)

# 5. HBS-13, HBS-15, and HBS-16 receipt/economics verification & deterministic bundle check
python3 -B research/hbs-11-16/service/test_service.py -v
python3 -B research/hbs-11-16/settlement/test_settlement.py -v
python3 -B research/hbs-11-16/economics/economics_study.py /tmp/hbs15-check.json
python3 -B research/hbs-11-16/economics/test_economics.py -v
python3 -B research/hbs-11-16/bundle/make.py
```

## License & Qualification Boundaries

- `research/hbs-11-16/` contains zero GPL-3.0 code; external garbled-verifier measurements invoke pinned `zk-rusto-no-bitcoino@c2060240` (`whir-bitvm`, GPL-3.0-only) strictly out-of-tree as an external binary and commit only aggregate JSON measurement receipts.
- **Explicit negative boundaries preserved:** `hardware_qualification = False`, `in_circuit_recursive_whir_verifier_arithmetized = False`, `espressovm_reduced_wrappers_status = "UNVERIFIED"`, `stock_core_enforces_pq_or_hbs = False`, and finite tests never grant production cryptographic security qualification.
