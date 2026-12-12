# Authenticated Statefulness for Compact Post-Quantum Bitcoin Authorization

Research draft · 12 December 2026 · HBS-11 through HBS-16 (extending HBS-05 through HBS-10)

## Abstract

We establish the mathematical, cryptographic, distributed-systems, zero-knowledge proof, economic, and Bitcoin-settlement foundations for using EspressoVM as an authenticated statefulness service supporting compact post-quantum hash-based signatures. **First (HBS-11)**, we complete a standalone Lean 4.19.0 kernel-checked formalization (`CapacityTheorem.lean`, 57 audited theorems, zero `sorry`, zero compiler-trust axioms, standard axioms only) of the exact joint signing and verification capacity theorem $A(n,S,V) = [z^V]\prod_{i=1}^n (1 + \dots + z^{a_i^*})$ over arbitrary finite chain-cap products and antichains, including constructive rectangle-peeling symmetric chain decomposition, rank crossing, coefficient balancing, exact attainability, the stars-and-bars projection bound, 32-chain necessity at $S=V=240$, all seven exact integer minima, and the full-domain **402-byte** (20-chain, $S=1{,}063, V=1{,}200$) and **338-byte** (16-chain, $S=3{,}152, V=3{,}200$) direct-rank profiles. **Second (HBS-12)**, we establish explicit Classical ROM and adaptive multi-user QROM security games (revised and signed off `SOUND_AFTER_REVISIONS` under independent adversarial cryptanalytic review), proving that 16-byte / 128-bit profiles fall strictly short of 128-bit concrete classical multi-user ROM and 96/128-bit concrete QROM (402 B achieves 123.3/119.1 b classical $\mu\le 2$, 60.4/55.6 b QROM; 338 B achieves 123.3/117.4 b classical $\mu\le 2$, 60.4/53.9 b QROM), identifying a critical cross-profile same-seed chain-overlap hazard and grinding counter non-minimality, confirming the 293-byte profile's $2^{116.60}$ cardinality trade-off, and computing exact revised direct-rank candidates (**502–582 B** for strict $\ge 128$-bit multi-user classical ROM; **1,186–1,442 B** for strict $>96$-bit concrete QROM / ~125-bit tight QROM on unmodified SHA-256). **Third (HBS-13)**, we execute a live multi-process PBFT-style ordered authorization service with real NIST FIPS 204 ML-DSA-44 authentication across certified dual-quorum committee reconfigurations `4/3/1 -> 7/5/2 -> 10/7/3` (26 ordered commits, 22/22 adversarial controls passing), exercising irreversible 16- and 64-leaf leases with restricted leaf-specific key material, distinct strict-cancellation vs relaxed-retirement receipts, equivocation fraud proofs, and stale-snapshot quarantine against simulated monotonic NV storage (`hardware_qualification = False`). **Fourth (HBS-14)**, we implement and verify a dedicated KoalaBear R1CS **Spartan-WHIR** proof system for the exact `HBS14/v1` SHA-256 fixed-grant relation (768k constraints, ~175–182 ms proving, 441–484 KB proofs at 100/116-bit security, 27/27 negative controls rejected, real ML-DSA-44 split verifier vs in-circuit 256-bit Poseidon2 WOTS auth arm), scale an authenticated depth-13 Poseidon2-24 sparse-map circuit (`HBS14/sparse/v2`, bit-exact against an independent Python oracle) monotonically through $B=256$ (6.31M constraints, 1.35 s prove at 116 b, 549 KB) and via binary-tree chunked proofs through $B=8{,}192$ (explicitly distinguishing external tree verification from in-circuit recursion), measure exact garbled-verifier costs via external `whir-bitvm`, and verify bit-exact RTX 5080 CUDA WHIR-primitive acceleration (`504.7x` NTT at $2^{22}$, `615.1x` Poseidon2 Merkle at $2^{20}$). **Fifth (HBS-15)**, we evaluate matched 10,000-wallet lease economics and extend the `397.18 B/item` ($B=256$) batch benchmark to proof-backed and shared-wallet workloads. **Sixth (HBS-16)**, we execute disposable network-isolated Bitcoin Core 31.1 regtest controls proving live ECC bypass of host-gated P2WPKH, live SegWit v2 relay-rejection vs anyone-can-spend consensus acceptance, live destination redirection on pure hash-lock P2WSH, a four-rule ECC retirement matrix, and experimental native-PQ weights (968 WU @ 402 B; 904 WU @ 338 B vs 8,358 WU SLH-DSA), strictly preserving `UNVERIFIED` on reduced EspressoVM/PQSB wrappers.

---

## 1. Epistemic Boundaries and Campaign Architecture

Every workstream in HBS-11–16 strictly separates six distinct categories of evidence that must never be conflated:
1. **Functional verification and negative controls** (synthetic public fixtures, regtest spends, mutation suites): establish encoding correctness and catch implementation flaws; they **never** grant cryptographic security qualification.
2. **Machine-checked combinatorial capacity (HBS-11)**: proves the exact maximum antichain size in the fixed product of independent finite hash chains model (one word per label, forward-only hashing); it does **not** prove cryptographic unforgeability or a general lower bound on post-quantum signatures.
3. **Analytical ROM/QROM security reductions (HBS-12)**: quantify concrete classical and quantum advantage bounds conditional on idealized hash models and the at-most-once leaf-use invariant; they remain open to independent human cryptanalysis of concrete SHA-256 properties.
4. **Software-enforced monotonic statefulness (HBS-13)**: enforces ordered PBFT consensus and simulated out-of-band NV counters across real OS processes; physical TPM 2.0 / HSM hardware qualification remains **`False`**.
5. **Transition-validity SNARKs vs authoritative ordering and recursion (HBS-14)**: Spartan-WHIR proofs establish only valid state-transition computation for a fixed `scope` and statement digest; authoritative root ordering, data availability, and signer quiescence remain external, and `HBS14/sparse/v2` binary-tree fold nodes verify algebraic root continuity with external constituent proof checks (`in_circuit_recursive_whir_verifier_arithmetized = False`).
6. **Stock Bitcoin Core 31.1 consensus vs experimental native-PQ comparators (HBS-16)**: stock Bitcoin Core does not enforce external HBS services or SegWit v2 PQ signatures; EspressoVM/PQSB reduced P2WSH wrappers remain **`UNVERIFIED`**.

Gate 0 replayed all final-parent (`research/hbs-05-10`, `Bounds.lean`, 15 unit tests, `joint/study.py`, `joint/direct.py`, `bundle/make.py`), HBS-04 Linux WSL2 regression (55/55 unit tests, 3 receipts, bundle check), pinned `EspressoVM@07cb0048` (25/25), pinned `shrincs-bip@4a01ad55` (18/18), and prepared `scd.py` / `relation.py` finite gates with 100% pass before campaign execution.

---

## 2. HBS-11: Complete Kernel-Checked Joint Capacity Theorem

In the fixed product-of-chains model, chain $i \in \{0,\dots,n-1\}$ has integer cap $a_i \ge 0$, a word $x \in \prod_i [0, a_i]$ encodes remaining verification steps $|x| = \sum_i x_i \le V$ and signing steps $\sum_i a_i - |x| \le S$, and forward-only hashing forces any encoding relying on chain incomparability to be an antichain (`Antichain A`).

### 2.1 General Theorem (`research/hbs-11-16/lean/CapacityTheorem.lean`)

Using **Lean 4.19.0 core + `Std` only** (zero Mathlib, zero external packages, zero `sorry`, zero `native_decide` / `Lean.ofReduceBool` / `Lean.trustCompiler`), we formalize and kernel-verify the complete theorem across **57 audited declarations**:

- **Definition & Symmetry:** `coeff caps r` (exact polynomial rank coefficient $[z^r]\prod_i(1+\dots+z^{a_i})$), `balanced n T` ($\lfloor T/n \rfloor$ and $\lfloor T/n \rfloor + 1$ caps summing to $T$), `capacity n S V = coeff (balanced n (S + V)) (min S V)`, and `capacity_eq_verify` (`capacity n S V = coeff (balanced n (S + V)) V`).
- **Orientation, Complementation & Extension (`feasible_orient_and_extend`):** Any nonempty feasible antichain `Feasible caps S V A` implies `caps.sum ≤ S + V`; complementing every word when $S < V$ preserves `InProd`, `Antichain`, and cardinality while orienting all ranks to $\le m = \min(S,V)$; extending the first cap to total sum $S + V$ embeds `A` as a rank-$\le m$ antichain in a product of total height $S + V$.
- **Constructive Rectangle-Peeling SCD (`peelStep`, `peelChain`, `scd`, `scd_properties`):** By structural induction on `caps`, every finite cap product admits a constructive partition into disjoint, saturated, pairwise-comparable symmetric chains (`lo + hi = caps.sum`, `(scd caps).flatten.Nodup`, exact membership `InProd caps`). Every symmetric chain meeting rank $\le m$ crosses rank $m$ whenever $2m \le \text{caps.sum}$ (`scd_rank_crossing`), giving `scd_antichain_bound : A.length ≤ coeff caps m`.
- **Convolution & Coefficient Balancing (`coeff_perm`, `coeff_two_balance`, `sumSq_balance_lt`, `coeff_le_balanced`):** Replacing any cap pair $(a, b)$ with $a + 2 \le b$ by $(a+1, b-1)$ strictly decreases $\sum a_i^2$ while adding $z^{a+1} + \dots + z^{b-1}$ to the two-factor generating polynomial; nonnegativity of remaining factors proves `∀ caps r, coeff caps r ≤ coeff (balanced caps.length caps.sum) r`.
- **Attaining Antichain & Exactness (`rankWords`, `joint_capacity_upper`, `joint_capacity_attained`, `joint_capacity_exact`):** Taking all words of rank $V$ in `balanced n (S + V)` attains `capacity n S V` with exact signing work $S$ and verification work $V$. Monotonicity in $S$, $V$, and dimension $n$ (via zero-cap embedding `joint_capacity_upper_le_dim`), plus the sign-unbounded stars-and-bars projection bound `feasible_stars_and_bars_bound : A.length ≤ choose (V + n - 1) (n - 1)`, are proved in full generality.

### 2.2 Pure-Kernel Concrete Certifications & Differential Verification

To certify large 128-bit combinatorial counts inside the Lean kernel **without** `native_decide`, we prove a pure-`Nat` grouped inclusion-exclusion evaluator `gieFast` equal to `capacity n S V` for all $n \ge 1$ (`capacity_eq_gieFast`, via backward-difference / prefix-sum commutation, binomial expansion, and the hockey-stick identity) and verify every concrete theorem by kernel reduction (`check_lean.py`, 36.3 s kernel check, observed axioms strictly `["Classical.choice", "Quot.sound", "propext"]`):

| Certified Instance (`ExactMinSign` / Profile) | Target $M$ | Min Sign $S^*$ | Capacity at $S^* - 1$ ($< M$) | Attained Capacity at $S^*$ ($\ge M$) |
| :--- | :---: | :---: | :---: | :---: |
| 32-chain baseline `(32, 240, 240)` (`baseline_eq_capacity`) | $M_{\mathrm{ref}}$ | 240 | `cap(31,240,240) = 792,281,...` ($< M_{\mathrm{ref}}$) | `5,181,241,160,064,611,531,897,369,560,287,267,312` |
| Case 1: `(n=31, V=240)` (`min_sign_case1`) | $M_{\mathrm{ref}}$ | **277** | `5,022,189,794,818,786,253,005,213,467,532,393,617` | `5,252,941,492,560,233,465,370,525,654,984,269,577` |
| Case 2: `(n=20, V=835)` — 404 B threshold (`min_sign_case2`) | $M_{\mathrm{ref}}$ | **985** | `5,140,825,547,383,502,102,877,824,989,743,984,670` | `5,182,193,840,560,693,000,439,807,710,448,615,436` |
| Case 3: `(n=16, V=2040)` (`min_sign_case3`) | $M_{\mathrm{ref}}$ | **3,079** | `5,178,208,585,243,836,480,903,304,040,921,606,336` | `5,185,656,903,598,308,835,380,233,715,582,208,280` |
| Case 4: `(n=32, V=300)` (`min_sign_case4`) | $2^{128}$ | **259** | `326,633,023,653,676,761,846,611,690,596,005,987,311` | `348,370,781,182,947,612,498,204,107,031,868,650,773` |
| Case 5: `(n=31, V=300)` (`min_sign_case5`) | $2^{128}$ | **295** | `334,723,554,645,473,371,442,205,886,680,518,959,112` | `351,342,982,080,965,444,027,247,943,453,634,027,096` |
| **Case 6: `(n=20, V=1200)` — 402 B direct (`min_sign_case6`)** | $2^{128}$ | **1,063** | `337,935,561,221,661,412,030,389,645,846,826,396,041` | `341,306,924,093,215,745,910,409,056,036,014,841,986` |
| **Case 7: `(n=16, V=3200)` — 338 B direct (`min_sign_case7`)** | $2^{128}$ | **3,152** | `339,593,675,746,414,633,711,107,143,621,096,674,700` | `340,414,645,318,999,661,536,974,338,398,391,710,235` |

`DifferentialCheck.lean` cross-validates Lean's `scd`, `coeff`, `rankWords`, and `gieFast` chain-by-chain against `scd.py` across all 340 prepared products (`11,110` words, `6,190` crossings, `2,218` coefficients), 7 explicit zero-cap products (`34` words), 180 small-grid budgets, and 20 large targets + transposes (`168` asymmetric checks).

---

## 3. HBS-12: Classical ROM and Adaptive Multi-User QROM Security Bounds

Full derivations, live `shrincs.py` instrumentation, 120-digit `Decimal` evaluations, and the independent adversarial cryptanalytic review (`SOUND_AFTER_REVISIONS`) are recorded in [`security/security_report.md`](security/security_report.md), [`security/independent_review.md`](security/independent_review.md), [`security/security_bounds.py`](security/security_bounds.py), and [`security/test_security.py`](security/test_security.py) (14/14 tests passing, including mechanical table-to-receipt parity enforcement).

### 3.1 Real-Code Cryptographic Audit Findings

Direct instrumentation against pinned `shrincs.py@4a01ad55`, `compact_cached.py`, `joint/direct.py`, and `restricted.py` verified pairwise separation of all 12 `ADRS` types (`0..6` stateless vs `16..22` stateful) and all 5 block-0 padding namespaces, while exposing four concrete engineering hazards:
1. **Cross-profile same-seed catastrophic chain overlap:** `WotsCPrf` and `WotsCHash` omit chain width, chain count, radices, and profile identifiers. Sharing a 48-byte seed across any two profiles at equal `(shape, depth)` produces **byte-identical chain starts and intermediate nodes** (verified live across 4-bit ref, 402 B direct-20, and 338 B direct-16). Binding `ctx = profile + pk` into `H_msg_sf` does *not* prevent this; profile-domain-separated seed KDFs or profile-bound `ADRS` are mandatory.
2. **Grinding counter non-minimality breaks unique-encoding SUF-CMA:** `wots_c_pubkey_from_sig` never verifies counter minimality, accepting $\approx 998$ (404 B / 596 B) or $\approx 6{,}207$ (293 B) valid counters on identical $(pk, M, \mathrm{ctx}, \mathrm{leaf}, R)$ (verified live). Direct-rank fixes $c=0$ implicitly and strips the counter field, restoring unique canonicality per $(pk, M, \mathrm{ctx}, \mathrm{leaf}, R)$ modulo `F/T_sf/H` SPR and eliminating signing failures (`0` exhaustion probability).
3. **`direct.py` label truncation:** `joint/direct.py:35` reuses `H_grind(..., 0)[:16]`, capping $L_{\mathrm{label}} = 128$ bits even though SHA-256 natively outputs 256 bits. Widening to $L_{\mathrm{label}} \in \{160, 192, 256\}$ costs zero additional `H_grind` compressions.
4. **Restricted leaf PRF & hybrid ceiling:** `restricted.py:22` derives per-leaf `random_key` via unsalted `HMAC(sk_prf, ...)` sharing `PRF_msg_sl`'s `0x00^48` pad namespace (enabling multi-target `sk_prf` search upon device compromise unless salted with `pk_seed` + profile), and any active SHRINCS hybrid verifier inherits the 16-byte stateless SLH-DSA branch ceiling ($\varepsilon_{\mathrm{FORS},1}(2^{40}) = 2^{-130.24}$, multi-user $\min(U, Q_{\mathrm{sl,tot}}/Q_{\mathrm{sl}})\,\varepsilon_{\mathrm{FORS},1}$) unless co-upgraded.

### 3.2 Concrete Security Frontier (Post-Audit Exact Squared-Amplitude QROM & Full MAXDEPTH)

Under the at-most-once leaf-use invariant, Game 1 (Classical ROM) and Game 2 (Adaptive Multi-User QROM, using the exact squared-amplitude O2H / compressed-oracle bound $\varepsilon_{\mathrm{kg}} + (\alpha q_h + \beta\sqrt{q_h} + \gamma)^2$ that preserves all cross terms, adaptive chain suffix reprogramming $\Delta_{\mathrm{chain}}^{\mathrm{tight}} = 2\sqrt{\mu Q_{\mathrm{tot}} q_h / N_B}$, and quadratic-$L_{\max}^2$ sequential-O2H modular chains $\Delta_{\mathrm{chain}}^{\mathrm{mod}} = 2(L_{\max}-1)q_h\sqrt{\mu/N_B}$) establish exact concrete Micciancio–Walter bits at `global_multi_user` ($U=2^{32}, Q_s=2^{10}, Q_{\mathrm{tot}}=2^{40}$, stateful-only):

| Profile (`wire h=4`, $L_{\max}$) | CL ROM Strict / $\mu\le 2$ Tight / $\mu\le 2$ Mod | QROM Single Tight / Mod-$L_{\max}^2$ | QROM MU ($\mu\le 2$) Tight / Mod-$L_{\max}^2$ | MAXDEPTH Phys. Gates ($\log_2 G$, $D_{\max}=2^{40}/2^{64}/2^{96}$, Tight \| Mod) |
| :--- | :---: | :---: | :---: | :--- |
| **402 B direct-20** ($L_{\max}=114$) | 65.00 / **123.30** / **119.10** | 60.94 / 56.13 | **60.44** / **55.63** | `100.9 / 86.9 / 78.4` \| `100.0 / 77.3 / 73.6` |
| **338 B direct-16** ($L_{\max}=397$) | 65.00 / **123.30** / **117.35** | 60.94 / 54.36 | **60.44** / **53.86** | `100.9 / 86.9 / 78.4` \| `97.3 / 73.7 / 71.9` |
| **404 B threshold** ($L_{\max}=91$) | 65.00 / 123.30 / 119.41 | 60.94 / 56.45 | 60.44 / 55.95 | `100.9 / 86.9 / 78.4` \| `100.4 / 78.0 / 74.0` |
| **293 B 10-bit pad** ($L_{\max}=1023$) | 65.00 / 123.30 / 115.99 | 60.94 / 53.00 | 60.44 / 52.50 | `100.9 / 86.9 / 78.4` \| `94.5 / 71.0 / 70.5` |
| **596 B 4-bit ref** ($L_{\max}=15$) | 65.00 / 123.30 / 121.64 | 60.94 / 58.95 | 60.44 / 58.45 | `100.9 / 86.9 / 78.4` \| `102.3 / 83.2 / 76.6` |
| *Pure 16 B SHA-256 attack floor* | — | *(64.0 Grover)* | *(64.0 Grover)* | *`118.0 / 94.0 / 82.0` vs Jaques20 AES-128 `116.8 / 92.8 / 82.2`* |

**Negative result preserved:** Neither 402 B nor 338 B meets 128-bit concrete multi-user classical ROM, 96-bit concrete QROM, or 128-bit concrete QROM. At $D_{\max}=2^{40}$, solving the full depth-capped equation retains unattenuated adaptive reprogramming ($\beta\sqrt{q_{\mathrm{tot}}}$), placing provable ceilings 15.9–19.5 bits below Jaques et al. AES-128 even though the pure single-target SHA-256 attack floor (`118.0 / 94.0 / 82.0`) matches AES-128 within 0.2–1.2 bits. The **293 B** profile is confirmed as an experimental trade-off: reachable codebook shrinks to $2^{116.60}$ ($-5.36$ b vs 596 B / 404 B), 2-byte counters fail catastrophically ($\Pr[\text{fail}_1] \approx 2^{-34.99}$), forcing a 3-byte counter fork, $L_{\max}=1{,}023$ lowers modular QROM to 52.50 b, and verification takes 6,651 links ($5.54\times$ 402 B).

### 3.3 Revised Direct-Rank Parameter Candidates (Unmodified SHA-256, $U=2^{32}, Q_{\mathrm{tot}}=2^{40}$)

| Candidate Tier ($n_B / n_{\mathrm{seed}} / L_{\mathrm{label}}$) | $n$ | $V$ | $L_{\max}$ | Wire $h=4 / 8 / 10$ (B) | $\Delta$ vs 402 B ($h=4$) | CL MU Strict / $\mu_2$-Mod | QROM MU Tight / Mod-$L_{\max}^2$ | Target Met |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **T1:** `16B / 24B / 128b` | 20 | 1,125 | 113 | `402 / 466 / 499` | $+0$ | 120.1 / 119.1 | 60.4 / 55.6 | Eliminates 65 b `pk_seed` cliff at +0 B sig (+8 B PK) |
| **T2:** `20B / 24B / 160b` | **20** | 3,638 | 364 | **`502 / 582 / 623`** | **$+100$** | **129.0 / 149.5** | 76.9 / 70.5 | **Strict $\ge 128$ b CL MU (compact)** |
| **T2:** `20B / 24B / 160b` | **24** | 1,563 | 131 | **`582 / 662 / 703`** | **$+180$** | **129.0 / 150.9** | 76.9 / 71.9 | **Strict $\ge 128$ b CL MU (< 596 B ref!)** |
| **T4:** `24B / 32B / 192b` | 32 | 1,210 | 76 | `890 / 986 / 1035` | $+488$ | 184.6 / 183.6 | 92.9 / 88.7 | ~93 b tight QROM, matches 402 B verify links |
| **T5:** `32B / 32B / 256b` | **32** | 5,111 | 320 | **`1186 / 1314 / 1379`** | **$+784$** | **193.0 / 221.7** | **124.8 / 118.7** | **Strict $>96$ b concrete QROM (even mod-$L_{\max}^2$)** |
| **T5:** `32B / 32B / 256b` | **40** | 1,948 | 98 | **`1442 / 1570 / 1635`** | **$+1040$** | **193.0 / 221.7** | **124.8 / 120.3** | **Recommended full SHA-256 QROM candidate** |

Clearing strict $\ge 128.0$-bit unbounded-depth concrete QROM *after* Zhandry's $8\times$ constant at $n=40$ requires an XOF/SHA-512 with $n_B \ge 33\text{ B}$ (tight: 128.84 strict / 128.34 $\mu_2$) or $n_B \ge 35\text{ B}$ (modular-$L_{\max}^2$: 131.74 strict; 34 B yields 127.94 strict).

---

## 4. HBS-13: Ordered PBFT Service and Protected 16/64-Leaf Signing Leases

In [`service/ordered_bft_service.py`](service/ordered_bft_service.py) (`hbs13-service-receipt.json`, `test_service.py` 5/5 passing), we replace the prior trusted serial handover barrier with a live multi-process **3-phase PBFT-style ordered authorization service** (`PRE-PREPARE -> PREPARE -> COMMIT` + view-change carrying highest `PrepareCert` + dual-quorum certified reconfiguration), authenticated end-to-end with real **NIST FIPS 204 ML-DSA-44** (`pk = 1,312 B`, `sig = 2,420 B`) across three live committee epochs:

| Epoch / Committee ($N / Q / f$) | Ordered Commits | Mean Commit Wall (ms) | Max Commit Wall (ms) | Cert Verify (ms) | Quorum Commit Sigs (B) | Avg Replica SQLite (B) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Epoch 1:** `N=4, Q=3, f=1` | 18 | **191.60** | 301.23 | 24.17 | 7,260 | 387,072 |
| **Epoch 2:** `N=7, Q=5, f=2` | 4 | **384.22** | 618.75 | 45.90 | 12,100 | 188,416 |
| **Epoch 3:** `N=10, Q=7, f=3` | 4 | **456.00** | 556.71 | 72.22 | 16,940 | 36,864 |

**Live lease & adversarial controls (`22/22` passed):**
- **Irreversible 16-leaf (402 B direct-20, 336 B restricted secrets/leaf) and 64-leaf (338 B direct-16, 272 B restricted secrets/leaf) leases:** Provisioned strictly with per-leaf chain starts, per-leaf PRF key, and depth-7 Merkle auth paths (`112 B`); neither master `sk_seed` nor master `sk_prf` ever enters the signing device. Out-of-range signing is rejected; overlapping or abandoned-leaf re-allocation is permanently rejected across all three epochs.
- **Strict cancellation vs relaxed irreversible retirement:** `strict_cancel_leaf` succeeds only on non-pending leaves (`strict_cancellation` receipt: `blocks_cached_replay = True`, `retracts_previously_issued_signature = False`) and is **refused** at both PBFT committee and signer when a leaf is `pending` (uncertain crash/in-flight state). `relaxed_retire_leaf` permanently consumes the uncertain pending leaf (`relaxed_irreversible_retirement` receipt: `permanently_consumed = True`, `promises_inflight_cancellation = False`) so recovery advances safely to independent fresh leaf 2.
- **Byzantine & reconfiguration safety:** Competing proposals at identical sequence number fail to reach quorum; real ML-DSA-44 equivocation fraud proofs verify independently; PBFT view-change (`view 0 -> 1`) preserves the highest prepared command; partial revocation (`< Q`) fails and heals cleanly; stale SQLite snapshot rollback on replica 0 is quarantined on restart against the out-of-band `SimulatedMonotonicCounterBackend` while the remaining $Q=3$ replicas preserve liveness and execute `freeze_epoch`; interrupted handover with partial new quorum (`3 < 5`) is rejected; cross-epoch delayed certificates/votes are rejected at both the Epoch-2 committee and fenced signer; all 10 Epoch-3 OS replicas converge to identical `state_root` and `journal_head`.
- **Hardware prerequisites & explicit negative boundary:** Read-only platform enumeration confirms `Trusted Platform Module 2.0`, `AMD PSP 11.0 Device`, and `Microsoft Pluton security processor` on the host, while unprivileged execution has zero access to disposable TPM 2.0 NV handles or a FIPS 140-3 HSM (`probe_mode = READ_ONLY_ZERO_DEVICE_WRITES`, **`hardware_qualification = False`**). Physical non-clonability requires hardware-enforced monotonic NV counters bound to every vote/sign before egress, non-exportable leaf custody, attested firmware/config PCRs, and power-loss atomic counter-increment-before-sign.

---

## 5. HBS-14: Dedicated Spartan-WHIR Authorization Circuit, Scaling, Garbled Verifier, and GPU Primitives

### 5.1 Exact `HBS14/v1` SHA-256 Circuit (`whir_auth/src/hbs14_v1.rs`, `hbs14-v1-receipt.json`)

We implement a real KoalaBear ($p = 2^{31} - 2^{24} + 1$) R1CS circuit over unmodified pinned `spartan-whir@14d6da42` + `Plonky3@458ef546` matching `research/hbs-11-16/relation.py` **bit-for-bit** across all three sequential capacity-8 transitions (exact SHA-256 via wrap-free two-16-bit-limb addition, shared 4-block state prefix optimization, 25 SHA-256 blocks per transition, 65 public field elements):

| Transition (`HBS14/v1`) | Constraints / Vars / NNZ | 100b DirectSparse (Prove / Ver / Size) | 116b DirectSparse (Prove / Ver / Size) | Full-ZK 100b / In-Circuit WOTS 100b |
| :--- | :---: | :---: | :---: | :--- |
| **T1** (`B=2`, device, genesis) | `768,160 / 752,417 / 4.27M` | `175.3 ms / 151.6 ms / 441,451 B` | `173.7 ms / 143.3 ms / 483,003 B` | WOTS: `1,147,533 cons, 679.0 ms, 559,367 B` |
| **T2** (`B=1`, device, chained) | `760,628 / 745,025 / 4.22M` | `179.8 ms / 148.4 ms / 441,163 B` | `181.1 ms / 150.7 ms / 483,739 B` | **Full-ZK:** `213.0 ms / 182.9 ms / 1,074,280 B`; WOTS: `362.8 ms, 559,367 B` |
| **T3** (`B=2`, owner retire, chained) | `768,160 / 752,417 / 4.27M` | `179.9 ms / 145.3 ms / 441,099 B` | `182.1 ms / 149.2 ms / 483,611 B` | WOTS: `1,147,533 cons, 794.9 ms, 558,951 B` |

- **Negative controls & backend security ceiling:** All **27** circuit/ABI negative controls (all 24 prepared `relation.py` mutations including stale roots, substituted identities, changed intents/order, reopen used/retired leaves, role swaps, revoked grant, plus `revoked_even_with_recomputed_statement`, `invalid_op_3`, `idle_nonzero_digest`) fail R1CS satisfaction; cross-step proof substitution (`T1` proof on `T3` statement), wrong public inputs, and mutated instances fail Spartan-WHIR verification; requesting 128-bit security deterministically fails with `SecurityAboveMaximum` (`MAX_SECURITY_BITS = 123`).
- **Split verifier vs in-circuit authentication (`split-verifier-receipt.json`):** The external split verifier validates real **ML-DSA-44** owner grant provenance, actor statement signature, and $N=4/Q=3$ committee quorum ordering signatures (`12,100 B` auth bytes, `56.9–95.2 ms` verify, **10/10** negative controls rejected) over the exact SHA-256 statement proved by Spartan-WHIR (`205–240 ms` total verify). The in-circuit arm adds a 256-bit Winternitz ($w=4$, 133 chains, 466 Poseidon2 permutations, `+379,373` constraints) signature verifier bound to `scope.ids[5/6]`, rejecting forged signatures, wrong actor keys, and replayed step-1 WOTS at step 3, while still leaving authoritative root ordering and data availability external.

### 5.2 Authenticated Sparse-Map Scaling (`HBS14/sparse/v2`, $B = 1 \dots 8{,}192$)

Replacing fixed-capacity SHA-256 scanning with a depth-13 KoalaBear **Poseidon2-24** sparse Merkle map (`capacity = 8,192`, arbitrary non-genesis previous root, binary Merkle batch root, bit-exact cross-checked by independent Python oracle `relation_v2_sparse.py`, 10/10 sparse + fold-continuity negative controls rejected) yields exact direct monolithic and binary-tree chunked scaling (`hbs14-v2-scaling-receipt.json`):

| Batch $B$ | Mode | Constraints / Proofs | 100b Prove / Ver / Proof Bytes | 116b Prove / Ver / Proof Bytes | Peak RSS |
| :---: | :--- | :---: | :---: | :---: | :---: |
| **1** | Direct monolithic | `30,455` (1 proof) | `28.1 ms / 10.8 ms / 63,268 B` | `26.3 ms / 9.8 ms / 70,012 B` | `50.2 MiB` |
| **16** | Direct monolithic | `399,845` (1 proof) | `748.9 ms / 95.0 ms / 300,815 B` | `107.2 ms / 111.0 ms / 377,087 B` | `536.1 MiB` |
| **32** | Direct monolithic | `793,861` (1 proof) | `192.4 ms / 198.1 ms / 441,259 B` | `196.1 ms / 205.5 ms / 483,451 B` | `1.06 GiB` |
| **64** | Direct monolithic | `1,581,893` (1 proof) | `574.8 ms / 363.6 ms / 559,271 B` | `366.4 ms / 516.3 ms / 639,223 B` | `2.09 GiB` |
| **256** | Direct monolithic | **`6,310,085`** (1 proof) | **`2.11 s / 1.43 s / 402,012 B`** | **`1.35 s / 1.47 s / 549,480 B`** | `8.30 GiB` |
| **64** | Chunked tree (`leaf=32`) | 2 leaves + 1 fold (`8,202` cons) | `wall 4.76 s / root 55,576 B / tree 936 KB` | `wall 5.31 s / root 61,488 B / tree 1.03 MB` | `8.30 GiB` |
| **256** | Chunked tree (`leaf=32`) | 8 leaves + 7 folds | `wall 17.06 s / root 56,760 B / tree 3.92 MB` | `wall 20.87 s / root 62,192 B / tree 4.30 MB` | `8.30 GiB` |
| **1,024** | Chunked tree (`leaf=32`) | 32 leaves + 31 folds | `wall 63.84 s / root 56,792 B / tree 15.85 MB` | `wall 90.95 s / root 62,032 B / tree 17.40 MB` | `8.30 GiB` |
| **8,192** | Chunked tree (`leaf=32`) | 256 leaves + 255 folds | **`wall 580.7 s / root 55,736 B / tree 127.3 MB`** (`root ver 6.08 ms`) | **`wall 716.0 s / root 61,168 B / tree 139.6 MB`** (`root ver 4.67 ms`) | `8.30 GiB` |

**Recursion honesty boundary:** As in the historical comparator, `HBS14/sparse/v2-fold` nodes prove algebraic state-root continuity and batch-tree folding while constituent leaf and fold Spartan-WHIR proofs are verified **externally** (`in_circuit_recursive_whir_verifier_arithmetized = False`). Genuine single-proof recursion requires arithmetizing the WHIR verifier inside each fold node.

### 5.3 External Garbled-Verifier Measurements & RTX 5080 CUDA WHIR Primitives

**External `whir-bitvm` streaming garbled-verifier measurements (`hbs14-garbled-verifier-receipt.json`, invoked strictly out-of-tree via pinned GPL-3.0 `zk-rusto-no-bitcoino@c2060240`, zero GPL code vendored):** We evaluate the actual `HBS14/sparse/v2-fold` outer proofs (`num_cons = 16,384` padded, `nnz = 60,860`) end-to-end through both `ExecuteMode` (honest accept, tampered proof reject, wrong public input reject) and concurrent streaming `GarbleMode + EvaluateMode` (`AesCcrGateHasher`, 16-byte half-gate ciphertexts, exact 1:1 ciphertext-to-non-free-gate parity), alongside `ExactTemplateCountContext` on `sparse_b1_100b`:

| Verifier Circuit (`DirectSparse`) | Non-Free Gates | Free Gates | `direct_sparse_matrix_closing` Share | One-Time Garbled Ciphertexts | `ExecuteMode` Wall | Streaming `Garble+Eval` Wall (Peak RSS) | Controls |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| *Historical toy trade fold (`v6`, 32 cons)* | *76.17M* | *199.00M* | *~0.1%* | *1.135 GiB* | *—* | *6.93 s (260 MiB)* | *No hashes* |
| **HBS-14 `fold_100b`** (100b, 16k cons) | **3,144.18M** | 8,148.62M | **2,026.98M (64.5%)** | **46.852 GiB** (`50.31 GB`) | `455.13 s` | **`744.95 s`** (`4.22M NF/s`, `3.98 GiB`) | Honest ACCEPT; tampered & wrong-PI REJECT |
| **HBS-14 `fold_116b`** (116b, 16k cons) | **3,258.03M** | 8,444.68M | **2,026.98M (62.2%)** | **48.548 GiB** (`52.13 GB`) | `537.48 s` | **`748.52 s`** (`4.35M NF/s`, `3.89 GiB`) | Honest ACCEPT; tampered & wrong-PI REJECT |
| **HBS-14 `sparse_b1_100b`** (template count, 32k cons) | **6,316.27M** | 16,398.22M | **5,074.37M (80.3%)** | **94.120 GiB** (`101.06 GB`) | — | *(template-counted, 18 templates)* | `direct_sparse` dominates |

**Engineering finding:** Replacing toy arithmetic (32 constraints) with real cryptographic Poseidon2-24 root/statement hashing (`fold_100b`/`fold_116b`, 8,202 constraints) increases DirectSparse garbled-verifier gates **$41.3\times$–$42.8\times$**, with **62.2%–80.3%** consumed solely by `direct_sparse_matrix_closing`. Streaming garbling still holds peak RAM under **4.0 GiB** while streaming **52.1 GB** of half-gate ciphertexts with exact tamper rejection, confirming quantitatively that **SPARK (`MatrixClosingMode::Spark`, $O(\log N)$ matrix closing)** or arithmetized in-circuit WHIR recursion is needed before practical BitVM3 garbled verification of large SHA-256 or multi-event sparse circuits.

**RTX 5080 CUDA WHIR-primitive acceleration (`hbs14-gpu-cuda-receipt.json`, scheduled via `vramorama run`):** Stand-alone CUDA kernels (`sm_89`, peak device VRAM `1,280.75 MiB`) operating on exact Plonky3 KoalaBear WHIR primitives achieve bit-exact CPU parity:
- **KoalaBear NTT ($2^{22} = 4.19\text{M}$ elements):** `0.7245 ms` GPU kernel (`3.64 ms` incl. H2D+D2H) vs `365.6 ms` CPU-1T (**`504.65x`** kernel speedup; `bit_exact_cpu_match = True`, `roundtrip_intt_ok = True`).
- **Poseidon2-16 Merkle tree ($2^{20} = 1.05\text{M}$ leaves):** `1.8723 ms` GPU kernel (`4.74 ms` total) vs `1,151.7 ms` CPU-1T (**`615.13x`** kernel speedup; `bit_exact_root_match = True`).
- **22-bit PoW grinding ($4.19\text{M}$ candidates):** `4.983 ms`, **`841.68 Mhash/s`**, `cpu_verified = True`.
- *Honesty boundary:* Full end-to-end proofs in `hbs14-v1/v2` receipts execute on unmodified pinned CPU Rayon `spartan-whir` (`0 MiB` VRAM); the CUDA kernels measure the underlying WHIR algebraic bottlenecks on the RTX 5080.

---

## 6. HBS-15: Measured Lease and Proof-Backed Batch Economics

In [`economics/economics_study.py`](economics/economics_study.py) (`hbs15-economics-receipt.json`, deterministic SHA-256 `59f06ef6...`, `test_economics.py` 3/3 passing), we strictly separate **MEASURED** service/proof/settlement figures (imported directly from HBS-13, HBS-14, HBS-16, and parent HBS-05–10 receipts) from **MODELED** 10,000-wallet Monte Carlo workloads (`seed = 20261212`, SHA-256 per-scenario sub-seeds, 369,289 total attempted spends, 2% transient committee outage rate, 256-leaf key budget).

### 6.1 Per-Signature Coordination vs Irreversible 16-, 64-, and 256-Leaf Leases (`5%` Device Loss)

| Committee / Profile | Mode | Latency p50 / p95 / p99 (ms) | Service BW (B/spend) | Cluster SQLite (B/spend) | Signer Mem (B) | Outage Avail. (%) | Churn / Total Stranded (%) | Stateless Fallback (%) | Eff. Mean Sig (B) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`N=4/Q=3`, 402 B** | Per-sig | `218.56 / 246.69 / 249.18` | `38,626.2` | `168,632.0` | `464` | `98.02%` | `0.00 / 0.00` | `1.976%` | `570.97` |
| **`N=4/Q=3`, 402 B** | **Lease-16** | **`15.29 / 209.44 / 242.00`** | **`1,903.2`** (`20.3x`↓) | **`6,585.6`** (`25.6x`↓) | `7,424` | **`99.86%`** | `0.85 / 17.34` | **`0.142%`** | `473.55` |
| **`N=4/Q=3`, 402 B** | **Lease-64** | **`15.26 / 15.97 / 232.52`** | **`875.0`** (`44.1x`↓) | **`3,041.3`** (`55.4x`↓) | `29,696` | **`99.93%`** | `2.77 / 54.29` | **`0.076%`** | `470.04` |
| **`N=4/Q=3`, 402 B** | Lease-256 (ctrl) | `15.27 / 33.23 / 226.91` | `685.5` | `2,386.6` | `118,784` | `99.95%` | `3.97 / 85.69` | **`2.580%`** ↑ | `603.02` |
| **`N=10/Q=7`, 338 B** | Per-sig | `476.03 / 535.05 / 540.24` | `76,575.6` | `180,636.9` | `400` | `98.00%` | `0.00 / 0.00` | `1.998%` | `509.40` |
| **`N=10/Q=7`, 338 B** | **Lease-16** | **`50.30 / 579.69 / 668.29`** | **`3,391.7`** (`22.6x`↓) | **`7,068.5`** (`25.6x`↓) | `6,400` | **`99.85%`** | `0.94 / 17.39` | **`0.145%`** | `409.81` |
| **`N=10/Q=7`, 338 B** | **Lease-64** | **`50.18 / 52.52 / 640.71`** | **`1,552.8`** (`49.3x`↓) | **`3,242.8`** (`55.7x`↓) | `25,600` | **`99.93%`** | `2.54 / 54.18` | **`0.079%`** | `406.22` |
| **`N=10/Q=7`, 338 B** | Lease-256 (ctrl) | `50.22 / 68.09 / 626.85` | `1,224.0` | `2,559.5` | `102,400` | `99.95%` | `4.09 / 85.68` | **`2.525%`** ↑ | `537.73` |

**Key economic finding:** 16- and 64-leaf irreversible leases reduce PBFT coordination bandwidth **$20\times$–$49\times$**, cluster SQLite write volume **$25\times$–$56\times$**, median authorization latency **$9.5\times$–$14.3\times$**, and outage-driven stateless fallbacks **$13.8\times$–$26.0\times$**. The 256-leaf control confirms the stranding cliff: allocating an entire 256-leaf tree at once strands **85.7%** of allocated capacity and causes device loss to trigger **2.53%–2.58%** stateless fallback — strictly worse than per-signature coordination (`1.98%–2.00%`).

### 6.2 Extending `397.18 B/item` to Proof-Backed Batches and Shared-Wallet Amortization

Reproducing the exact HBS-05–10 baseline (`397.1758 B/item` at $B=256$, ML-DSA-44 `N=4/Q=3`, committee attestation only, no SNARK) and adding real measured HBS-14 Spartan-WHIR proof bytes yields four distinct accounting views:

| Batch $B$ | Committee-Only `N=4/Q=3` (B/item) | Direct WHIR 100b Full DA+Path (B/item) | Direct WHIR 116b Full DA+Path (B/item) | Standalone 1st Recipient 116b (B) | Non-Recursive Full Tree 100b (B/item, MEASURED) | *If Genuine Recursive Root* 100b / 116b (B/item, MODELED) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1** | `15,082.00` | `78,350.00` | `85,094.00` | `85,098` | — | — |
| **16** | `1,147.00` | `19,947.94` | `24,714.94` | `392,302` | — | — |
| **32** | `710.50` | `14,499.84` | `15,818.34` | `498,699` | — | — |
| **64** | `508.25` | `9,246.86` | `10,496.11` | `654,503` | `15,140.47` | *`1,376.62 / 1,469.00`* |
| **256** | **`397.18`** | **`1,967.54`** | **`2,543.58`** | `564,826` | `15,697.55` | *`618.89 / 640.11`* |
| **1,024** | `417.57` | *(>8 GiB monolithic)* | *(>8 GiB monolithic)* | — | `15,899.86` | *`473.03 / 478.15`* |
| **8,192** | `501.70` | *(>8 GiB monolithic)* | *(>8 GiB monolithic)* | — | `16,038.44` | *`508.50 / 509.16`* |

**Shared-proof amortization across $W$ independent wallets (116-bit real direct Spartan-WHIR proof + own ML-DSA auth + committee quorum cert + DA + Merkle path + compact signature):**
- **Without leases ($L=1$):** A single wallet ($W=1$) pays `80,464 B/spend` (`0.10x` vs 7,856 B SLH-DSA); sharing ONE real monolithic $B=256$ 116-bit proof (`549.5 KB`) across $W=256$ independent wallets reduces total cost to **`5,335.8 B/spend`** (`1.47x` smaller than SLH-DSA; **`2,146.4 B/wallet`** for the shared proof alone).
- **Combined with 16- or 64-leaf leases (zero in-circuit recursion required!):** When each of $W=256$ independent wallets in a shared monolithic $B=256$ 116-bit Spartan-WHIR proof authorizes an irreversible **16-leaf lease**, total end-to-end cost drops to **`710.36 B/spend` (`11.06x` smaller than SLH-DSA)** for 402 B and **`646.36 B/spend` (`12.15x` smaller)** for 338 B. With **64-leaf leases**, total end-to-end cost reaches **`511.09 B/spend` (`15.37x` smaller)** for 402 B and **`447.09 B/spend` (`17.57x` smaller)** for 338 B. Under *modeled* genuine in-circuit recursion at $W=1{,}024$–$8{,}192$, shared proof overhead falls to `60.6–7.5 B/wallet`, asymptotically approaching **`479–415 B/spend` (`16.4x–18.9x` smaller than SLH-DSA)** — bounded primarily by each wallet's own ML-DSA-44 authorization signature and the compact HBS wire signature itself.

---

## 7. HBS-16: Bitcoin Core 31.1 Settlement and secp256k1 Retirement

In [`settlement/settlement_study.py`](settlement/settlement_study.py) (`hbs16-settlement-receipt.json`, `test_settlement.py` 4/4 passing), we execute live disposable network-isolated regtest controls (`-regtest -connect=0 -networkactive=0 -dnsseed=0 -listen=0 -acceptnonstdtxn=0`) against pinned **Bitcoin Core 31.1** (`bitcoind` SHA-256 `f79eeb94...`), **EspressoVM@07cb0048**, and **PQSB@3580b122**:

1. **Host-gated P2WPKH and live ECC bypass:** Ordinary P2WPKH and host-gated 402 B / 338 B spends all weigh **437 WU (110 vB)** on Core 31.1 (mempool accept `1.66–2.04 ms`). External HBS tamper controls reject modified messages, **yet an independent ECDSA spend bypassing the HBS service entirely is mined cleanly into a Core 31.1 block** (`ecc_bypass_empirically_confirmed = True`).
2. **Live SegWit v2 (P2MR) relay-vs-consensus divergence:** Funding a SegWit v2 output mines cleanly on Core 31.1. Spending it with an **empty witness** is **rejected by relay policy** (`bad-txns-nonstandard-inputs`) **yet accepted by Core 31.1 block consensus** (`empty_witness_spend_consensus_block_accepted = True`, BIP-141 forward-compatibility anyone-can-spend). Native P2MR/HBS enforcement strictly requires a consensus soft fork.
3. **Live pure hash-lock P2WSH (`0` ECC, `0` `OP_CHECKSIG`, 35 B script):** Rejects wrong preimages, survives any blanket `OP_CHECKSIG` retirement rule, **yet allows live destination redirection to a different payout address using the same revealed preimage** (`destination_redirection_with_same_preimage_accepted = True`).
4. **Core 31.1 boundary & EspressoVM/PQSB reduced wrappers (`UNVERIFIED` preserved):** 12 Core 31.1 boundary controls complete with 0 unexpected outcomes (4 model-vs-Core consensus disagreements, 1 policy-vs-consensus disagreement). 19 reduced-wrapper controls (3,573–3,578 B $\le 3{,}600$ B, 199 ops $\le 201$, 11 block-accepted, 10 mempool-accepted) rely on constrained `OP_CHECKSIG` for transaction binding and remain strictly **`UNVERIFIED`** pending (i) modified-layout arrangement theorem for reduced dual-pool P2WSH scripts, (ii) complete Script interpreter refinement, and (iii) concrete QROM reduction for the constrained CHECKSIG predicate.
5. **Explicit four-rule ECC retirement matrix & experimental native-PQ weights:**
   - Under `R1` (draft BIP 361 new-ECC restriction / legacy sunset) and `R2` (blanket `OP_CHECKSIG` ban), ordinary/host-gated P2WPKH are disabled and reduced P2WSH wrappers are ambiguous (`R1`, no exemption assumed) or broken (`R2`); `R3` (explicit computational-predicate carve-out) does not exist in stock Bitcoin or draft BIP 361 and still requires discharging `UNVERIFIED`.
   - Under `R4` (native PQ soft fork activating SegWit v2 P2MR + covenant introspection + native hash-based signature opcode, evaluated in the isolated prototype `EXPERIMENTAL_ISOLATED_PQ_CONSENSUS_PROTOTYPE_NOT_BITCOIN_CORE`, `active_in_stock_bitcoin_core_31_1 = False`), zero-ECC transaction weights are **968 WU (242 vB)** for **402 B direct-20**, **904 WU (226 vB)** for **338 B direct-16**, and **826 WU (207 vB)** for imported 324 B SHRINCS — an **$8.63\times$ to $9.25\times$ block-weight reduction** relative to imported stateless SLH-DSA-128s (**8,358 WU / 2,090 vB**, 7,856 B sig).

---

## 8. Conclusions and Remaining Blockers

1. **Completed milestone:** The HBS-11–16 campaign delivers a real, verified Spartan-WHIR authorization-transition proof system (`HBS14/v1` exact SHA-256 + `HBS14/sparse/v2` depth-13 scaling to $B=8{,}192$) paired with a kernel-checked Lean 4.19.0 capacity theorem, an independently red-team-verified ROM/QROM security characterization, a live multi-process ML-DSA-44 PBFT service with 16/64-leaf irreversible leases, and isolated Bitcoin Core 31.1 settlement controls.
2. **Remaining open blockers (explicitly preserved):**
   - **Physical non-clonable hardware state:** `hardware_qualification = False`; requires authorized disposable TPM 2.0 NV monotonic counters or FIPS 140-3 Level 3 HSMs.
   - **Security parameter upgrade for >60-bit concrete QROM / $\ge 128$-bit strict classical MU ROM:** Existing 16-byte / 128-bit profiles require moving to Tier 2 (`502–582 B`) for strict 128-bit classical MU ROM or Tier 5 (`1,186–1,442 B`) for strict $>96$-bit concrete QROM (~125 b tight) on SHA-256, with mandatory profile-bound `ADRS`/seed KDF and co-upgraded stateless fallback if retained.
   - **Genuine in-circuit WHIR recursion & SPARK garbling:** Current `HBS14/sparse/v2` tree folds check constituent proofs externally (`in_circuit_recursive_whir_verifier_arithmetized = False`), and DirectSparse garbling scales linearly with matrix nonzeros (`3.14B–6.32B` non-free gates on 8k–30k constraint Poseidon2 circuits), motivating SPARK (`MatrixClosingMode::Spark`) or arithmetized in-circuit WHIR recursion for compact BitVM3 enforcement.
   - **Bitcoin consensus enforcement:** Stock Bitcoin Core 31.1 does not enforce HBS services or SegWit v2 PQ signatures; EspressoVM/PQSB reduced wrappers remain **`UNVERIFIED`**.
