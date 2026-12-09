# RegVM — Bitcoin DeFi Architecture in the PQAI Era

**Status:** Candidate soft-fork research architecture and executable benchmark suite (REGVM-01 through REGVM-10).  
**Pinned Baseline:** `research/regvm-01` (`25db15c0a4b715c6079f339214cd4777f153c7ca`) — preserved unchanged and verified as a strict regression gate.  
**Pinned RegScript Upstream:** `JeremyRubin/regscript@ed47cbc31d41388149563d86713e9a997f738e2d` (`1,267` C11 VM LOC + `65` LOC delegation reference).  
**Formal Kernel:** Lean 4.19.0 — **63 machine-checked declarations across 10 standalone files**, zero `sorryAx`, zero custom axioms.  
**Safety Boundary:** All executions use deterministic synthetic fixtures and isolated local verification only. Neither BIP 360 (P2MR), RegScript (`0xe8`), nor Scoped Authorization Delegation (`0xea`) is activated on Bitcoin mainnet.

---

## 1. Executive Summary & Common 3-Environment Protocol Abstraction

RegVM unifies Bitcoin DeFi execution across three explicitly separated consensus environments without weakening or overwriting existing stock-consensus research:

1. **Environment 1 — Stock Bitcoin Consensus (`env1_stock_consensus`)**: Unmodified Bitcoin Core 31.1 (`-acceptnonstdtxn=0`), using Taproot/P2WSH, Espresso PQSB (`EspressoSystems/PQSB@3580b122`), EspressoVM dual-pool wrappers, and BitVM2/BitVM3 garbled circuits.
2. **Environment 2 — P2MR + Minimal Consensus Extensions (`env2_p2mr_minimal`)**: BIP 360 P2MR (+ PR 2388 depth-0 execution) plus direct transaction-digest access (`SIGHASH`/`TXHASH` + `OP_CAT` + `SHA256`, or `OP_CTV`/`OP_CSFS`) and optional field/tree introspection (`TXGET`, `GETP2MRPATH`, `TAPBRANCH`).
3. **Environment 3 — P2MR + Full RegScript + Optional Scoped Delegation (`env3_p2mr_regscript`)**: BIP 360 P2MR + Register Script leaf `0xe8` (`15` registers, `REPEAT`, `MUL`, `CHAIN`, `PATH`, `SIGHASH`, `TIMELOCK`) + Scoped Authorization Delegation leaf `0xea`.

### Headline Measured Gains (Native C11 `libregister.so` + Python Differential Execution)

| Protocol / Workload | Env 1: Stock ECC (Broken under CRQC) | Env 1: Stock PQ (EspressoVM / PQSB — `UNVERIFIED`) | Env 3: RegVM (P2MR + RegScript + Delegation) | Measured Reduction / Structural Win |
|---|---:|---:|---:|---|
| **Two-Outcome Keyless Settlement (REGVM-01)** | Presigned ECC graph | `UNVERIFIED` PQSB dual-pool (`1,457 vB`) | **`219 vB`** (`313 B` prog, `130` work) | **6.7× smaller**, zero setup keys |
| **Generalized Multi-Recipient & Rollover (REGVM-02)** | Impossible keylessly | Impossible keylessly (`JB-KLVM-02`) | **`295 vB`** split / **`371 vB`** rollover / **`453 vB`** 2-in | Full BIP-341 field binding, bounded fees, CPFP P2A |
| **Post-Quantum Custody Spend (REGVM-03)** | `~141 vB` (broken) | `1,061–1,180 vB` (`1`-time, `<=80b` HASH160) | **`240 vB`** WOTS / **`326 vB`** SHRINCS-256 / **`2,117 vB`** SLH-DSA | **3.6–4.9× smaller** or full 128-bit NIST FIPS 205 |
| **Post-Quantum ZK Proof Verification (REGVM-04)** | `11.17B` Groth16 gates (broken) | `49.7M–20.19B` BitVM3 gates / `735 MB` Tapscript WHIR | **`504 vB`** Sumcheck-20 / **`1,761 vB`** WHIR / **`2,498 vB`** Ligerito | **>1,800× smaller** than Tapscript WHIR; zero garbling |
| **Keyless BitVM Dispute Bridge (REGVM-05)** | `494` / `519 vB` (broken) | `4,287` / `4,507 vB` (linearizable server, permissioned) | **`354 vB`** happy / **`896 vB`** full 4-hop native-MUL dispute | **12.1× / 5.0× smaller** than EspressoVM; ZERO setup keys |
| **SatsHedgeZero 100-Contract DLCs (REGVM-06)** | `1.91M` CETs (`124.2 MB`) | `149,200 vB` (trusted custody, no refund) | **`329 vB`** direct (`0` CETs) / **`135.3 vB/tx`** batched + `286 vB` slash | Eliminates **1.91M CETs**; trustless refund + PQ slash |
| **Lightninger 1,024-Input SLH-DSA Batch (REGVM-07)** | Broken under CRQC | `2,146,915 vB` (`8.59M WU`, **>2.1× block limit!**) | **`53,601 vB`** (`52.34 vB/in` Depth-1; `60.3 vB/in` Depth-2 blinded) | **40.05× witness reduction**; fits in 1 standard tx |
| **TradeLayer Atomic DEX & State Rollover (REGVM-08)** | Off-chain indexer only | Unverified `OP_RETURN` checkpoints | **`292 vB`** atomic DEX / **`305 vB`** recursive root / `271 B` fraud | 12/12 differential match with `TradeLayer-Rust` |
| **1M-UTXO Emergency PQ Migration (REGVM-09)** | Unrecoverable post-CRQC | `1,457` blocks (`~10.1 days`) | **`53` blocks (`~8.8 hours`)** w/ Scoped Delegation | **27.5× faster** than PQSB; **40× faster** than unamortized SLH-DSA |

![Minimal Soft-Fork Capability Frontier](figures/fig1_soft_fork_frontier.png)

---

## 2. REGVM-02: Generalized Keyless Covenants

Extending REGVM-01 (`313 B` program, `219 vB`, `130` work), `research/regvm-02/run_regvm02.py` executes **27 native C11 + Python differential cases** (`13` accept, `14` reject including `2` deliberately weakened controls) across seven covenant programs (zero `SUCCESS` markers):

| Program | Bytes | Witness B | Tx vB | Charged Work | Avail Work | Hash Calls | Capabilities Verified |
|---|---:|---:|---:|---:|---:|---:|---|
| `multi_recipient` | 269 | 630 | 295 | 161 | 1,201 | 11 | Variable 2-recipient split, `PATH` Merkle transition table, `500 <= fee <= 10,000` |
| `multi_recipient_p2a` | 295 | 656 | 315 | 167 | 1,227 | 11 | Same + mandatory 330-sat BIP P2A (`0x51024e73`) CPFP fee-bumping anchor |
| `recursive_rollover` | 671 | 932 | 371 | 393 | 1,503 | 14 | MATT-style P2MR state-leaf rollover (`TapBranch(r4, state)`), 2 consecutive epochs |
| `expiry_refund` | 208 | 396 | 194 | 116 | 967 | 6 | `TIMELOCK ABS_HEIGHT 900,000` bounded-fee refund (rejects `899,999`) |
| `recovery_cancel` | 207 | 363 | 186 | 116 | 934 | 6 | `TIMELOCK REL_BLOCKS 144` bounded-fee recovery (rejects `143`) |
| `multi_input_idx0/1` | 304 | 549/in | 453 (2-in) | 148/in | 1,120 | 6 | 2-input full BIP-341 field binding & anti-cross-input double-counting |

`research/regvm-02/GeneralizedCovenant.lean` checks **7 theorems** in Lean 4.19.0, including an executable small-step formal semantics of the emitted covenant IR (`emitted_covenant_sound`) proving that accepting execution forces host digest equality, Merkle membership, and bounded-fee multi-input value conservation.

---

## 3. REGVM-03: Post-Quantum Signature Laboratory

`research/regvm-03/run_regvm03.py` defines a common `PQSignatureAdapter` evaluating **13 signature schemes** (`9` differentially verified in C11 + Python, `4` stock-consensus Espresso PQSB comparators). Official NIST FIPS 205 ACVP pure SHA2-128s vectors (`tcId 256` accept, `tcId 258` reject) pass via pure-Python reference (`fips205_reference.trace_standard`).

![PQ Signature Laboratory](figures/fig2_pq_signature_tradeoff.png)

### Key Experimental & Security Findings
- **Clear Classification Discipline:** Compact WCT (`r64` `789 vB`, `r128` `765 vB`), Cold-Sign Grouped WCT 5-layer (`1,156 vB`), and SHRINCS Stateless (`1,607 vB`) are explicitly flagged **`EXPERIMENTAL_OPEN_BOUND`** because full EUF-CMA/QROM forgery proofs remain open upstream. Espresso PQSB profiles are explicitly flagged **`STOCK_CONSENSUS_UNVERIFIED`** (`<=80`-bit Grover HASH160 ceiling, `201/201` op cap, unverified reduced `n=74/48` pools).
- **Executable Key-Reuse Catastrophe:** `demonstrate_wots_reuse_forgery` concretely constructs a passive forgery of an unauthorized message `M3` using only public signatures `(sig1, sig2)` on `M1, M2` without private key access; `SigAgility.lean` proves the general multi-lane dominance theorem (`wots_vector_reuse_forgery`). On PQSB pins `(79,9,4)`, one reuse expands arrangements `120 -> 46,849,440` (`-18.57` bits).
- **Hybrid Agility & Quantum-Sunset Migration:** Native C11 + Python execution confirms `AND(secp256k1, WOTS-26)` takes **`144 B` program / `695 B` witness / `269 vB` / `678` work** (rejecting either leg's corruption singly) and a `TIMELOCK ABS_HEIGHT 950,000` pure-PQ sunset fallback takes **`242 vB` / `595` work** (surviving sudden ECC compromise without a hard fork).

---

## 4. REGVM-04: Native Post-Quantum Proof Verification & Resource Frontier

`research/regvm-04/run_regvm04.py` executes **28 native C11 + Python verification kernels** (`22` accepts, `6` negative controls) with real prover-generated witnesses and automatic minimal annex funding calculation.

> **Terminology Note on "Litoro":** No published cryptographic proof system named "Litoro" exists in peer-reviewed literature or the surveyed repositories. REGVM-04 evaluates **Ligerito** (Novakovic & Angeris, 2025, recursive linear-code multilinear PCS + Sumcheck), the closest hash-based post-quantum construction alongside WHIR and FRI.

### Measured Native RegScript Unit Costs & The 3,925× SHA-256 vs. Poseidon2 Cliff

| Measured Primitive / Kernel | Program B | Peak Regs | Witness B | Annex Pad B | Tx vB | Charged Work | Hashes | Notes |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| M31 / KoalaBear / BabyBear `MUL` (1× / 32×) | 80 / 83 | 8 | 133 / 722 | 0 / 87 | 128 / 275 | 42 / 1,293 | 0 | **40.35 marginal work/mul** via quotient witness |
| Goldilocks 64-bit `MUL` ($2^{64}-2^{32}+1$) | 374 | 15 | 465 | 0 | 211 | 151 | 0 | Exact 3×22-bit limbs (zero 64-bit wrap overflow) |
| Native SHA-256 `PATH` Merkle ($d=8/12/16$) | 58 | 4 | 387/515/643 | 0 | 192/224/256 | 42/54/67 | 8/12/16 | **3.12 work/level** (3.0× cheaper than raw `HASH` loop: 161) |
| Software KoalaBear Poseidon2 (16 S-boxes = 1 ext rd) | 117 | 8 | 476 | 0 | 214 | 913 | 0 | **57.06 work/S-box -> >=8,445 S-box-only / ~12,245 work/perm!** |
| **Sumcheck M31 + SHA-256** ($v=4 / 8 / 16 / 20$) | 306 | 15 | 461..1,638 | 0..708 | 210..504 | 477..2,209 | 4..20 | **108.25 work/round**; $2^{20}$ hypercube in **`504 vB`**! |
| **FRI M31 + SHA-256** ($d=10, Q=1 / 8 / 32$) | 300..303 | 15 | 695..11,672 | **0** | 269..**3,013** | 153..4,581 | 11..352 | **142.84 work/query**; witness self-funds `12,243` work! |
| **WHIR M31 + SHA-256** (12-rd SC + 16 STIR Q) | 610 | 15 | 6,663 | **0** | **1,761** | 3,654 | 188 | Zero garbling, zero setup, zero challenge delay! |
| **Ligerito M31 + SHA-256** (16-rd SC + 24 col Q) | 610 | 15 | 9,611 | **0** | **2,498** | 5,222 | 280 | Linear-code column Merkle + recursive sumcheck |
| **Hybrid SC-4 + `SIGHASH DEFAULT` Binding** | 484 | 15 | 750 | **0** | **282** | 585 | 10 | Compact native L1 tx-binding + BitVM3 residual bridge |

![ZK Verifier Resource Frontier](figures/fig3_zk_verifier_frontier.png)

### Key Architectural Discoveries & Retained Negative Results
1. **The 3,925× Hash Cliff (`Poseidon2` vs. `SHA-256`):** Native `PATH` costs `3.12` work/level while software Poseidon2-16 costs `~12,245` work/permutation (`3,924.7×` higher). Consequently:
   - **INFEASIBLE (Negative Result 1):** Native RegScript verification of Poseidon2-based Spartan-WHIR (`1,201` perms -> `~14.7M` work units) exceeds the `4,000,407` single-input / `13,632,876` block work ceiling (`VerifierFrontier.lean::single_input_block_infeasibility`).
   - **INFEASIBLE (Negative Result 2):** Native RegScript BN254 Groth16 (`~60M` work) is both infeasible on L1 and quantum-broken.
   - **TIGHT / BLOCK-ONLY (Boundary Result 3):** Full 128-bit 94-query SP1 M14-style KoalaBear+SHA-256 (`~285 kvB`) exceeds Bitcoin Core's `100 kvB` standardness policy (`400k WU`) while fitting inside a `4M WU` block.
   - **FEASIBLE SINGLE-TX BREAKTHROUGH:** Switching WHIR / Ligerito / Stwo from Poseidon2 to **SHA-256** makes full 100-bit PQ verification fit comfortably inside a **single standard Bitcoin transaction (`6.1–75 kvB`, `0 B` annex padding)**, cutting on-chain cost by **>500–1,800×** vs Direct Tapscript WHIR (`3.215M vB`) and eliminating `0.76–320 GB` of BitVM3 garbled circuits!
2. **Empirical ISA Finding (`REPEAT` 255-Byte Body Limit):** RegScript's 1-byte `REPEAT` body length (`<= 255 B`) initially rejected a naive 295-byte Sumcheck loop. Replacing 5-op sign checks with `JOIN r r b0` + `LT` + `VERIFY` (`11 B` per operand) compressed the loop cleanly under `255 B`.

---

## 5. REGVM-05: Keyless BitVM

### Exact Obstruction-Hypothesis Shift from `jb-pqvm-01..05` & `jb-klvm-01..02`
- **`JB-KLVM-02::concreteForwardOutputBlindTransfer` (`OutputBlind`)** breaks because `SIGHASH r14 DEFAULT` exposes the BIP-341 digest directly to non-signature opcodes (`KeylessBitVM.lean::sighash_access_refutes_output_blind`).
- **`JB-PQVM-04::keylessGrindingSymmetry` (`digestUniform`)** breaks because deterministic `VERIFY_EQUAL` assigns density `1` to valid transitions and `0` to thefts with zero secret trapdoor.
- **`JB-KLVM-02::concreteEndToEndSSIRealizability`** no longer applies because zero `CHECKSIG` slots or disposable setup keys exist.
- **`JB-KLVM-01::legacyOpsOverflowObstruction`** (`201` ops / `10,000 B` / `CE4` malleability) is bypassed by P2MR leaf `0xe8`.
- **Remaining Obligation (`JB-KLVM-01::bareTxCommitWithoutProofFailsSoundness`):** Unchanged — discharged by pairing `SIGHASH` binding with `FraudDisproveLeaf` (native `PATH` + `MUL`) or REGVM-04 native ZK verification, plus liveness assumptions (1-of-N honest online challenger + block inclusion within `delta` + SHA-256 collision resistance).

### Measured Keyless BitVM Lifecycle (`research/regvm-05/run_regvm05.py`, 10/10 C11+Python Pass)
- **Happy Path (`ClaimCommit` `176 vB` + `TimeoutSettle` `178 vB`):** **`354 vB` total** (**12.1× smaller than EspressoVM's `4,287 vB`** and smaller than vanilla ECC BitVM3's `494 vB`!).
- **Full 4-Hop Dispute (`Claim` `176` + `Challenge` `176` + `Authenticated Witness Response` `231` + `Permissionless Front-Run-Proof Native-MUL Fraud Disprove` `313 vB`):** **`896 vB` total** (**5.0× smaller than EspressoVM's `4,507 vB`**).
- **Negative controls verified:** Miner front-running of challenger reward rejected, false disprove of honest trace step rejected, premature `143`-block settle rejected, unauthenticated witness rejected.

---

## 6. REGVM-06 (SatsHedgeZero PQ-DLCs), REGVM-07 (Lightninger & Delegation), REGVM-08 (TradeLayer)

![Bitcoin DeFi Multi-Application Cost Comparison](figures/fig5_defi_protocol_savings.png)

### REGVM-06 — SatsHedgeZero Post-Quantum DLCs (`11/11` C11+Python Pass, `6/6` Lean)
- **Replaces `1,022–19,105` BIP-340 Adaptor CETs** with a single 5-leaf P2MR tree:
  - `ThresholdSettle (2-of-3 PQ Oracle Merkle Quorum)`: `610 B` prog, **`462 vB`**, `257` work (rejects `1`-of-`3` and outside-policy recipients).
  - `DirectArithmeticSettle (Zero CETs, Zero Table)`: `382 B` prog, **`329 vB`**, `174` work.
  - `LiquidationLeaf`: `320 B` prog, **`270 vB`** (rejects healthy interior price `$60k`).
  - `CoopRolloverLeaf`: `264 B` prog, **`230 vB`**.
  - `TrustlessExpiryRefundLeaf (ABS_HEIGHT)`: `250 B` prog, **`237 vB`** — **resolves PQ-DLC-02's open trustless refund blocker!**
  - `OracleEquivocationSlashLeaf`: `283 B` prog, **`286 vB`** — permissionlessly slashes an equivocating oracle bond (`P1 != P2` in same epoch) with **zero elliptic-curve secret extraction** (`PQDLC.lean::general_quorum_intersection`).
- **100-Contract Portfolio:** Drops off-chain storage from **`124.18 MB` (`1.91M` CETs)** to **`0 MB` (`0` CETs)**, and on-chain settlement from `149,200 vB` (Stock PQ-DLC-02) to `32,900 vB` (individual direct) or **`13,535 vB` (`135.3 vB/contract`)** with Scoped Delegation!

### REGVM-07 — Lightninger PQ Channels & Scoped Delegation (`8/8` C11+Python + `9/9` Delegation Scales, `7/7` Lean)
- **Symmetric Monotonic PQ Channel (`319 vB` update, `245 vB` unilateral exit):** `state_num_new > state_num_old` enables **`O(1)` latest-state watchtowers** and rejects stale rollback (`5 -> 2`).
- **PQ HTLC (`222 vB` preimage, `205 vB` timeout, `195 vB` hash revocation)** + **2-Channel Atomic Rebalance (`437 vB`)**: 100% keyless/hash-based.
- **Scoped Cross-Input Delegation (`N = 1..1,024` verified on pinned `delegation.py`):**

![Lightninger Scoped Delegation Amortization](figures/fig4_delegation_amortization.png)

| Inputs ($N$) | Unamortized SLH-DSA (vB) | Fits 4M WU Block? | Depth-1 Sibling Deleg (`37 B`, vB / vB per in) | Depth-2 Blinded Ancestor (`69 B`, vB / vB per in) | Savings (Depth-1) |
|---:|---:|:---:|---:|---:|---:|
| 1 | 2,193 | Yes | 2,193 (`2,193.0`) | 2,201 (`2,201.0`) | 1.00× |
| 8 | 16,869 | Yes | 2,545 (`318.1`) | 2,609 (`326.1`) | 6.63× |
| 32 | 67,185 | Yes | 3,751 (`117.2`) | 4,007 (`125.2`) | 17.91× |
| 128 | 268,449 | Yes (`>Std Tx`) | 8,575 (`67.0`) | 9,599 (`75.0`) | 31.31× |
| **1,024** | **2,146,915** | **NO (`8.59M WU`!)** | **`53,601` (`52.34`)** (`Fits Std Tx!`) | **`61,793` (`60.34`)** (`0 Funding Leak!`) | **40.05×** |

- **Privacy Leakage:** Depth-2 blinded ancestor delegation (`TapBranch(SharedSubtree, blind_k)`) leaks **0 bits at funding** for only **`+8.0 vB/input`**, while spend-time co-spending reveals the shared policy subtree among already co-spent batch inputs.

### REGVM-08 — TradeLayer Generalized Bitcoin Assets & Differential Gym (`14/14` C11+Python, `12/12` Differential Agreement, `33/33` Live Rust Tests, `4/4` Lean)
- **Atomic Type 5 Spot Exchange (`443 B` prog, `292 vB`, `239` work):** Enforces exact cross-product `buy_offer * sell_offer >= sell_want * buy_want`, unique ceiling maker-price fill, dual-asset conservation, and `OP_RETURN` post-state commitment.
- **Recursive State-Root Rollover (`623 B` prog, `305 vB`, `345` work):** Enforces `available + channel_escrow + pending_reserved == supply` and fail-closed `PnlRoundingImbalance == 0` under `TLR_PROTOCOL_STATE_V1`.
- **Permissionless Solvency Fraud Slash (`271 B` prog):** Slashes insolvent batcher snapshots while rejecting false challenges of solvent snapshots.
- **Differential Gym:** `12/12` exact accept/reject equivalence between `TradeLayer-Rust` reference semantics (verified live with `cargo test --test spot_exchange --test ledger_invariants`: `33/33` passed) and native C11+Python RegScript!

---

## 7. REGVM-09: PQAI Threat, Compound Failure & Migration Gym

`research/regvm-09/run_regvm09.py` stress-tests 5 architectures across 14 single (`S0–S7`) and simultaneous compound (`M1–M5`) failure-oracle scenarios (`70` matrix cells) plus `4/4` live native C11+Python emergency-freeze/cold-migration executions (`195 vB` trigger -> `178 vB` 144-block delayed cold PQ sweep).

![PQAI Adversarial Threat Matrix](figures/fig6_pqai_threat_matrix.png)

### Migration Plans & Throughput Bounds (1,000,000 Active DeFi UTXOs)
- **Before CRQC (Immediate Action on Env 1):** Move exposed P2TR/reused-pubkey funds to fresh P2WSH/SegWit outputs; keep BitVM3/DLC collateral caps bounded and deploy off-chain SHA-256 WHIR/Ligerito provers.
- **Upon BIP 360 + RegScript + Delegation Activation (Env 3):**
  1. Deploy **Hybrid `AND(secp256k1, SLH-DSA)` + Quantum-Sunset (`TIMELOCK ABS_HEIGHT`)** leaves (`REGVM-03`) for seamless zero-hard-fork migration.
  2. Sweep 1M DeFi UTXOs using **Scoped Delegation (`N=1,024` batches, `210 WU/UTXO`)**: completes in **`53` full blocks (`~8.8 hours`)** vs **`2,117` blocks (`~14.7 days`)** for unamortized SLH-DSA or **`1,457` blocks (`~10.1 days`)** for EspressoVM PQSB (`ThreatModel.lean::slh_migration_1M_blocks_bound`).
  3. Embed **Emergency-Freeze leaves (`REGVM-09`)** in all ZK bridges/vaults so a sudden proof-system soundness failure caps exposure to the freeze window (`25%` bounded) instead of `100%` drain.
  4. **Explicit Residual Risk (`M5`):** If SHA-256 collision resistance itself breaks, RegScript SHA-256 covenants and SLH-DSA-SHA2 both require a consensus soft fork introducing a new P2MR leaf version (e.g. SHA-3 / BLAKE3).

---

## 8. REGVM-10: Minimal Soft-Fork Frontier & Prioritized Upstream Contributions

### Consensus Complexity & DoS Surface (`research/regvm-10/receipt.json`)
- **Core RegScript C11 VM:** `1,267` LOC (`verify.c` 337, `policy.c` 211, `hash.c` 202, `memory.c` 193, `values.c` 164, `register_script.h` 82, `workspace.c` 78); max workspace `531,880 B` in-memory (`37,656 B` hash-backed).
- **Scoped Delegation Reference:** `65` LOC; `O((N + M + D) log(D + 2))` transaction-level backward scan.
- **Block Work Ceiling (Lean-proved in `SoftForkFrontier.lean::regscript_block_work_ceiling`):** `571 * N + sum(w_i) <= 13,632,876` work units per 4M-WU block.

### Prioritized Upstream Technical Contributions (Draft / Discussion Only — Explicit Human Approval Required Before Upstream Posting)
1. **P1 — BIP 360 + PR 2388 (P2MR + Depth-0 Execution):** Mandatory foundation eliminating Taproot key-path quantum exposure.
2. **P2 — RegScript (`0xe8`) Pre-Freeze ISA Calibration:** Share REGVM-04's empirical findings: (a) native `MUL` (2 work units) and `PATH` (`3.12` work/level) unlock single-tx SHA-256 Sumcheck/FRI/WHIR/Ligerito; (b) the 1-byte `REPEAT` body cap (`<=255 B`) is tight for inner verifier loops — evaluate CompactSize body length + cross-platform C timing calibration of `MUL` before freezing `0xe8`.
3. **P3 — Scoped Authorization Delegation (`V_DELEGATION`, `0xea`):** Advocate prioritizing co-deployment with RegScript: `65` LOC unlocks **40.05× SLH-DSA batching** and **40× faster emergency quantum migration** (53 vs 2,117 blocks per 1M UTXOs).
4. **P4 — Follow-On Direct Introspection (`TXGET`, `SIGHASH CTV`, `TAPBRANCH`):** Removes 111-byte input-opening boilerplate and halves vault/rollover witness sizes.
5. **P5 — Off-Chain Prover Ecosystem Shift to SHA-256 PCS:** Adopt SHA-256 Merkle/Fiat-Shamir profiles for WHIR, Ligerito, and Stwo to eliminate the 3,925× Poseidon2 work cliff and Poseidon2 algebraic-attack exposure.

---

## 9. Reproduce Everything

```sh
git clone https://github.com/JeremyRubin/regscript.git /tmp/regscript-pinned
git -C /tmp/regscript-pinned checkout ed47cbc31d41388149563d86713e9a997f738e2d
make -C /tmp/regscript-pinned/interpreter build/libregister.so
python3 -B research/regvm-report/run_all_regvm.py /tmp/regscript-pinned
python3 -B research/regvm-report/generate_diagrams.py
```
