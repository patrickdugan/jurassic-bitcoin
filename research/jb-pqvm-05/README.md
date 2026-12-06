# JB-PQVM-05: full-strength post-quantum signature model & 1-of-N partitioned pools

Status: native Bitcoin Core 31.1 regtest verification (`-acceptnonstdtxn=0`), RTX 5080 CUDA (`sm_120`) + x86-64 SHA-NI solver benchmarks, and Lean 4.19.0 formalization. Stock Bitcoin consensus only; **zero ZK layer**; no soft forks; no Taproot key paths; no mainnet funds.
Stacked on: `research/jb-pqvm-04-miner-optin-binohash` (`a63ec2836182142522e5ea1b12ff392534a9e69a`).
Pinned upstream Espresso PQSB: `944bc932151ea61bfd4774b6855a36a2b96b62bb`.

## Executive result

This work package isolates and proves the **post-quantum signature model itself** at **real full published security levels** (eliminating earlier reduced-`D` approximations) and removes single-party setup trust via **single-UTXO 1-of-N partitioned PQSB pools**:

1. **Real Full-Strength PQSB Live on Bitcoin Core 31.1 (`rtx5080-real-levels-receipt.json`, `36/36` GPU checks in `94.6 s` + `cpu-ci` live Core 31.1 SHA-NI checks & independent replay):**
   - **Standard-Relayable P2WSH (`-acceptnonstdtxn=0` public mempool ACCEPTED):**
     - **Level 64** (`D=(58,59*8)`, `2^-64.09` classical, `1,985` B, `201/201` ops): solved live via compiled SHA-NI CPU solver on Core 31.1.
     - **Level 80** (`D=(56,59*8)`, `2^-80.09` classical, `1,985` B, `201/201` ops, `1,060` vB): solved live on RTX 5080 in **`1.48 s`** (`1.42B tries/s`, `2.10B` tries), accepted by `-acceptnonstdtxn=0` mempool & consensus; DLP redirect and all-37-ECDSA-passing `OP_SIZE` bypass both rejected.
     - **Level 87** (`D=(55,59*7)`, `2^-87.00` classical / `43.5`-bit Grover, `2,176` B, `201/201` ops, `1,076` vB): solved live on RTX 5080 in **`45.95 s`** (`1.52B tries/s`, `69.84B` tries), accepted by `-acceptnonstdtxn=0` mempool & consensus; DLP attacks rejected.
   - **Miner-Opt-In Terminal Legacy PQSB (`legacy_four.py`, nonstandard mempool rejected, unmodified Core 31.1 consensus ACCEPTED):**
     - **Level 92 & Level 100** (`2^-92.00` & `2^-100.00`, `9,987` B, `199/201` ops): solved live via compiled SHA-NI CPU solver on Core 31.1 (`< 11 s` total) with 4 DLP mutations rejected + live `CE4` verification.
     - **Level 124** (`D=(56,56,56,56)`, **`2^-124.00` classical / `62.0`-bit Grover**, `9,987` B, `199/201` ops, `1,747` B spend): solved live on RTX 5080 in **`0.81 s` GPU** (`2.42 s` wall, `391.9M` tries = `2^28.55`), all 4 DLP mutations rejected by Core 31.1 consensus, and live `CE4` (`OP_NOP` + push-only `high-S` cosig) confirmed on the real level-124 spend.
     - **Level 132** (`D=(55,56,56,56)`, **`2^-132.00` classical / `66.0`-bit Grover**, `10,000` B, `199/201` ops, `1,747` B spend): solved live on RTX 5080 in **`25.97 s` GPU** (`30.93 s` wall, `32.22B` tries = `2^34.91`), all 4 DLP mutations rejected by Core 31.1 consensus.
   - All 4 RTX 5080 raw `(funding_hex, spend_hex)` proof pairs are archived in `rtx5080-real-levels-receipt.json` (`70.5 KB`) and independently re-verified in CI via `qsb2.model.run` (both honest accept and `-1 sat` reject, with zero secrets).

2. **Single-UTXO 1-of-N Partitioned Multi-Party PQSB Commitment Pools (`partitioned_1ofn_pqsb.py`, `17/17` live Core 31.1 checks):**
   - Eliminates single-party setup trust inside **ONE standard-relayable P2WSH output (`<= 201` ops, `<= 3,600` B, `<= 100` witness items)** using explicit `<pool - 1> OP_MIN` consensus clamps on every commitment/pin `OP_ROLL` and an `OP_CODESEPARATOR` separating each contributor's BIP143 digest contexts.
   - **Zero-secret-sharing cooperative signing:** Party A searches nonces locally and forwards ONLY candidate `(seq, lt)` hits to Party B; neither party ever sees the other's unopened pool.
   - **Live Core 31.1 `N-1` Corrupt-Setup Game:** Corrupt Alice (holding 100% of `Pool_A` + DLP oracle for Bob's classical `key_B` + Bob's 1 disclosed spend) is rejected on redirect, rejected even when recomputing all 34 ECDSA checks (stopped solely by Bob's `OP_SIZE`), and blocked by `OP_MIN` on cross-partition stack-reach attempts (`idx=50`).
   - **Empirical Residual-Forgery Game (`INSECURE_REDUCED_FIXTURE`, `n_B=14, h_B=2, k_B=1, D=(59,59)`, 4 rounds):** With corrupt Alice holding a massive `n_A=60` pool + DLP oracle for `key_B`, empirical work to hit honest Bob's disclosed partition averaged **`11,967` tries** in `local-core31-receipt.json` (`14,984.2` in standalone run) against theoretical `2^14 = 16,384` (confirming residual work degrades ONLY to honest Bob's bound, never to 1 try).
   - **Negative control:** Naive sequential 2-hop chain (`U_hop1 [Alice] -> U_hop2 [Bob]`) fails when corrupt upstream Alice steals `U_hop1` directly on Core 31.1 (`corruptUpstreamBreaksSequentialHops`).

3. **Machine-Checked Lean 4.19.0 Proof of the PQ Signature Model (`PQSigModel.lean`, `10/10` theorems):**
   - Zero `sorryAx`, zero `Classical.choice`, zero `Quot.sound` (8 theorems depend on zero axioms; 2 depend only on `propext`).

---

## 1. Real Published Security Levels Measured Live on Bitcoin Core 31.1

### 1a. RTX 5080 CUDA (`sm_120`) Live Core 31.1 Results (`36/36` checks, `94.6 s`)

| Level | Kind | `D` | Script Bytes / Ops | Spend Size | Classical / Grover | Tries (`log2`) | GPU Solver / Wall Time | Std Mempool (`-acceptnonstdtxn=0`) | Consensus (`Core 31.1`) |
|---|---|---|---|---:|---|---:|---:|---|---|
| **L80** | P2WSH Pins (`n=79,h=9,k=4`) | `(56,59*8)` | `1,985` B / `201` | `1,060` vB | `80.09` b / `40.05` b | `2.10B` (`30.97`) | `1.48 s` / `2.10 s` | **Accepted** | Accepted (+ DLP & all-ECDSA rejected) |
| **L87** | P2WSH Pins (`n=88,h=8,k=6`) | `(55,59*7)` | `2,176` B / `201` | `1,076` vB | `87.00` b / `43.50` b | `69.84B` (`36.02`) | `45.95 s` / `48.59 s` | **Accepted** | Accepted (+ DLP & all-ECDSA rejected) |
| **L124** | Legacy Four (`K=206,t=4,4,4`) | `(56,56,56,56)` | `9,987` B / `199` | `1,747` B | **`124.00` b / `62.00` b** | `391.9M` (`28.55`) | **`0.81 s`** / `2.42 s` | Rejected (`scriptpubkey` / `scriptsig-size`) | Accepted (+ 4 DLP rejected + live `CE4`) |
| **L132** | Legacy Four (`K=222,t=4,4,4`) | `(55,56,56,56)` | `10,000` B / `199` | `1,747` B | **`132.00` b / `66.00` b** | `32.22B` (`34.91`) | **`25.97 s`** / `30.93 s` | Rejected (`scriptpubkey` / `scriptsig-size`) | Accepted (+ 4 DLP rejected) |

### 1b. SHA-NI CPU CI Live Core 31.1 + Archived GPU Vector Replay (`local-core31-receipt.json`, `72/72` checks in `19.19 s`)

| Level | Kind | `D` | Script Bytes / Ops | Spend Size | Classical / Grover | Tries (`log2`) | SHA-NI Wall Time | Status |
|---|---|---|---|---:|---|---:|---:|---|
| **L64** | P2WSH Pins (`n=79,h=9,k=4`) | `(58,59*8)` | `1,985` B / `201` | `1,061` vB | `64.09` b / `32.05` b | `98,304` (`16.59`) | `0.03 s` | Std mempool & consensus accepted (+ DLP rejected) |
| **L92** | Legacy Four (`K=206,t=4,4,4`) | `(57,57,57,57)` | `9,987` B / `199` | `1,754` B | `92.00` b / `46.00` b | `1.19M` (`20.18`) | `0.13 s` | Consensus accepted (+ 4 DLP rejected + live `CE4`) |
| **L100** | Legacy Four (`K=206,t=4,4,4`) | `(56,57,57,57)` | `9,987` B / `199` | `1,751` B | `100.00` b / `50.00` b | `45.58M` (`25.44`) | `1.59 s` | Consensus accepted (+ 4 DLP rejected) |
| **GPU Replay** | `L80`, `L87`, `L124`, `L132` | archived | exact match | exact match | `80..132` b | — | `< 0.5 s` | `24/24` zero-secret `qsb2.model.run` checks passed |

- **1-of-2 Partitioned Core 31.1 live run (`local-core31-receipt.json`)**: `302,287` cooperative tries (`333` Party A hits forwarded to Party B in `4.40 s`), `943` vB / `3,771` WU; bounded 4-round `N-1` corrupt-setup residual game measured `mean_first_bob_hit_tries = 11,967` (`[13106, 10014, 12999, 11749]`, theoretical `16,384`).

---

## 2. Single-UTXO 1-of-N Partitioned Pool Scaling (Inside `201` Ops & `3,600` B Standard P2WSH)

| Configuration | Parties | Per-Party `(n, h, k)` | Per-Party `D` | Script Bytes | Counted Ops | Witness Items | Single-Honest Residual | All-Honest Combined | Standard P2WSH |
|---|---:|---|---|---:|---:|---:|---:|---:|---|
| `1-of-2` CPU CI live | 2 | `(28, 4, 3)` | `(59, 59, 59, 59)` | `1,565` B | `201 / 201` | `48 / 100` | `28.0` b | `56.0` b | Yes (`943` vB) |
| `1-of-2` GPU 68b residual | 2 | `(28, 4, 3)` | `(55, 58, 59, 59)` | `1,565` B | `201 / 201` | `48 / 100` | **`68.0` b** | `136.0` b | Yes |
| `1-of-2` GPU 84b residual | 2 | `(28, 4, 3)` | `(55, 57, 58, 59)` | `1,565` B | `201 / 201` | `48 / 100` | **`84.0` b** | `168.0` b | Yes |
| **`1-of-3` (3-party!)** | 3 | `(16, 3, 1)` | `(56, 58, 59)` | `1,394` B | `194 / 201` | `51 / 100` | **`52.0` b** | `156.0` b | Yes |

---

## 3. Lean 4.19.0 Formal Verification (`PQSigModel.lean`)

Kernel-checked with `leanprover/lean4:v4.19.0` (`lean-receipt.txt`): **10/10 theorems**, zero `sorryAx`, zero `Classical.choice`, zero `Quot.sound`.

| Theorem | Property Proven | Axioms |
|---|---|---|
| `clampedIndexNeverEscapesPool` | Explicit `<poolLen - 1> OP_MIN` clamp guarantees index `< poolLen` for every adversarial witness | `propext` |
| `popAtShrinksLength` | Each `OP_ROLL` selection shrinks remaining pool length by exactly 1 | none |
| `popAtEliminatesReuse` | Popping from a pairwise-distinct (`Nodup`) pool preserves `Nodup` and guarantees `y ∉ rest` | `propext` |
| `legacyFourForwardHashIsolation` | Legacy-four hash ladder + `J_e` consumption prevents cross-component list entry reuse | none |
| `disjointScalarVectorsZeroCrossAssignment` | Disjoint scalar vectors `V_0..V_3` eliminate cross-component assignment factors | none |
| `exactProductForgeryBound` | Exact multiplicative composition across independent digest-separated components | none |
| `dlpIndependenceOfCompositeLock` | Under universal DLP oracle (`ecdsaAccept = true`), composite lock reduces identically to `pqAccept` | none |
| `partitionedOneOfNResidualSecurity` | Even with `N-1` corrupt colluders + DLP oracle, valid spends MUST satisfy honest partition `pHonest.pqAccept` | none |
| `partitionedResidualWorkLowerBound` | Attacker forgery work remains lower-bounded by `pHonest.honestWorkBound` | none |
| `corruptUpstreamBreaksSequentialHops` | Negative control: naive sequential 2-hop chain lets corrupt upstream Alice steal without touching Bob | none |

---

## 4. Reproduce Locally

```sh
# 1. Lean 4.19.0 formal proofs
lean research/jb-pqvm-05/PQSigModel.lean

# 2. Build pinned Espresso solver (CUDA + SHA-NI CPU)
sh /path/to/PQSB/pqai-btc-everything/implementation-app/solver/build.sh

# 3. Full CPU/SHA-NI Core 31.1 suite + archived GPU vector verification
BITCOIN_BIN=/path/to/bitcoin-31.1/bin \
  python research/jb-pqvm-05/run_all.py \
    /path/to/PQSB/pqai-btc-everything/implementation-app \
    /path/to/PQSB/pqai-btc-everything/implementation-app/solver/search_shani_cpu \
    research/jb-pqvm-05/local-core31-receipt.json

# 4. Optional RTX GPU real Level 80/87/124/132 live Core 31.1 benchmark
BITCOIN_BIN=/path/to/bitcoin-31.1/bin \
  python research/jb-pqvm-05/real_level_solver_suite.py \
    --mode gpu \
    --upstream /path/to/PQSB/pqai-btc-everything/implementation-app \
    --solver /path/to/PQSB/pqai-btc-everything/implementation-app/solver/search \
    --out research/jb-pqvm-05/rtx5080-real-levels-receipt.json
```
