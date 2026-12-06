# JB-PQVM-04: miner-opt-in Binohash symmetry, Legacy PQSB audit, and two-stage hybrid custody

Status: research prototype, native Bitcoin Core 31.1 regtest verification (`-acceptnonstdtxn=0`), and Lean 4.19.0 formalization. Stock Bitcoin consensus only (no `OP_CAT`, no `TXCOMMIT`, no `P2MR`, no soft forks, no mainnet funds).
Stacked on: `research/jb-pqvm-03` (`8b8fdb5a9e98938c805eab41234b453241004f98`).
Pinned upstream Espresso PQSB: `944bc932151ea61bfd4774b6855a36a2b96b62bb`.

## Executive result

This work package audits whether a **miner-opt-in Binohash / `FindAndDelete` construction** can reproduce Spiral's Signet Arm B (`B-keyless-TXCOMMIT`, which used `P2MR + OP_CAT + TXCOMMIT`) without a soft fork, and determines the strongest achievable miner-opt-in hybrid under unmodified Bitcoin Core 31.1 consensus:

1. **Keyless Binohash Grinding Symmetry Obstruction (negative result, live Core 31.1 + Lean 4.19.0):**
   Under stock Bitcoin consensus (no `OP_CAT` / `TXCOMMIT`), any **keyless** Binohash/`FindAndDelete` script tying a subset fingerprint to an oracle/proof state has exact **Grinding Symmetry** (`W_attacker == W_honest`). On live Core 31.1, Mallory reuses Carol's exact oracle preimage and `FindAndDelete` subset (`J_carol`), swaps the output to Mallory, and steals the funds with identical expected grinding work (`16` trials at `D=59`, live theft confirmed at `D=58`). Breaking symmetry strictly requires a **secret trapdoor pool** (`trapdoorRequiredForAsymmetry`).
2. **Miner-Opt-In vs. Soft-Fork Boundary (formalized in Lean 4.19.0):**
   - A **single opt-in miner** (`optInHashrate > 0`) suffices to confirm stock-consensus-valid, nonstandard outputs (e.g., Espresso `legacy_four.py`, empirically mined on mainnet by MARA Pool in blocks `978,535` and `978,560`).
   - Blocking a **stock-consensus-valid theft** (like Signet Arm B's `C1` without `TXCOMMIT`, or keyless Binohash `T_theft`) is IMPOSSIBLE for any minority miner coalition (`optInHashrate <= stockHashrate`); it strictly requires a **>50% soft fork** (`softForkRequiredToBlockStockAcceptedTheft`).
3. **Espresso Legacy PQSB (`legacy_four.py`) Live Audit & `CE4` Malleability Obstruction:**
   Espresso's 4-component FindAndDelete bare legacy lock (`9,987` B, `199/201` ops) achieves **`124–140` bits classical (`~62–70` bits Grover)** binding independent of ECDSA DLP (all 4 DLP-oracle mutations with re-signed `cosig` rejected by Core 31.1 consensus). However, **THREE live Core 31.1 consensus malleation vectors** mutate `txid` without breaking script validity (including `OP_DEPTH == 57`):
   - `OP_NOP` (`0x61`) prefix on bare `scriptSig` -> **Core 31.1 consensus ACCEPTS**, breaks presigned child tx.
   - `OP_1 OP_DROP` (`0x51 0x75`) prefix on bare `scriptSig` -> **Core 31.1 consensus ACCEPTS**.
   - **Push-only `high-S` ECDSA `cosig` (`N - s`)** -> **Core 31.1 consensus ACCEPTS** (survives even `SIGPUSHONLY`), breaks presigned child tx.
   Therefore bare Legacy PQSB **cannot** be placed on non-terminal BitVM graph edges with presigned children (`ce4BreaksPresignedLegacyChild`) and must be confined strictly to **terminal vault-at-rest outputs**.
4. **Strongest Achievable Stock-Consensus Miner-Opt-In Hybrid (Two-Stage Standard-Relay Dispute -> Terminal 124-Bit Legacy Vault):**
   - Routing `DisproveTx` directly into a `9,987`-B bare legacy output fails `-acceptnonstdtxn=0` mempool relay (`scriptpubkey`), coupling urgent `CSV(delta)` challenge liveness to miner-direct submission (verified live as a negative control).
   - **Two-Stage Hybrid Architecture:**
     - **Stage 1 (Urgent `CSV(delta)` Dispute — 100% Standard P2P Relayable, Zero `CE4` Exposure):** `JB-PQVM-03` Design B canonical two-choice P2WSH dispute graph (`U_reserve -> U_assert_A | U_assert_B`, 6 independent real-length `(58, 59*7)` PQSB pools, `<= 201` ops, `<= 3,600` B) where `DisproveTx_A` pays a standard-relayable P2WSH safe-holding output `U_safe_p2wsh` (`63`-bit real-length PQSB) + `240`-sat P2A CPFP anchor (`submitpackage: success`). Across reorg (`invalidateblock`), orphaned invalid `A` openings cannot frame confirmed valid `B`.
     - **Stage 2 (Asynchronous Miner-Opt-In Terminal Vault — 124-Bit Classical / ~62-Bit Grover, Zero Presigned Children):** With zero deadline pressure, `SweepToVaultTx` moves `U_safe_p2wsh` via a single opt-in miner into `U_vault_legacy` (`9,987` B, `199` ops), eliminating classical ECDSA custody fallback at rest while keeping zero presigned edges exposed to `CE4` (verified live: even `OP_NOP`-malleated `VaultSpendTx` still delivers exact `FINAL_SATS` to `final_vault_dest_spk` while DLP redirect is rejected by Core 31.1 consensus).

---

## 1. Architecture Diagram

```
[Stage 1: Urgent CSV(delta) Dispute — 100% Standard P2WSH (-acceptnonstdtxn=0), SegWit txid-immune to CE4]

FundingTx ──► U_reserve (Design B two-choice P2WSH, <=201 ops, <=3,600 B)
              ├── AssertTx_A (invalid 0,0) ──► U_assert_A (PK_A, dual real-length (58,59*7) pools)
              │   ├── OP_IF   ──► DisproveTx_A (+240-sat P2A CPFP) ──► U_safe_p2wsh (real 63-bit P2WSH)
              │   └── OP_ELSE ──► TakeTx_A (CSV=6, permanently excluded once DisproveTx_A confirms)
              └── AssertTx_B (valid 0,1)   ──► U_assert_B (PK_B, domain-isolated across reorgs)
                  ├── OP_IF   ──► DisproveTx_B (rejects own, orphaned A, and mixed A/B openings)
                  └── OP_ELSE ──► TakeTx_B (CSV=6, standard relayable)

[Stage 2: Asynchronous Miner-Opt-In Terminal Custody — Zero Deadline Pressure, Zero Presigned Children]

U_safe_p2wsh ──► SweepToVaultTx (single opt-in miner) ──► U_vault_legacy (9,987 B, 199 ops, legacy_four)
                                                              │
                                                              ▼ VaultSpendTx (miner-direct, terminal leaf)
                                                          final_vault_dest_spk (CE4-harmless, DLP-bound)
```

---

## 2. Measured Verification Results (Core 31.1 `-acceptnonstdtxn=0`)

All **77/77 live Core 31.1 checks** (`sym=8`, `leg=27`, `hyb=41`, `std=1`) passed in `194.22` s on `/Satoshi:31.1.0/` (`-acceptnonstdtxn=0`, `-connect=0`, bare non-standard output probe rejected with `scriptpubkey`; full receipt in `local-core31-receipt.json`).

### 2a. Keyless Binohash Grinding Symmetry (`8/8` checks)

| Metric | Honest Carol | Theft Mallory (reusing Carol preimage & `J_carol`) | Verdict |
|---|---:|---:|---|
| Live Core 31.1 (`D=58`, `105` B, `16` ops) | `186,833` tries (`8.915` s, `58` B sig) | `24,256` tries (`0.984` s, `58` B sig) | Both rejected by `-acceptnonstdtxn=0` (`bad-txns-nonstandard-inputs`); **both ACCEPTED by Core 31.1 consensus** |
| Controls (`wrong_oracle`, `oversized_sig > 58 B`) | — | — | Both REJECTED by Core 31.1 consensus |
| 16-trial symmetry (`D=59`, theoretical `256`) | mean `345.2` tries | mean `189.4` tries | Ratio `0.549` (within sampling variance of `W_attacker == W_honest`) |

### 2b. Espresso `legacy_four.py` Audit & `CE4` Malleability (`27/27` checks)

| Level | `D` | `t` | `K` | `Ns` | Script Bytes | Counted Ops | Classical Bound | Grover Bound | Expected Signing `log2` Tries |
|---:|---|---|---:|---|---:|---:|---:|---:|---:|
| 92 | `(57,57,57,57)` | `(4,4,4)` | 206 | `(30,37,40,43)` | `9,987` B | `199` | `92.0` b | `46.0` b | `19.80` |
| 100 | `(56,57,57,57)` | `(4,4,4)` | 206 | `(30,37,40,43)` | `9,987` B | `199` | `100.0` b | `50.0` b | `26.11` |
| 108 | `(56,56,57,57)` | `(4,4,4)` | 206 | `(30,37,40,43)` | `9,987` B | `199` | `108.0` b | `54.0` b | `27.25` |
| 116 | `(56,56,56,57)` | `(4,4,4)` | 206 | `(30,37,40,43)` | `9,987` B | `199` | `116.0` b | `58.0` b | `28.05` |
| **124** | `(56,56,56,56)` | `(4,4,4)` | 206 | `(30,37,40,43)` | **`9,987` B** | **`199`** | **`124.0` b** | **`62.0` b** | **`28.71`** |
| 132 | `(55,56,56,56)` | `(4,4,4)` | 222 | `(48,26,26,27)` | `10,000` B | `199` | `132.0` b | `66.0` b | `35.15` |
| 140 | `(56,56,55,55)` | `(3,4,5)` | 230 | `(28,29,30,28)` | `9,995` B | `198` | `140.0` b | `70.0` b | `41.27` |

- **Mainnet `legacy-124-1` offline verification**: Funding `7a7d29122b77a77e42b7f3f2f371ceb9d34dfcf071fdf61e899c2568793c1f21` (`9,987` B, `199` ops) -> spend `ec6e77343c41b96a5bd141687aabf792ef4d2dd151bb6d439701372249b445f2` (`1,749` B, `57` items); `qsb2.model.run` accepts honest spend and rejects `-1` sat mutation.
- **Live Core 31.1 (`REDUCED_D_FOR_CPU_CI`, `D=(59,59,59,59)`, exact `9,987`-B / `199`-op geometry)**:
  - Bare funding (`10,189` B) rejected by `-acceptnonstdtxn=0` (`scriptpubkey`), accepted by Core 31.1 consensus.
  - Spend (`1,764` B) rejected by `-acceptnonstdtxn=0` (`scriptsig-size`), accepted by Core 31.1 consensus.
  - All 4 DLP-oracle mutations (`recipient`, `-1 sat`, `locktime+1`, `sequence+1`) with freshly re-signed `cosig` rejected by Core 31.1 consensus.
  - **Live `CE4` malleation vectors**: `OP_NOP` (`0x61`) prefix, `OP_1 OP_DROP` (`0x51 0x75`) prefix, and push-only `high-S` ECDSA `cosig` (`N - s`) ALL mutated `txid`, passed `OP_DEPTH == 57`, were **ACCEPTED by Core 31.1 consensus**, and **broke the presigned child transaction** (which succeeded cleanly when the unmalleated parent confirmed).

### 2c. Two-Stage Hybrid Dispute Graph (`41/41` checks)

| Component | Script Bytes | Counted Ops | Profile | Std Mempool (`-acceptnonstdtxn=0`) | Consensus (`Core 31.1`) |
|---|---:|---:|---|---|---|
| `U_reserve` (Design B two-choice) | `2,758` B | `197 / 201` | Real `(58,59*7)`, `n=54, k=6` (`2^-63.00`) | Accepted (`AssertTx_A`, `AssertTx_B`) | Accepted |
| `U_assert_A` / `U_assert_B` | `2,763` B | `201 / 201` | Dual real `(58,59*7)`, `n=54, k=6` (`2^-63.00`) | Accepted (`DisproveTx_A` + 240-sat P2A CPFP `submitpackage: success`, `1,266` vB; mature `TakeTx_B`) | Accepted |
| Direct-to-legacy `DisproveTx` (negative control) | `2,763` B -> `9,987` B | `201` -> `199` | Bare legacy output inside dispute window | **Rejected (`scriptpubkey`)** | Accepted |
| `U_safe_p2wsh` (Stage 1->2 buffer) | `1,660` B | `189 / 201` | Real `(58,59*7)`, `n=64, k=6` (`2^-63.00`) | `SweepToVaultTx` rejected (`scriptpubkey`) | Accepted (single-miner opt-in) |
| `U_vault_legacy` (terminal vault at rest) | `9,987` B | `199 / 201` | Exact level-124 geometry (`REDUCED_D_FOR_CPU_CI` live; `124`-b real) | Rejected (`scriptsig-size`) | Accepted; DLP redirect rejected; `OP_NOP` malleation preserves exact destination/amount with zero presigned children |

- **Reorg claim-isolation verified (`8/8` anti-framing checks)**: After rolling back `AssertTx_A` (whose invalid `(0,0)` openings were already revealed on-chain), confirming valid `AssertTx_B` rejects `b_own`, `orphaned_a`, `mixed_ax_by`, and `mixed_bx_ay` across both fraud cases (`0` and `1`) in both mempool and consensus, and mature `TakeTx_B` relays and confirms cleanly.

---

## 3. Lean 4.19.0 Formal Verification (`KeylessSymmetry.lean`)

Kernel-checked with `leanprover/lean4:v4.19.0` (`lean-receipt.txt`): **9/9 theorems depend on ZERO axioms** (`does not depend on any axioms` — zero `sorryAx`, zero `Classical.choice`, zero `propext`).

| Theorem | Property Proven | Axioms |
|---|---|---|
| `keylessGrindingSymmetry` | Keyless Binohash/FindAndDelete yields exact `W_attacker = W_honest` for any theft output | none |
| `trapdoorRequiredForAsymmetry` | Strict grinding asymmetry (`W_attacker > W_honest`) requires a non-trivial secret trapdoor | none |
| `singleMinerSufficesForNonstandardVault` | Single opt-in miner (`optInHashrate > 0`) suffices for stock-consensus-valid nonstandard vaults | none |
| `softForkRequiredToBlockStockAcceptedTheft` | Minority miner coalition (`<= 50%`) cannot block a stock-consensus-valid theft (`C1` / `T_theft`) | none |
| `ce4BreaksPresignedLegacyChild` | Consensus-valid txid malleation of bare legacy parent invalidates every presigned child | none |
| `optionBClaimIsolation` | Domain-separated valid claim `B` cannot be framed by any cumulative history respecting domain `B` | none |
| `otherDomainDisclosurePreservesIsolation` | Appending arbitrary disclosures from orphaned domain `A` preserves domain `B` isolation | none |
| `urgentDisputeAllStandard` | Under `HybridGraphInvariant`, every urgent `CSV(delta)` dispute edge is standard P2P relayable | none |
| `hybridTerminalImmunityToCE4` | Under `HybridGraphInvariant`, terminal legacy malleation breaks zero presigned edges and preserves destination/amount | none |

---

## 4. Explicit Assumption & Security Classification

| Property / Component | Classification | Notes |
|---|---|---|
| Outpoint mutual exclusion, `CSV(delta)` lock, Lamport fraud checks, `OP_SIZE` / `FindAndDelete` verification | `bitcoin-consensus` | Enforced directly by unmodified Bitcoin Core 31.1 consensus |
| Non-terminal dispute relay (`AssertTx`, `DisproveTx` + 240-sat P2A CPFP, `TakeTx`) | `standard-p2p-relay` | Passes `-acceptnonstdtxn=0` public mempool without miner opt-in |
| Terminal vault funding (`SweepToVaultTx`) & spending (`VaultSpendTx`) | `single-miner-opt-in` | Stock-consensus valid, nonstandard; requires >= 1 opt-in miner (e.g. MARA Pool mainnet precedent), no deadline pressure |
| One-time PQSB pool secrecy & deletion of unused setup secrets | `setup-assumption` | Research scripts hold synthetic setup keys in memory; 1-of-N distributed setup remains future work |
| Honest challenger monitoring & submitting `DisproveTx` within `delta` blocks | `challenger-availability` | Required for all optimistic BitVM dispute graphs |
| Live Core 31.1 `legacy_four` spend (`D=(59,59,59,59)`) | `REDUCED_D_FOR_CPU_CI` | Exact level-124 `9,987`-B / `199`-op geometry; real `D=(56,56,56,56)` verified offline on Espresso mainnet `legacy-124-1` (`2^-124` classical, `~2^-62` Grover) |
| Keyless dynamic-output BitVM without presigned graphs or setup deletion | `OPEN (consensus-blocked)` | Provably impossible via keyless Binohash under stock consensus; requires `OP_CAT + TXCOMMIT + P2MR` soft fork or practical PQ witness encryption |

---

## 5. Reproduce Locally

```sh
# 1. Lean 4.19.0 formal proofs (zero axioms)
lean research/jb-pqvm-04/KeylessSymmetry.lean

# 2. Full live Core 31.1 (-acceptnonstdtxn=0) verification suite
BITCOIN_BIN=/path/to/bitcoin-31.1/bin \
  python research/jb-pqvm-04/run_all.py \
    /path/to/PQSB/pqai-btc-everything/implementation-app \
    research/jb-pqvm-04/local-core31-receipt.json
```
