# JB-KLVM-01: Keyless BitVM Through Ossified Consensus Isomorphisms

**Status:** Mathematical research report, Lean `4.19.0` formalization (`21/21` kernel-checked theorems), synthetic finite-model verification (`6/6` unit tests), and reused empirical control audit.
**Base revision:** `c30bd301946d83cda89ef177cf564a8c7bfaaf59` (`research/jb-pqvm-05`).
**Scope:** Independent of the PQSB presigned custody graph. Real funds and production deployment are strictly outside scope.

---

## Executive Verdict (Acceptance Criterion)

We investigate whether **unmodified Bitcoin consensus semantics** (including miner-direct inclusion of consensus-valid nonstandard transactions) can express a **keyless, proof-conditioned dynamic transaction authorization relation** $\mathcal{R}(s_{\text{old}}, \pi, \text{out})$ with functionality comparable to Spiral's proposed `TXCOMMIT + OP_CAT + P2MR` construction (where a public computation proof determines the successor state, recipient, and payout amount *after* the funding output exists, with zero discretionary setup keys).

**Primary Result — A Stronger, Precisely Scoped Two-Pillar Obstruction Theorem (Not a New Stock-Consensus Candidate):**

1. **No documented ossified Bitcoin consensus mechanism preserves the required authorization relation** for general state-linked or multi-output/value-conserving keyless contracts.
2. **Repairing JB-PQVM-04's Scope (WP2 Core Discovery):** JB-PQVM-04's `KeylessSymmetry.lean` did **not** establish a universal impossibility of keyless Bitcoin Script. Beyond JB-PQVM-05's finding that publicness alone does not imply equal accepting density, we prove in Lean (`twoRoundBinohashBreaksSymmetry`) and verify exhaustively in finite models that **grinding symmetry (`W_attacker = W_honest`) is NOT even a universal law of keyless Binohash**: in an unbounded legacy-style language with `FindAndDelete`, `OP_SIZE <= D`, and a sound inline proof verifier $V(s_{\text{old}}, \pi, J)$, a **2-round chosen-transcript vs. pinned-target** Binohash construction achieves strict keyless asymmetry ($W_{\text{attacker}} > W_{\text{honest}}$) whenever $M > 2 F^2 c$ (requiring $W \ge 17$ bits/round to overcome legacy's $F = 240$ uncheckable sighash-flag leak, reaching $2^{25.19}\times$ asymmetry at $W = 42$).
3. **Why Stock Bitcoin Consensus Still Fails (The Stronger, Exact Obstruction):**
   - **Pillar 1 — Exact Structural Obstruction over Signature-Oracle Decision Trees (SODTs):** 100% of unmodified stock Bitcoin Script (legacy bare, P2SH, P2WSH, Tapscript) interacts with `tx.vout` exclusively through a finite adaptive decision tree of `Verify(pk, SigHash(tx, sc, ht), sig)` calls (`ScriptTree` in `KeylessAuthSpec.lean`). Across the entire SODT class, we prove unconditionally (zero axioms):
     - output-blind scripts (`SIGHASH_NONE`, `0x82`, `SIGHASH_SINGLE` constant-one, stock unknown Tapscript key types, hash/timelock-only scripts) admit **zero-work same-witness theft** (`sodtOutputBlindPreservesEval`);
     - unconstrained public-key scripts admit **deterministic $O(m)$ retargeting** across arbitrary `OP_IF`/`OP_NOT`/`OP_CHECKSIGADD`/`OP_CHECKMULTISIG` branching (`sodtPublicResignPreservesEval`);
     - unforgeable keyless gates (NUMS keys) **break completeness** (`unforgeableKeylessGateForcesFalseBranch`);
     - secret-key gates (setup committees, HORS keys, or single-party recipient keys on split/state-carrying UTXOs) **violate absence of discretionary authorization** (`singlePartyKeyDelegationBreaksSplitPolicy`);
     - pre-funding fixed digests induce a **prevout fixed-point cycle** (`preFundingFixedDigestImpossible`).
   - **Pillar 2 — Bare-Legacy Consensus Resource & Expressiveness Barrier Blocking Inline 2-Round Binohash:** The **only** remaining stock-consensus surface that couples `tx.vout` to stack-readable data without a secret trapdoor is legacy `FindAndDelete` + `OP_SIZE <= D` (2-round Binohash). Because BIP143 (SegWit v0) and BIP341 (Taproot) removed `FindAndDelete` and P2SH caps `redeemScript` at `520` B, Binohash is confined to **bare legacy `scriptPubKey`**, which hard-enforces **`10,000` bytes**, **`201` counted opcodes**, and **no `OP_CAT`, bitwise, or `OP_MUL`**.
     - Fixed-key `SIGHASH_SINGLE` 2-round `120C8` alone requires `18,558` B (`> 10,000` B, consensus-invalid).
     - Even under a new theoretical compression using **9-byte dummy signatures + witness-recovered pubkeys**, a 2-round `t = 8` extractor consumes **`192/201` counted opcodes** (`176` base + `16` pubkey rolls), leaving **only `9` non-push opcodes** (or `25` even ignoring pubkey rolls) and **zero `OP_CAT`** for an inline proof verifier $V(s_{\text{old}}, \pi, J)$ — whereas Spiral's minimal 32-row Fibonacci Circle-STARK verifier consumes **`3,104,345` bytes** across `72` Tapscript transactions *with* `OP_CAT`.
     - Externalizing $V$ to an off-chain referee or optimistic dispute fails because bare legacy cannot constrain `tx.vout` to pay a CSV-locked challengeable UTXO without a presigned graph or covenant (`CE1`–`CE5`), and minority miner-local policy cannot reject stock-consensus-valid thefts (`strictExtensionRequiresSoftFork`).

**Narrow degenerate exception documented explicitly:** For a **terminal, single-recipient, full-UTXO transfer** with *no* split payout, *no* state continuity, *no* value-conservation split, and an *online recipient*, `<proof_gate> <pk_recip> OP_CHECKSIG` enforces third-party theft resistance without setup keys, because `pk_recip` is the sole discretionary beneficiary. It does **not** generalize to multi-party payouts (SHZ-K1/K2), pooled reserves, or state-linked verifiers (Circle-STARK).

---

## WP1: Recovery of Jurassic Bitcoin & Spiral Research and Consensus Crosswalk

### 1.1 Classification of Documented Ossified Motifs, Seams, and Primitives

Recovered from `docs/grants/jurassic_design_motifs.tex`, `seam_digests_standalone.md`, `binohash_level_tools.md`, `covenant_limits.md`, `four_ossification_proposals.md`, `scripts/build_policy_envelope_mapping.py`, `docs/JB-FAD01.md`–`JB-FAD05.md`, and `docs/JB-PQBIND01.md`:

| Mechanism / Seam | Jurassic Motif & Paper Ref | Consensus vs. Relay Envelope | P1–P4 Admission Status | Computational & Authorization Properties | Preserves Keyless Proof-Bound Auth? |
|---|---|---|---|---|---|
| **FindAndDelete context split** (`SIGVERSION_BASE` `CHECKSIG`/`CHECKMULTISIG`) | Motif I (`Seam A`, `JB-FAD01..05`) | Consensus-live in bare legacy (`<=10` KB, `<=201` ops) & P2SH (`<=520` B); policy-dead (`CONST_SCRIPTCODE`, non-liftable even with `-acceptnonstdtxn=1`); absent in SegWit v0 & Tapscript | P1/P2/P3 (read-only digest knob) | Makes signed `scriptCode` depend on fed signature pushes; enables PoW-ground Script-readable digest `J` (Binohash) | **FAILS (O1–O4):** inline verifier blocked by 10 KB / 201-op / no-`OP_CAT` ceiling; external verifier breaks keyless binding |
| **`SIGHASH_SINGLE` constant-one (`0^63\|\|1`)** | Motif I (`Seam B`, `Fact 4 / R3`) | Consensus-live in legacy when `nIn >= len(vout)`; eliminated in BIP143/BIP341 | **Violates P2 & P3** (tripwire) | Breaks pre-funding circularity for embedded pool sigs (`JB-FAD01..05`), but completely independent of `tx.vout`; absence check decoy-evadable | **FAILS (SODT Thm 6):** zero output binding; reusable across arbitrary transactions |
| **Primitive 1 (`SINGLE\|ACP` aggregatable attestation)** | Motif I (`binohash_level_tools.md`) | Consensus-live & relay-standard (legacy/SegWit/Taproot) | P1, P2 (with tripwire), P3 | Composes independent `(input j, output j)` slots append-only; leaks appended outputs (`Fact 1`) and legacy input amounts | **FAILS:** discretionary signer keys; no global output fence alone |
| **Primitive 4 (`SINGLE\|ACP` authored + `ALL\|ACP` frozen)** | Motif I (`covenant_limits.md`, `Fact 5`) | Consensus-live & relay-standard (use BIP143 for input amount conservation) | P1, P3 | Sound no-soft-fork multi-party settlement: per-row ownership + closed output template | **FAILS:** requires interactive private-key signatures from each row owner and closer; not keyless |
| **`CHECKMULTISIG` dummy axis (`DUMMYGRIND`) & Primitive 2 (Handle Rotation)** | Motif II (`Seam C`, `binohash_level_tools.md`) | Legacy dummy policy-dead (`NULLDUMMY`) & consensus-invalid in SegWit v0 (BIP147); witness-era dual-`OP_RETURN` form relay-standard under Core 30.0 | P1, P3, P4 | Moves public handle / `txid` while keeping state commitment fixed; rotation invariance | **FAILS (by design P3):** strictly orthogonal to spend authorization; legacy un-fenced malleability causes `CE4` |
| **Carrier Camouflage (2014 sprays/batches/aggregators; cadence referee)** | Motif III (`jurassic_design_motifs.tex` §5.3, §8.3) | Ordinary topologies relay-standard; Core 30.0 datacarrier expansion removed explicit admission gating | P1, P3, P4 (referee layer) | Reduces protocol fingerprinting; zero on-chain consensus enforcement | **FAILS:** publication topology only; no consensus authorization semantics |
| **Binohash Covenant Mirages R1–R3** | `covenant_limits.md` §Limits | R1 (menu covenant), R2 (baked constant `K`), R3 (absence tripwire) | All three fail | R1: deleted push must ECDSA-verify; R2: core commits own `funding_txid` (fixed-point cycle); R3: reusable constant-one & decoy evasion | **FAILS (Thm 9):** proven structural dead ends |
| **Fixed-$R_{\min}$ ECDSA `OP_SIZE <= D` grinding** | Motif I (`JB-FAD02..05`, `JB-PQVM-04`) | Bare legacy / P2WSH consensus-live (bare legacy requires miner-direct) | Secret-pool: PQSB; Public-pool: Binohash | Turns signature byte length into $W$-bit PoW predicate on `SigHash(tx)` | **FAILS keylessly:** secret pool = presigned custody; public single-round = symmetry; 2-round = legacy op/byte ceiling |
| **`OP_CODESEPARATOR` + Hash-Committed Script Trees (P2SH/P2WSH/P2TR)** | BIP16/141/341/342 | Consensus-live & relay-standard | Domain separation / old-state anchor | Authenticates executing leaf & hardcoded `s_old`; separates round sighashes (`JB-FAD04/05`) | **PARTIAL ONLY:** authenticates `s_old`, but cannot read `tx.vout` or constrain `s_new` |
| **Unknown Tapscript key types & Unknown Witness v2–v16** | BIP341/342 upgrade hooks (`JB-PQBIND01`, Spiral `TXCOMMIT`/`P2MR`) | Stock consensus accepts unconditionally (anyone-can-spend); mempool rejects (`DISCOURAGE_UPGRADABLE_*`, non-liftable even with `-acceptnonstdtxn=1`) | Upgrade hook only | Zero restriction under stock consensus; strict soft-fork activation surface (`V_new ⊊ V_stock`) | **FAILS under stock consensus (SODT Thm 6 & Thm 15b):** requires >50% soft fork |

### 1.2 Functional Reference Comparison: Spiral's Private Signet & Circle-STARK Verifier

Spiral (`patrickdugan/Spiral` @ `c22156eb`) demonstrates the exact target functionality across four progressively stronger constructions on patched Bitcoin Core `d0f6d995` (`-keylessresearch=1`):

1. **Dynamic-Output Keyless Allowlist (`reference.py`, Signet Arm B):** `P2MR` (witness v2) + `OP_CAT` + `TXCOMMIT` (`key_version = 2`, 33-byte selector `0x02 || SHA256("BIPSpace/Keyless-CHECKSIG/TXCOMMIT-draft")`). A 212-byte leaf checks `SHA256(s_m) == H_m`, verifies recipient Merkle membership against a funded root using `OP_CAT + OP_SHA256`, reconstructs serialized `CTxOut` and the 212-byte BIP341 `SigMsg`, and aborts immediately if `TXCOMMIT != actual TapSighash`. Confirmed on patched Signet (**K4**); stock Core 30.2/31.1 accepts **C1** (stale-witness theft to Mallory) and forks; bare `TXCOMMIT` without a proof gate (**K3**) is anyone-can-spend even under the patch.
2. **Owner-Assigned Transfer & Multi-Output DLCs (Arm C, SHZ-K1, SHZ-K2):** Adding `OP_CHECKSIGFROMSTACK` (`0xcc`) verifies standard BIP340 FROST digit attestations without hash pre-commitments (`949` leaves for Trade 1; `8,282` leaves for a 3-trade netted book paying `1,475 / 1,250 / 825` sats). **SHZ-K2** stores owners in an unspendable `OP_RETURN` state leaf `TapBranch(C, TapLeaf(state))`, authenticates current owners via `sha_scriptpubkeys` inside `TXCOMMIT`, and enforces exclusive on-chain ownership transfer and fee floors via `sha_outputs`.
3. **72-Stage State-Linked Circle-STARK Verifier (`state-linked-verifier.md`, `circle_chain.py`, `CTRL-SPIRAL-CIRCLE`):** Executes the upstream 32-row Fibonacci PLONK verifier across `72` linked UTXOs `(a_i, R_i(s)) -> (a_i - 10_000, R_{i+1}(s'))` where `R_i(s) = TapBranch(L_i, TapLeaf(OP_RETURN s))`. Authenticates `s` via `sha_scriptpubkeys`, computes `s'` in Script, checks canonical lexicographic `TapBranch` ordering in Script (preventing witness-controlled ordering griefing), and forces `(a_i - fee, R_{i+1}(s'))` via `sha_outputs` + `TXCOMMIT`. Total compiled verifier: `3,104,345` bytes (`3,270,088` B total contract scripts, `3,437,720` WU, max `971` initial stack items, `223/223` Core `VerifyScript` vectors passing).

### 1.3 Crosswalk: Desired Abstract Operations vs. Existing Stock Consensus Predicates

| Desired Abstract Operation (Spiral Functional Target) | Spiral Patched Mechanism | Existing Stock Bitcoin Consensus Predicate | Gap / Obstruction Classification |
|---|---|---|---|
| **1. Authenticate spent old state $s_{\text{old}}$** | `sha_scriptpubkeys` in `TXCOMMIT` + `P2MR(TapBranch(L_i, D(s)))` | Hardcoded constant in P2SH/P2WSH/Tapleaf script (authenticates static $s_{\text{old}}$ per UTXO) | **Supported statically**, but cannot be passed dynamically to a newly created successor script without #5 below |
| **2. Verify transparent proof $\pi$ of $(s_{\text{old}}, \pi, \text{out}_{\text{claimed}})$** | Tapscript (`OP_CAT`, no 201-op/10 KB cap) + staged state-linked verification | Tapscript (lacks `OP_CAT`, `OP_MUL`, bitwise; cannot state-link across txs); Bare legacy (hard-capped at `10,000` B & `201` ops, no `OP_CAT`) | **Unlinked in Tapscript; resource-blocked in bare legacy** |
| **3. Reconstruct output commitment `sha_outputs` from $(s_{\text{new}}, \text{recip}, \text{amt})$** | `OP_CAT` + `OP_SHA256` + canonical `TapBranch` byte comparison | **None** (`OP_CAT`, `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT` disabled in all script versions) | **Absent in stock consensus** |
| **4. Bind claimed outputs to actual `tx.vout` (`claimed == actual`)** | `TXCOMMIT` 32-byte equality against BIP341 `TapSighash(SIGHASH_DEFAULT)` (immediate abort on mismatch) | **None exact.** Only `Verify(pk, SigHash(tx), sig)` boolean oracle; bare legacy `FindAndDelete` + `OP_SIZE <= D` extracts PoW digest `J`, uncheckable by inline verifier | **Core obstruction (SODT Pillar 1 + Legacy Ceiling Pillar 2)** |
| **5. Enforce exact value conservation & fee floor (`a_new + fee = a_old`)** | `sha_amounts` + `sha_outputs` in `TXCOMMIT` + 4-byte script arithmetic (`SHZ-K2` floor) | Global non-inflation `sum(vout) <= sum(vin)` only; Script cannot inspect `tx.vout[k].nValue` or `txin[i].nValue` | **Absent in stock consensus** (legacy sighash omits input amounts; BIP143/341 commit them only inside opaque `SigHash`) |
| **6. Authenticate external oracle/assignment signatures inside Script** | `OP_CHECKSIGFROMSTACK` (`0xcc`) on BIP340 messages (Arm C, SHZ-K1/K2) | Hashlock preimages (`OP_SHA256 EQUALVERIFY`) only; cannot verify arbitrary stack-message signatures | **Absent in stock consensus** (requires pre-committed hashes or soft fork) |
| **7. Eliminate key-path custody (keyless reserve output)** | `P2MR` (witness v2, depth $\ge 1$, no internal key) | P2TR with provably unspendable NUMS internal key (`H = lift_x(SHA256(...))`) or bare legacy / P2WSH | **Supported today** (NUMS P2TR / P2WSH / bare legacy already eliminate key-path custody, though without quantum-safe key-path absence of BIP360) |
| **8. Enforce outpoint replay resistance & one-spend** | BIP341 `sha_prevouts` in `TXCOMMIT` + Bitcoin UTXO set | Bitcoin UTXO one-spend + `SigHash` prevout commitment (when a non-degenerate signature binds `prev`) | **UTXO one-spend supported**, but witness replay on identical-script twin UTXOs fails unless `prev` enters a bound check |

---

## WP2: Audit of the Binohash Obstruction & Scope of Grinding Symmetry

### 2.1 Strict Three-Way Separation

Following WP2's audit requirement, we separate the evidence and theorems across `JB-PQVM-04`, `JB-PQVM-05`, and `JB-KLVM-01`:

1. **Empirical Evidence for Specific Public-Pool Constructions (Isolated Regtest):**
   - `CTRL-PQVM04` (`research/jb-pqvm-04/keyless_binohash_symmetry.py`, Core 31.1): Single-round keyless bare-legacy script (`105` B, `16` ops) with oracle preimage gate, binary `OP_IF` choosing fixed dummy `J_carol` vs. `J_alice`, and one `OP_SIZE <= D` gate (`D=58` live: Carol `186,833` tries, Mallory `24,256` tries, both consensus-accepted; `D=59` 16-trial mean ratio `0.549`). Proves empirical theft on *this specific single-round fixed-subset construction*.
   - `CTRL-FAD03A` & `CTRL-FAD05` (Core 30.2 + `bitcoin-rs` `dd6c2040`): Proves empirically that legacy Script cannot inspect trailing sighash bytes (`248/256` accepted under 59-byte gate; `0x82` payout alias; `F = 240` ALL-like flags per round enabling CE2 reorg front-running in `2^0.2` expected candidates at toy `10C5 x 2`), that HORS key `K` allows unilateral theft (`CE1`), that split inputs lack cross-input binding (`CE3`), that bare legacy admits `txid` malleation (`CE4`), and that single-fraud slashing fails (`CE5`).

2. **Conditional Mathematical Results Under Equal-Density Assumptions:**
   - `JB-PQVM-04/KeylessSymmetry.lean` proved `keylessGrindingSymmetry` and `trapdoorRequiredForAsymmetry` **by taking `digestUniform : ∀ p o1 o2, work p o1 = work p o2` and `noTrapdoorImpliesEqual` directly as fields of the record structures**.
   - `JB-PQVM-05/AssumptionAudit.lean` (`equalCountsEqualTrialLaw`, `publicPredicateCanDistinguish`) correctly identified that equal accepting counts over equal-sized uniform sampling spaces are the sufficient premise, and that **publicness alone does not imply equal counts** (countermodel: a public `TXCOMMIT` gate).
   - `JB-KLVM-01` (`equalDensityExactSymmetry`, verified over `1,274` finite pairs with `0` violations) confirms the exact scope: equal-density symmetry applies strictly to **Regime B1** (fixed-transcript / non-extracting public grinding where both honest and attacker grind the same single-target puzzle over a free nonce).

3. **General Claims About Expressiveness & The Regime B2 Countermodel to Universal Grinding Symmetry:**
   - **Critical Finding:** Grinding symmetry (`W_attacker = W_honest`) is **FALSE** as a universal claim even inside keyless Binohash!
   - Consider **Regime B2 (2-Round Chosen-Transcript vs. Pinned-Target Binohash + Sound Inline Verifier $V(s_{\text{old}}, \pi, J_1, J_2)$):**
     - Honest prover grinds Round 1 freely over $C(n,t)$ subsets (expected work $M/c$), then Round 2 freely (expected work $M/c$), giving additive work $W_{\text{honest}} = 2M/c$, and then generates a sound proof $\pi$ authenticating the discovered $(J_1, J_2)$ against $\text{tx}_{\text{honest}}$.
     - An attacker unable to forge $\pi$ for $\text{tx}_{\text{theft}}$ must reuse honest $\pi$, which **pins** both $J_1$ and $J_2$. Even with $F$ uncheckable sighash flags per round, simultaneous collision probability is $(Fc/M)^2$, giving $W_{\text{attacker}} = M^2 / (Fc)^2$.
     - **Lean Theorem 11 (`twoRoundBinohashBreaksSymmetry`)** & **Theorem 12 (`sighashLeakErasesToyAsymmetry`)** establish the exact algebraic threshold:
       $$W_{\text{attacker}} > W_{\text{honest}} \iff 2 F^2 c < M.$$
     - For actual legacy Bitcoin ($F = 240$, $c = 1$), the exact break-even threshold is $2 \cdot 240^2 = 115{,}200$ (**`16.814` bits/round**):

| $W$ (bits/round) | $M = 2^W$ | Honest $\log_2 W_H$ ($F=240$) | Attacker $\log_2 W_A$ ($F=240$) | Asymmetry $\log_2(W_A / W_H)$ | Breaks Symmetry? |
|---:|---:|---:|---:|---:|---|
| 8 (JB-FAD05 toy) | `256` | `9.000` | `0.186` (`256/225`) | `-8.814` | **No** (flag leak erases asymmetry; matches CE2 `2^0.2`) |
| 16 | `65,536` | `17.000` | `16.186` | `-0.814` | **No** (`65,536 <= 115,200`) |
| **17** | `131,072` | `18.000` | `18.186` | `+0.186` | **Yes** (crosses `115,200`) |
| 32 | `2^32` | `33.000` | `48.186` | `+15.186` | **Yes** |
| **42** | `2^42` | `43.000` | `68.186` | **`+25.186`** | **Yes** (keyless asymmetry without trapdoor!) |
| 48 | `2^48` | `49.000` | `80.186` | `+31.186` | **Yes** |

   - Exhaustive finite-universe checks (`M = 64`, `4,096` pairs) confirm exact ratios `32` (`F=1`), `8` (`F=2`), `2` (`F=4`), and reversal to `1/2` (`F=8`).

### 2.2 Why Stock Bitcoin Consensus Still Obstructs Regime B2 (Measured Legacy Frontier)

Because `FindAndDelete` exists **solely** in `SIGVERSION_BASE` (bare legacy `scriptPubKey`, hard-capped at `10,000` bytes and `201` counted opcodes including `OP_CHECKMULTISIG` key charges, with `OP_CAT`, bitwise, and `OP_MUL` disabled), we compute the exact bare-legacy budget frontier matching `scripts/jb_fad05_params.py` (reproducing JB-FAD05's exact measured `182` and `95` opcounts) alongside a theoretical **9-byte recovered-pubkey dummy-signature pool** optimization:

| Shape | Pool Mode | HORS? | Extractor Bytes | Counted Ops | Remaining Ops (`/201`) | Fits Bare Legacy? | Raw Subset Bits | Effective Bits (`F=240`) |
|---|---|---|---:|---:|---:|---|---:|---:|
| `10C5 x 2` | `fixed_key_single` | No | `2,198` | `122` | `79` | Yes | `15.95` | `0.14` |
| `10C5 x 2` | `fixed_key_single` | Yes | `2,728` (`2,695` meas.) | **`182`** | `19` | Yes | `15.95` | `0.14` |
| `48C5 x 2` | `fixed_key_single` | Yes | `9,872` (`9,896` meas.) | **`182`** | `19` | Yes | `41.42` | `25.60` |
| `120C8 x 1` | `fixed_key_single` | No | `9,346` (`9,350` meas.) | **`95`** | `106` | Yes | `39.61` | `31.71` |
| `120C8 x 1` | `fixed_key_single` | Yes | `11,954` (`11,996` meas.) | `143` | `58` | **No (>10 KB)** | `39.61` | `31.71` |
| `120C8 x 2` | `fixed_key_single` | No | `18,534` (`18,558` meas.) | `176` | `25` | **No (>10 KB)** | `79.22` | `63.41` |
| `120C8 x 2` | `recovered_dummy_9b` | No | `2,902` | **`192`** | **`9`** | Yes (extractor only) | `79.22` | `63.41` |
| `256C8 x 2` | `recovered_dummy_9b` | No | `5,622` | **`192`** | **`9`** | Yes (extractor only) | `97.08` | `81.27` |
| `256C9 x 2` | `recovered_dummy_9b` | No | `5,650` | **`212`** | `0` | **No (>201 ops)** | `106.65` | `90.84` |

**Result (`concreteLegacyCeilingCorollaries`):** Even with the theoretical 9-byte recovered-pubkey pool solving the 10 KB byte overflow of fixed-key `120C8 x 2`, extracting a `t = 8` two-round Binohash digest leaves **only `9` non-push opcodes** (`25` even ignoring recovered-pubkey positioning) and **zero `OP_CAT`**, compared to **`3,104,345` bytes** for Spiral's minimal Fibonacci Circle-STARK verifier. Without `OP_CAT`, legacy Script cannot even concatenate the `16` extracted selector integers `J = (j_1, ..., j_{16})` into a single SHA-256 preimage, let alone verify a proof of `Binohash(tx) == J` (legacy `SHA256d` + fixed-$R_{\min}$ ECDSA + application state transition). And per `CTRL-FAD05` (`CE3`), splitting rounds or the verifier across inputs has no consensus cross-input enforcement.

---

## WP3: Formal Authorization Specification & Assumption Audit

In `KeylessAuthSpec.lean` (§1–§2, §5), a keyless proof-conditioned contract is formalized as `ContractSpec O S P M Out W` with:
- authenticated funding state `oldState : O → S` and input amount `inValue : O → Nat`,
- application authorization relation $\mathcal{R} : S \to P \to \text{Out} \to \text{Prop}$,
- consensus acceptance predicate $C : \text{SpendTx}(O, M, \text{Out}) \to W \to \text{Prop}$.

### 3.1 The Seven Formal Contract Properties

1. **Completeness (`SpecCompleteness`):** $\forall u, \pi, o,\; \mathcal{R}(\text{oldState}(u), \pi, o) \implies \exists m, w,\; C(\langle u, m, o\rangle, w)$.
2. **Soundness / Transaction Binding (`SpecSoundness`):** $\forall \text{tx}, w,\; C(\text{tx}, w) \implies \exists \pi,\; \mathcal{R}(\text{oldState}(\text{tx.prev}), \pi, \text{tx.out})$.
3. **Post-Funding Output Selection (`SpecPostFundingSelection`):** For a fixed funding outpoint $u$, $\exists \pi_1, \pi_2, o_1 \neq o_2$ both authorized by $\mathcal{R}(\text{oldState}(u), \cdot, \cdot)$, and $\exists o_{\text{bad}}$ unauthorized by all $\pi$.
4. **Value Conservation (`SpecValueConservation`):** $\forall \text{tx}, w,\; C(\text{tx}, w) \implies \text{outValue}(\text{tx.out}) \le \text{inValue}(\text{tx.prev})$, strengthened to exact payout/fee equality in `boundPayoutRejectsShave` and `stateLinkedInductionSafety`.
5. **Replay Resistance (`SpecOutpointReplayResistant`):** A witness accepted for funding outpoint $u_1$ cannot replay on $u_2 \neq u_1$ (`outpointBindingImpliesReplayResistance`).
6. **State Continuity (`ValidChain`, `stateLinkedInductionSafety`):** Over any $k$-stage transition list $(a_0, s_0) \to \dots \to (a_k, s_k)$ where each stage authenticates `oldState` and enforces `(newState, a_{i+1} + fee = a_i)`, induction proves $\text{StateReachable}(s_0, s_k)$ and exact cumulative fee conservation $a_k + k \cdot \text{fee} = a_0$.
7. **Absence of Discretionary Setup Authorization (`SpecNoDiscretionaryBypass`):** No party holds a secret key enabling $C(\langle u, m, o_{\text{bad}}\rangle, w)$ for an unauthorized $o_{\text{bad}}$ (implied by `SpecSoundness` via `soundnessImpliesNoBypass`).

### 3.2 Proof Validity $\neq$ Transaction Binding

`KeylessAuthSpec.lean` explicitly separates **proof validity** (`proofValid(oldState, π, claimedOut)`) from **transaction binding** (`digestOf(prev, meta, claimedOut) = actualSigHash(tx)`):
- `proofValidityWithoutBindingFailsSoundness` proves that verifying $\pi$ against a witness-claimed output without binding `claimedOut = tx.out` breaks `SpecSoundness` completely on the very first honest proof (matching `JB-FAD05` referee-only checks and `state_linked_chain_audit` unbound controls).
- `bareTxCommitWithoutProofFailsSoundness` proves the dual failure (Spiral Signet **K3**): binding `actualSigHash(tx)` with no proof gate makes the output anyone-can-spend.
- `txCommitPlusProofSoundnessDerivesAuthSoundness` derives `SpecSoundness` **only** from the conjunction of proof soundness (`hProofSound`) and collision-resistant output binding (`hDigestBindsOut`), making every cryptographic hypothesis explicit rather than assumed implicitly.

### 3.3 Complete Assumption Ledger

| Domain | Explicit Assumption | Impact if Violated |
|---|---|---|
| **Miners & Consensus Majority** | Stock consensus rules enforced by >50% hashrate + validating full nodes; soft-fork extensions (`TXCOMMIT`, `OP_CAT`, `P2MR`, `CSFS`) require >50% enforcing hashrate + upgraded full nodes. Nonstandard stock-valid spends require $\ge 1$ opt-in miner (`optInHashrate > 0`). | Minority opt-in miners cannot block stock-valid thefts (`strictExtensionRequiresSoftFork`, Signet `C1` chain split); pre-validation compact-block relay propagates invalid blocks to stock nodes (`Private Signet/RESULTS.md`). |
| **Public Proof Material** | All proof witnesses $\pi$, preimages, selectors, and script constants are public upon broadcast/confirmation (no reliance on hiding witness data from miners or reorg attackers). | Revealed `scriptSig` preimages/selectors can be copied by miners or post-reorg attackers (`CTRL-FAD05` CE2, `CTRL-PQVM04` Mallory theft). |
| **Cryptographic Hardness** | Collision resistance of SHA-256 / `TapSighash` on `(prev, meta, out, tapleaf)`; EUF-CMA of ECDSA/Schnorr for secret-key controls; soundness & zero-knowledge/transparency of the compiled proof system (e.g., STWO Circle-STARK, unverified for production security in `CTRL-SPIRAL-CIRCLE`). | `TapSighash` collision breaks `hDigestBindsOut` (`Thm 4`); proof-system bug lets anyone satisfy `proofValid` for `oBad`; shared verifier bugs affect all committed vaults. |
| **Data Availability** | For multi-stage state-linked verifiers (`circle_chain.py`), later stage witnesses and intermediate state openings $s_i$ must remain available after stage $i$ confirms; for optimistic disputes, challengers must observe on-chain assertions. | Unavailable intermediate witnesses stall sequential verification mid-chain (locked funds unless a separate recovery/timeout branch exists); withheld data breaks optimistic challengeability. |
| **Chain Reorganizations** | Confirmed transactions may be reorged back to mempool/unconfirmed state; any revealed witness data (`scriptSig`, HORS preimages, oracle scalars) persists across competing forks. | Enables `CE2` front-running after reorg (`CTRL-FAD05`), race conditions on unconfirmed transfers (`SHZ-K2` pre-confirmation), and stale CET replay if rollover is reorged (`ROLLOVER_DESIGN.md`). |

---

## WP4: Six-Class Enforcement Model Comparison & Soft-Fork Research Lane

Evaluated in `finite_models.py` (`evaluate_enforcement_models`) with Spiral's patched Signet (`Arm A/B/C`, `SHZ-K1/K2`, `circle_chain.py`) as the functional reference:

| WP4 Enforcement Class | Representative Constructions | Comp. | Sound / Tx-Bound | Dynamic Post-Fund | Exact Value | Replay Resist. | State Cont. | No Setup Key | Soft Fork? | Blocking Failure / Trust Boundary |
|---|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| **1. Stock-consensus enforcement** | Unmodified Core scripts; single-round keyless Binohash (`JB-PQVM-04`); bare legacy 2-round Binohash | Y | **N** | Y | **N** | **N** | **N** | Y | No | SODT Pillar 1 (zero-work / $O(m)$ retargeting / incomplete NUMS) + Legacy Pillar 2 (`<=9` ops left out of `201`, no `OP_CAT`) |
| **2. Miner-local inclusion policy** | Single opt-in miner (`MARA` precedent, `generateblock`); hypothetical miner-local `TXCOMMIT`/referee filter | Y | **N** | Y | **N** | **N** | **N** | Y | No | `optInMinerIncludesStockValidNonstd` unlocks *inclusion* only; `strictExtensionRequiresSoftFork` proves minority miners **cannot** enforce rejection of stock-valid thefts (Signet `C1`) |
| **3. External proof verification** | `JB-FAD04/05` Python referee; UTXORef testnet4 route & cadence referees; client-side validation | Y | **N** | Y | **N** | **N** | **N** | **N** (HORS) | No | `proofValidityWithoutBindingFailsSoundness`: Core accepts `CE1`/`CE2` on-chain even when the referee rejects them |
| **4. Optimistic dispute enforcement** | BitVM / BitVM2 / `JB-PQVM-03/04` presigned `CSV(delta)` dispute graph | Y | Y* | **N** | Y* | Y | **N** | **N** | No | \*Conditional on presigned transaction graph fixed *before* funding, setup-secret deletion (or 1-of-N honesty), and honest challenger availability within `delta` blocks |
| **5. Secret-dependent authorization** | Spiral `Arm A` adaptor DLC; `JB-FAD05` HORS key `K`; Jurassic Prim 4 (`SINGLE\|ACP + ALL\|ACP`); `<pk_recip> CHECKSIG` | Y | **N** | **N** | **N** | Y | **N** | **N** | No | `sodtPublicResignPreservesEval` / `singlePartyKeyDelegationBreaksSplitPolicy`: key holder has unilateral discretionary bypass (`CE1`, Arm A compromised keys, split-payout defection) |
| **6. Proposed consensus extensions (Soft-Fork Research Lane)** | Spiral `TXCOMMIT + OP_CAT + P2MR` (`Arm B`, `circle_chain.py`), `+ CSFS` (`Arm C`, `SHZ-K1/K2`); `JB-PQBIND01` (`KEYTYPE 0x51`) | Y | **Y\*** | **Y** | **Y** | **Y** | **Y** | **Y** | **Yes** | \*Conditional on >50% soft-fork activation, SHA-256 binding, and verifier soundness; stock nodes accept `C1` theft and fork (`CTRL-SPIRAL-SIGNET`, `CTRL-PQBIND01`) |

### Soft-Fork Research Lane Specification

Every candidate that achieves full keyless proof-conditioned dynamic output authorization belongs strictly in the **soft-fork research lane** (`V_new ⊊ V_stock`), requiring explicit new consensus validation semantics:
1. **Minimal Digest-Comparison Surface (`TXCOMMIT` + `OP_CAT` + `P2MR`):** Reuses BIP341 `TapSighash(SIGHASH_DEFAULT)` with immediate abort on 32-byte mismatch (`key_version = 2`), Tapscript `OP_CAT` (BIP347) to assemble serialized `CTxOut` and `SigMsg`, and script-only `P2MR` (BIP360) or NUMS P2TR. Demonstrated end-to-end in Spiral's Arm B (`K4/C1/K3`) and 72-stage Circle-STARK chain (`CTRL-SPIRAL-CIRCLE`).
2. **Signature-Authenticating Extension (`+ OP_CHECKSIGFROMSTACK`, BIP348):** Removes oracle hash pre-commitments and enables counterparty-free position assignment and exclusive state-leaf ownership transfer (`Arm C`, `SHZ-K1`, `SHZ-K2`).
3. **Key-Type Encapsulated Binding (`JB-PQBIND01` `KEYTYPE 0x51`):** Demonstrates locked sighash modes + output commitment + WOTS+C inside an unknown Tapscript key type, with an explicit differential containment matrix (`V(PQBIND) ⊊ V(Core 31.1)`) and measured `80` B Tapscript relay cliff.
4. **Alternative Hypothetical Legacy Soft Fork (Analytical Baseline):** Lifting `MAX_SCRIPT_SIZE`, `MAX_OPS_PER_SCRIPT`, and enabling `OP_CAT` in legacy Script (or adding `FindAndDelete` + sighash-flag inspection to Tapscript) would allow Regime B2 2-round Binohash + inline verifier to function probabilistically — **strictly worse** in proof-of-work cost, weight, malleability (`CE4`), and security margin than directly activating `TXCOMMIT + OP_CAT` in Tapscript!

---

## WP5: Formal Verification, Finite-Model Verification & Reproduction

### Lean `4.19.0` Theorem & Axiom Audit (`KeylessAuthSpec.lean`)

Verified locally and in CI with `leanprover/lean4:v4.19.0` (`lean-receipt.txt`): **21/21 theorems verified**, **0 `sorryAx`**, **0 `Classical.choice`**, **0 `Quot.sound`** (`18` zero-axiom, `3` `[propext]`-only from core `Nat` arithmetic lemmas):

| # | Theorem | Section / Property Proven | Axioms |
|---:|---|---|---|
| 1 | `soundnessImpliesNoBypass` | WP3 `SpecSoundness` excludes discretionary bypass to disallowed `oBad` | none |
| 2 | `proofValidityWithoutBindingFailsSoundness` | Proof validity without `tx.out` binding admits theft for every `oBad` | none |
| 3 | `bareTxCommitWithoutProofFailsSoundness` | Bare `TXCOMMIT` without proof gate is anyone-can-spend (Signet `K3`) | none |
| 4 | `txCommitPlusProofSoundnessDerivesAuthSoundness` | Sound proof verifier + collision-resistant `TXCOMMIT` derive `SpecSoundness` | none |
| 5 | `outpointBindingImpliesReplayResistance` | Outpoint-injective `SigHash` prevents cross-outpoint witness replay | none |
| 6 | `sodtOutputBlindPreservesEval` | Output-blind SODT accepts exact same witness on `oBad` (0-work theft) | none |
| 7 | `sodtPublicResignPreservesEval` | Unconstrained public-key SODT retargets deterministically to `oBad` | none |
| 8 | `unforgeableKeylessGateForcesFalseBranch` | Unforgeable NUMS gate makes `onTrue` unreachable (fails completeness) | none |
| 9 | `singlePartyKeyDelegationBreaksSplitPolicy` | Single-party `<pk_P> CHECKSIG` lets `P` steal counterparty/reserve split | none |
| 10 | `preFundingFixedDigestImpossible` | Pre-funding baked constant cannot match own `fundingTxid`-dependent digest | none |
| 11 | `equalDensityExactSymmetry` | Equal accepting counts imply identical trial laws & miss numerators | none |
| 12 | `twoRoundBinohashBreaksSymmetry` | 2-round chosen-transcript vs. pinned-target breaks symmetry for `2*F^2*c < M` | `[propext]` |
| 13 | `sighashLeakErasesToyAsymmetry` | Sighash-flag leak reverses asymmetry whenever `M <= 2*F^2*c` (JB-FAD05 CE2) | `[propext]` |
| 14 | `legacyOpsOverflowObstruction` | Combined counted ops `> 201` rejected by bare-legacy consensus | none |
| 15 | `legacyBytesOverflowObstruction` | Combined script bytes `> 10,000` rejected by bare-legacy consensus | none |
| 16 | `concreteLegacyCeilingCorollaries` | Fixed-key `120C8x2` (`18,558` B) overflows; 9-byte dummy leaves `<= 9` ops (`<= 25` base) | none |
| 17 | `stateLinkedInductionSafety` | Bound $k$-stage chain preserves reachability & `a_k + k*fee = a_0` | `[propext]` |
| 18 | `unboundOldStateAdmitsInvalidJump` | Omitting old-state authentication admits invalid state jump in 1 step | none |
| 19 | `boundPayoutRejectsShave` | Bound output value rejects any 1-sat shaved output | none |
| 20 | `optInMinerIncludesStockValidNonstd` | Single opt-in miner (`optInHashrate > 0`) suffices for nonstandard inclusion | none |
| 21 | `strictExtensionRequiresSoftFork` | Minority miners (`<= 50%`) cannot enforce any strict extension `V_new ⊊ V_stock` | none |

### Reproduce Locally (CPU-only, <2 seconds)

```sh
# 1. Lean 4.19.0 formal proofs and axiom audit
lean research/jb-klvm-01/KeylessAuthSpec.lean

# 2. Synthetic finite-model unit tests and deterministic receipt check
cd research/jb-klvm-01
python -m unittest test_jb_klvm01 -v
python finite_models.py --output /tmp/klvm01-finite-model-receipt.json
diff -u finite-model-receipt.json /tmp/klvm01-finite-model-receipt.json
```

---

## Explicit Limitations

1. **Abstract Formalization Scope:** `KeylessAuthSpec.lean` models the exact Bitcoin Script output-reading interface (`ScriptTree`), exact rational grinding thresholds, exact bare-legacy consensus ceilings, and exact miner-majority boundaries. It does **not** mechanize SHA-256, secp256k1 ECDSA/Schnorr algebraic equations, or Bitcoin Core's C++ parser inside Lean.
2. **Non-Cryptographic Synthetic Models:** `finite_models.py` uses deterministic synthetic finite models and reused regtest/Signet receipts (`EVIDENCE-INVENTORY.md`); it does not mine new blocks or claim production security for toy fixtures (`15.95`-bit JB-FAD05, `REDUCED_D_FOR_CPU_CI` JB-PQVM-04, 8-query Fibonacci Circle-STARK).
3. **Witness Encryption / Obfuscated Signing Out of Stock Consensus:** An idealized functional signature or indistinguishability obfuscation (`iO`) wrapping a setup-generated signing key `sk` is excluded because (i) authorization enforcement lives in cryptographic obfuscation of a secret trapdoor rather than Bitcoin Script consensus semantics, and (ii) no practical construction for ECDSA/Schnorr over Bitcoin `SigHash` exists.
4. **Degenerate Single-Recipient Case:** As documented above, `<proof_gate> <pk_recip> OP_CHECKSIG` is feasible under stock consensus *only* when the entire UTXO transfers unconditionally to one online recipient key with no multi-output split, no fee/change conservation, and no state continuity.
5. **Verifier Feasibility Even Under Soft Forks:** Achieving `TXCOMMIT + OP_CAT + P2MR` solves the transaction-binding obstruction, but compiling a production-security, application-complete transparent proof verifier within practical block-weight, witness-stack (`1,000` items), and data-availability bounds remains an open engineering problem in the soft-fork lane.

---

## Next Mathematical Question

> **What is the minimal consensus-layer extension — measured by new validation rules, script-weight overhead, and soft-fork activation surface — that achieves both (a) post-funding dynamic output binding and multi-stage state continuity without discretionary setup keys, and (b) bounded per-transition verifier weight and trustless recovery/fee-bumping under adversarial data unavailability?**

Specifically, comparing `TXCOMMIT + OP_CAT + P2MR` (general programmable introspection with `~3.1` MB staged Circle-STARK overhead today) against narrower structured primitives (e.g., `OP_TEMPLATEHASH` / `CTV` + `CSFS` + `OP_INTERNALKEY`, or `KEYTYPE 0x51` / `TXCOMMIT` paired with succinct folding / recursive STARKs and native recovery branches) defines the exact frontier for the soft-fork research lane.
