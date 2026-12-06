# Errata for JB-KLVM-01 (`3929dbf1b936c5cb2fa53fc58c92c0c5c12c8bcb`)

This file records every overstatement, modeling gap, and synthetic-checker omission identified in the independent JB-KLVM-02 audit of `research/jb-klvm-01/`. The immutable baseline bundle `research/jb-klvm-01/` is **preserved completely unmodified**. None of these errata establish a new stock-consensus keyless BitVM candidate or refute the valid conditional lemmas; they restrict each conclusion to the premises actually proved.

---

## Erratum 1: Unverified SODT Coverage Claim & Missing Witness-Slot Realizability

- **Baseline statement (`jb-klvm-01/README.md`, `KeylessAuthSpec.lean`):** Claimed *"100% of unmodified stock Bitcoin Script ... interacts with `tx.vout` exclusively through `ScriptTree`"* and treated `sodtPublicResignPreservesEval` as establishing deterministic retargeting across arbitrary unconstrained public-key Bitcoin Scripts.
- **Defect:**
  1. `ScriptTree` is a 2-valued (`true`/`false`) abstract tree with concrete signature values attached per node. It omits **3-valued `abort` vs. `false` semantics** (`EvalChecksig` returns `bool` abort status separately from `bool& fSuccess`, `src/script/interpreter.cpp:386-391`), notably Tapscript's immediate abort on non-empty invalid 32-byte Schnorr signatures (`interpreter.cpp:369-371`) and `DERSIG` aborts (`interpreter.cpp:334-337`).
  2. `ScriptTree` omits **transaction-wide consensus checks** outside `EvalScript` (`CheckTransaction`, `CheckTxInputs` non-inflation, `GetLegacySigOpCount`, BIP68/finality) and **Tapscript validation-weight budget** (`50 + GetSerializeSize(witness.stack)`, `interpreter.cpp:1976`).
  3. `retargetTree` rewrites signature values independently at each node without proving that a **single concrete witness `w'`** realizes those independent values for the same locking script. Shared witness slots (`OP_DUP`, `OP_PICK`) and byte-inspection constraints (`OP_SIZE`, `OP_HASH`, `OP_EQUALVERIFY`, `FindAndDelete`) break independent realization (`ReviewScope.lean:separateChoicesNeedNotRealizeWitness`, `AuditCorrespondence.lean:concreteSharedSlotBreaksRealizability`, `concreteByteConstraintBlocksNaiveResign`).
- **Correction (JB-KLVM-02):**
  - *Fixed-witness output-blind transfer* is proved directly on a concrete 3-valued stack machine `MiniScript` (`concreteForwardOutputBlindTransfer`), explicitly conditioning on `ctx₁.txWideValid = ctx₂.txWideValid`.
  - *Transformed-witness realizability* is proved end-to-end on compiled `MiniScript` bytecode ONLY for the **Signature-Slot-Isolated (SSI)** sublanguage (`compileSSI_sound`, `ssiWitnessRealizability`, `concreteEndToEndSSIRealizability`). General non-SSI scripts with shared or byte-constrained signature slots remain outside this theorem.

## Erratum 2: Unlinked Synthetic `txcommit_verify` Checker in `jb-klvm-01/finite_models.py`

- **Baseline code (`jb-klvm-01/finite_models.py:249-253`):**
  ```python
  def txcommit_verify(tx: SpendTx, claimed_out: str, claimed_val: int, witness_digest: str) -> bool:
      proof_ok = (claimed_out == "split(carol=1075,bob=550)" and claimed_val == 1625)
      actual_d = toy_sighash(tx, "LEAF_V0", "ALL")
      return proof_ok and (witness_digest == actual_d)
  ```
- **Defect:** `txcommit_verify` checks `proof_ok` on `(claimed_out, claimed_val)` and separately checks `witness_digest == actual_d`, **without deriving `witness_digest` from `(claimed_out, claimed_val)`**. Consequently, passing `(tx_theft, claimed_out=honest, claimed_val=1625, witness_digest=sh_theft)` is wrongly accepted (`2` inconsistent accepts across the `27` `(actual, claimed, digest)` triples).
- **Scope note:** This defect affects **only** the synthetic Python checker in `jb-klvm-01/finite_models.py`. JB-KLVM-01's Lean theorem `txCommitPlusProofSoundnessDerivesAuthSoundness` already required `digestOf tx.prev tx.meta (claimedOutOf w) = actualSigHash tx`, and Spiral's patched Signet / Circle-STARK implementations derive the commitment in Script via `OP_CAT + OP_SHA256`.
- **Correction (JB-KLVM-02):** Repaired in `klvm02_audit_models.py` (`run_repaired_txcommit_audit`), deriving `expected = derive_commit(prev, meta, claimed)` and requiring `proof_valid ∧ supplied_digest == expected ∧ expected == actual_d` (`0` inconsistent accepts across all `27` triples), paired with `computationalBindingWithProvenance` in `AuditCorrespondence.lean`.

## Erratum 3: Conditional Fixed-Point Non-Existence vs. Computational Search Hardness

- **Baseline statement (`KeylessAuthSpec.lean:preFundingFixedDigestImpossible`):** Framed `preFundingFixedDigestImpossible` as showing a pre-funding constant cannot match a prevout-dependent digest.
- **Defect:** The theorem assumes `hNoFixedPoint : ∀ k, targetDigest (fundingTxid k) ≠ encodeConst k` directly as a hypothesis. Self-dependency does **not** logically imply non-existence of a fixed point (`ReviewScope.lean:nonconstantDependencyCanHaveFixedPoint`). Indeed, for a uniform random function $f : [N] \to [N]$, $\mathbb{E}[\#\text{fixed points}] = 1$ and $\Pr[\exists x,\; f(x) = x] = 1 - (1 - 1/N)^N \to 1 - 1/e \approx 0.6321$ (`klvm02_audit_models.py`, verified exhaustively for $N = 1 \dots 5$).
- **Correction (JB-KLVM-02):** Strictly separate *mathematical fixed-point existence* (which likely holds for a random 256-bit hash!) from *computational search infeasibility* ($\le q/N$ hit probability in $q$ random-oracle queries; formalized in `fixedPointExistsYetUnreachableByBoundedQueries`).

## Erratum 4: Absolute Signature Non-Existence vs. Computational Unforgeability (EUF-CMA)

- **Baseline statement (`KeylessAuthSpec.lean:unforgeableKeylessGateForcesFalseBranch`):** Defined `keyUnforgeableAt verify pk d := ∀ sig, verify pk d sig = false`.
- **Defect:** For real ECDSA / BIP340 Schnorr on secp256k1, a valid signature mathematically **exists** for every `(pk, d)`; unforgeability is the *computational* statement that no PPT prover/adversary without `sk` can *produce* one.
- **Correction (JB-KLVM-02):** Replaced with `computationalUnforgeabilityBreaksPublicCompleteness`, which preserves `∃ sig, verify pk d sig = true` while proving that public constructive completeness fails whenever no algorithm in the public prover class `PubProverCanFind` outputs a verifying signature.

## Erratum 5: Stipulated Two-Round Work Expressions & Non-Universal Legacy Resource Bounds

- **Baseline statements (`KeylessAuthSpec.lean:twoRoundBinohashBreaksSymmetry`, `sighashLeakErasesToyAsymmetry`, `concreteLegacyCeilingCorollaries`, `jb-klvm-01/README.md`):**
  1. Treated the cross-multiplied integer inequalities over `2 * M / c` vs. `M² / (F * c)²` as a theorem about concrete legacy Binohash trial distributions.
  2. Treated `concreteLegacyCeilingCorollaries` (`18,558` B fixed-key; `192`/`176` ops 9-byte dummy leaving `<= 9`/`<= 25` ops) together with Spiral's measured `3,104,345`-B Circle-STARK verifier as excluding *all* inline verifiers in bare legacy Script.
- **Defect:**
  1. The Lean inequalities are pure arithmetic consequences of stipulated closed-form expressions; they do not derive actual ECDSA-size trial independence, subset exhaustion probabilities, or proof-transcript soundness.
  2. A measured workload (`3,104,345` B Circle-STARK) and specific extractor encodings (`192`/`176` ops) do **not** constitute a universal circuit-complexity lower bound over all possible bare-legacy encodings or future proof systems.
- **Correction (JB-KLVM-02):** Scoped strictly in `conditionalInlineVerifierObstruction` (which explicitly takes class lower-bound premises `minExtOps`, `minVerOps`), leaving universal bare-legacy Script lower bounds over arbitrary unknown verifiers explicitly **OPEN**.

## Erratum 6: Coarse Contract Specification in `KeylessAuthSpec.lean` §1–§2

- **Baseline definitions:**
  - `SpecSoundness` required only `∃ π, authRel ...` (omitting **proof provenance**: which specific proof `π` witness `w` certifies);
  - `SpecCompleteness` asserted only `∃ m w, consensus ...` (omitting **public constructibility** from `(u, π, o)` without secrets);
  - `txCommitPlusProofSoundnessDerivesAuthSoundness` and `outpointBindingImpliesReplayResistance` assumed **literal global injectivity** of `actualSigHash` (impossible for a fixed-width 256-bit hash by Pigeonhole Principle);
  - `SpecPostFundingSelection` required only two distinct authorized outputs `o₁ ≠ o₂` (satisfiable by a static 2-item pre-committed menu);
  - `SpecValueConservation` modeled only a single input (`inValue tx.prev`).
- **Correction (JB-KLVM-02):** Repaired in `AuditCorrespondence.lean` §3 (`computationalBindingWithProvenance`, `finiteMenuMissesUnboundedTarget`, `multiInputValueAccounting`, `appendedOutputBreaksSingleRowFence`) using explicit proof extraction `extractProof w`, computational collision resistance `hNoAdvCollision` over bounded adversary class `AdvCanProduce`, multi-input/multi-output sum accounting, and explicit separation of finite menus vs. unbounded dynamic selection.

## Erratum 7: Stipulated 50% Enforcement Threshold vs. Full-Node & Activation Dynamics

- **Baseline statement (`KeylessAuthSpec.lean:strictExtensionRequiresSoftFork`):** Proved `¬ canEnforceChainRejection` for `optInHashrate ≤ stockHashrate` from the stipulated definition `canEnforceChainRejection := stockValid = false ∨ stockHashrate < optInHashrate`.
- **Defect:** The 50% inequality followed directly from the definition rather than a model of Bitcoin's full-node validation + PoW chain-selection rules. Economic validating full nodes enforce `extValid` locally regardless of hashrate (rejecting invalid blocks), while chain convergence vs. chain split depends on both PoW dynamics and economic node adoption.
- **Correction (JB-KLVM-02):** Separated cleanly in `stockValidityVsUpgradedEnforcement`: local miner filtering never alters an unupgraded stock node's validity verdict (`stockValid txTheft = true`), upgraded full nodes reject `txTheft` unconditionally (`extValid txTheft = false`), and the resulting stock-vs-upgraded disagreement defines the soft-fork activation / chain-split boundary (matching Spiral Signet `C1`).
