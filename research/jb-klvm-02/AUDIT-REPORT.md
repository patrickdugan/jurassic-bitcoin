# JB-KLVM-02: Independent Mathematical Audit of Keyless BitVM Through Ossified Bitcoin Consensus Mechanisms

**Status:** Completed independent mathematical audit, Lean `4.19.0` correspondence formalization (`15` new theorems + `4` review preflight theorems + `21` preserved baseline theorems = `40` verified theorems), CPU-only finite-model audit (`10/10` unit tests), and pinned Bitcoin Core `v30.0` (`d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3`) consensus source inspection.
**Prepared review base:** `75629f9d659ee30898e540e8246fb1634b5a3aec` (`research/jb-klvm-02-review`).
**Preserved baseline:** `3929dbf1b936c5cb2fa53fc58c92c0c5c12c8bcb` (`research/jb-klvm-01/`, preserved untouched).
**Scope:** Strictly independent of Lightninger and PQSB presigned graph optimization. Abstract interpreter and finite-logic level only — no live spending, no exploit code, no cryptographic forgery, no real funds.

---

## Executive Verdict (WP5 Summary)

1. **No universal impossibility theorem for all stock Bitcoin Script is proved**, and **no new stock-consensus keyless BitVM candidate is established.**
2. **Exact Proved Class Obstruction Boundary (Transferred to Concrete Consensus):**
   - **Class 1 — Output-Blind Scripts (Fixed-Witness Unconditional Transfer):** For *every* concrete script across legacy bare, P2SH, SegWit v0, and Tapscript whose executed signature checks are invariant between `out₁` and `out₂` (hashlocks, timelocks, `SIGHASH_NONE`, out-of-range legacy `SIGHASH_SINGLE`, stock unknown Tapscript key types, unknown witness versions `v2..v16`), any accepted spend transfers with the **exact same witness `w`** to `out₂` whenever `out₂` satisfies transaction-wide consensus validity (`CheckTransaction`, `CheckTxInputs`, sigop caps). Proved directly on a concrete 3-valued stack machine (`JBKLVM02.concreteForwardOutputBlindTransfer`).
   - **Class 2 — Signature-Slot-Isolated (SSI) Unconstrained Public-Key / Discretionary-Key Scripts (Concrete Witness-Realizable Transfer):** For every concrete script compiled from `SSITree` (`compileSSI`, supporting `OP_CODESEPARATOR`, nested `OP_IF`, and 3-valued `sigTrue`/`sigFalse`/`sigAbort`) whose signature witness slots are pairwise disjoint (`DistinctSlots`) and not byte-constrained by `OP_SIZE`/`OP_HASH`/`OP_EQUALVERIFY`/`FindAndDelete`, an accepted spend transfers to any `txWideValid` target output `out₂` via a **single concrete transformed witness `w'`** (`JBKLVM02.concreteEndToEndSSIRealizability`, verified exhaustively across `32` trees / `256` trials with `0` mismatches), conditional on Tapscript witness validation-weight sufficiency when `SigVersion::TAPSCRIPT` is used.
   - **Class 3 — Unforgeable Keyless Gates (Computational Completeness Failure):** Under computational unforgeability (preserving the mathematical existence of ECDSA/Schnorr signatures), any script whose accepting paths require passing a signature check under a key with no publicly accessible signing oracle fails public constructive completeness (`JBKLVM02.computationalUnforgeabilityBreaksPublicCompleteness`).
   - **Class 4 — Fixed-Layout Bare-Legacy Inline Binohash (Conditional Resource Obstruction):** For specific bare-legacy layouts (`18,558` B fixed-key `120C8x2`; `192`/`176` ops 9-byte recovered-pubkey `120C8x2`), `MAX_SCRIPT_SIZE = 10,000` B and `MAX_OPS_PER_SCRIPT = 201` leave `<= 9` ops (`<= 25` base) and zero `OP_CAT`. Under any explicit class lower bound `minExtOps + minVerOps > 201`, no member fits bare legacy (`JBKLVM02.conditionalInlineVerifierObstruction`).
3. **Explicitly Open Proof Obligations for Stock Consensus (Kept Open):**
   - **Non-SSI Scripts with Shared or Byte-Constrained Signature Slots:** Scripts that duplicate a signature slot across multiple `CHECKSIG` checks (`concreteSharedSlotBreaksRealizability`) or apply `OP_SIZE`/`OP_HASH`/`OP_EQUALVERIFY`/`FindAndDelete` to signature bytes (`concreteByteConstraintBlocksNaiveResign`) lie **outside** SSI witness realizability and require dedicated cryptographic/computational analysis rather than abstract tree rewriting.
   - **Universal Bare-Legacy Circuit / Verifier Lower Bound:** Whether *every* sound inline verifier for a post-funding proof-conditioned transaction relation (under arbitrary encodings of `FindAndDelete` + `OP_SIZE` + 4-byte arithmetic + single-item SHA-256/HASH160) exceeds `201` non-push opcodes or `10,000` bytes without `OP_CAT` remains a **formal complexity open problem** (no universal lower bound is inferred from Spiral's `3,104,345`-B Circle-STARK workload).
   - **Concrete Cryptographic Reduction for Multi-Round Binohash Grinding:** Deriving exact non-asymptotic ECDSA DER-length distributions, cross-round independence, and proof-transcript soundness in the random-oracle / algebraic-group model remains open beyond the idealized rational inequalities of JB-KLVM-01.
   - **Cryptographic Obfuscation / Functional Signatures (`iO`) Outside Script:** Remains outside Bitcoin Script semantics (no practical construction; relies on obfuscating a setup secret).

---

## WP1: Baseline Reproduction, Theorem-by-Theorem Verdict, and Errata

### 1.1 Independent Reproduction of Baseline & Review Preflight

- **JB-KLVM-01 baseline (`3929dbf1b936c5cb2fa53fc58c92c0c5c12c8bcb`, unmodified):**
  - `python -m unittest test_jb_klvm01 -v`: `6/6` passed (`0.007` s).
  - `finite_models.py` output byte-identical to committed `finite-model-receipt.json` (`sha256:87a8c8302f1967b03ccbf07143b39046137813e8756bfaa95590646244757668`).
  - `lean research/jb-klvm-01/KeylessAuthSpec.lean` (Lean `4.19.0`): `21/21` theorems verified (`18` zero-axiom, `3` `[propext]`-only, `0` `sorryAx`, `0` `Classical.choice`, `0` `Quot.sound`); source `sha256:121d0df0df2778c5e0b7514caba76e52ddc594036c32475b297c015a0efa069f`.
- **JB-KLVM-02 review preflight (`75629f9d659ee30898e540e8246fb1634b5a3aec`, unmodified):**
  - `python -m unittest test_review_preflight -v`: `5/5` passed (`0.011` s, LF checkout).
  - `lean research/jb-klvm-02/ReviewScope.lean`: `4/4` theorems zero-axiom (`separateChoicesNeedNotRealizeWitness`, `linkedProofHasActualScope`, `nonconstantDependencyCanHaveFixedPoint`, `realizedAcceptance`).

### 1.2 Theorem-by-Theorem Audit Verdict (All 21 Baseline Theorems)

Full machine-readable ledger in `audited-theorem-verdicts.json`; detailed corrections in `ERRATA-JB-KLVM-01.md`.

| # | JB-KLVM-01 Theorem | Audit Class | Axioms | Transfer Verdict to Concrete Bitcoin Consensus | Erratum |
|---:|---|---|---|---|---|
| 1 | `soundnessImpliesNoBypass` | `definition` | none | Abstract spec implication only; no computational/setup model. | E6 |
| 2 | `proofValidityWithoutBindingFailsSoundness` | `conditional-theorem` | none | **Transfers** to any script/referee omitting `tx.out` binding (corroborated by JB-FAD05). | — |
| 3 | `bareTxCommitWithoutProofFailsSoundness` | `conditional-theorem` | none | **Transfers** to bare `TXCOMMIT` leaves (corroborated by Spiral Signet `K3`). | — |
| 4 | `txCommitPlusProofSoundnessDerivesAuthSoundness` | `conditional-theorem` | none | Conditional on global injectivity; concrete consensus requires **computational collision resistance + provenance** (`JBKLVM02` Thm 6). | E2, E6 |
| 5 | `outpointBindingImpliesReplayResistance` | `conditional-theorem` | none | Conditional on computational collision resistance on `prev` for a fixed witness; does not block fresh-witness spends of twin identical-script UTXOs. | E6 |
| 6 | `sodtOutputBlindPreservesEval` | `conditional-theorem` | none | **Transfers cleanly** for fixed witness `w` via `concreteForwardOutputBlindTransfer`, adding explicit `txWideValid` & 3-valued checkSig invariance. | E1 |
| 7 | `sodtPublicResignPreservesEval` | `conditional-theorem` | none | **Does NOT transfer universally.** Transfers strictly to **SSI (`DistinctSlots`)** scripts via `concreteEndToEndSSIRealizability`; fails on shared/byte-constrained slots. | E1 |
| 8 | `unforgeableKeylessGateForcesFalseBranch` | `conditional-theorem` | none | Premise `∀ sig, verify = false` is stronger than EUF-CMA; repaired to bounded-prover completeness failure (`JBKLVM02` Thm 7). | E4 |
| 9 | `singlePartyKeyDelegationBreaksSplitPolicy` | `conditional-theorem` | none | **Transfers** to single-slot unconstrained `<pk_P> CHECKSIG` (1-slot SSI) with `txWideValid`; does not classify constrained recipient scripts. | E1 |
| 10 | `preFundingFixedDigestImpossible` | `conditional-theorem` | none | Assumes `hNoFixedPoint` directly; concrete barrier is **computational search hardness** (`~2^256` ROM), not non-existence (`JBKLVM02` Thm 10). | E3 |
| 11 | `equalDensityExactSymmetry` | `conditional-theorem` | none | Elementary finite-count identity; concrete scope limited to equal-density constructions (JB-PQVM-04). | — |
| 12 | `twoRoundBinohashBreaksSymmetry` | `conditional-theorem` | `[propext]` | Arithmetic consequence of stipulated expressions `2M/c` vs. `M²/(Fc)²`; does not derive concrete ECDSA trial laws or verifier soundness. | E5 |
| 13 | `sighashLeakErasesToyAsymmetry` | `conditional-theorem` | `[propext]` | Arithmetic complement; consistent with JB-FAD05 CE2 (`F=240`, `W=8`), not a concrete distribution proof. | E5 |
| 14 | `legacyOpsOverflowObstruction` | `verified-concrete-consensus` | none | **Exact match** to Core `v30.0` `MAX_OPS_PER_SCRIPT = 201` (`script.h:31`, `interpreter.cpp:449-454, 1118-1120`). | E5 |
| 15 | `legacyBytesOverflowObstruction` | `verified-concrete-consensus` | none | **Exact match** to Core `v30.0` `MAX_SCRIPT_SIZE = 10000` (`script.h:40`, `interpreter.cpp:427-429`). | E5 |
| 16 | `concreteLegacyCeilingCorollaries` | `empirical-observation` | none | Verified for the specific `jb_fad05_params.py` and 9-byte-dummy layouts; **not** a universal lower bound over all encodings/verifiers. | E5 |
| 17 | `stateLinkedInductionSafety` | `conditional-theorem` | `[propext]` | Conditional structural induction; requires actual `sha_scriptpubkeys` + `sha_outputs` enforcement (Spiral patched Core). | — |
| 18 | `unboundOldStateAdmitsInvalidJump` | `conditional-theorem` | none | **Transfers** to any unauthenticated old-state verifier (Spiral isolated controls). | — |
| 19 | `boundPayoutRejectsShave` | `definition` | none | Elementary value inequality; on-chain enforcement requires output-value binding. | — |
| 20 | `optInMinerIncludesStockValidNonstd` | `definition` | none | Stipulated model includability; corroborated by Core `generateblock` & MARA Pool precedent (no latency/fee model). | E7 |
| 21 | `strictExtensionRequiresSoftFork` | `conditional-theorem` | none | Stock-vs-extension disagreement is concrete (Signet `C1`, `JB-PQBIND01`); 50% threshold followed from stipulated definition rather than full-node + PoW activation dynamics (`JBKLVM02` Thm 12). | E7 |

---

## WP2: Model-to-Consensus Correspondence (Pinned Bitcoin Core `v30.0` `d0f6d995` & BIPs)

All source anchors refer to `bitcoin/bitcoin` commit `d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3` (v30.0).

### 2.1 Execution Contexts, BIPs, and Consensus vs. Policy Boundary

| Context (`SigVersion`) | Governing BIPs | Consensus Limits & Rules (`MANDATORY_SCRIPT_VERIFY_FLAGS`, `policy.h:101-107`) | Policy-Only Flags (`STANDARD_NOT_MANDATORY_VERIFY_FLAGS`, `policy.h:115-131` — bypassable miner-direct) | Output-Reading Interface (`tx.vout`) |
|---|---|---|---|---|
| **Bare Legacy** (`SigVersion::BASE`) | Legacy, BIP65 (`CLTV`), BIP66 (`DERSIG`), BIP68/112 (`CSV`), BIP147 (`NULLDUMMY`) | `MAX_SCRIPT_SIZE = 10,000` B (`script.h:40`), `MAX_OPS_PER_SCRIPT = 201` incl. `CHECKMULTISIG` key charge (`interpreter.cpp:451, 1118`), `MAX_STACK_SIZE = 1,000`, `MAX_SCRIPT_ELEMENT_SIZE = 520` B, `FindAndDelete` active (`328-331, 1144-1148`), `SIGHASH_SINGLE` `uint256::ONE` collapse (`1599-1607`), disabled ops (`456-471`), `DERSIG`, `NULLDUMMY`, `CLTV`, `CSV`. `scriptSig` may execute opcodes (`VerifyScript:2014`). | `SIGPUSHONLY`, `CLEANSTACK`, `LOW_S`, `STRICTENC`, `MINIMALDATA`, `NULLFAIL`, `CONST_SCRIPTCODE` (rejects `FindAndDelete` & `OP_CODESEPARATOR` even with `-acceptnonstdtxn=1`), `DISCOURAGE_UPGRADABLE_NOPS`, bare-output `scriptpubkey`, `scriptsig-size > 1650` B. | Exclusively `CheckECDSASignature` (`1687-1709`) -> `SignatureHash(..., BASE)` (`1595-1672`). Input amounts NOT committed. |
| **P2SH RedeemScript** (`SigVersion::BASE` via BIP16) | BIP16 + above | Same `BASE` rules **plus** consensus `scriptSig.IsPushOnly()` (`interpreter.cpp:2050`), **plus** `redeemScript` pushed via `scriptSig` so hard-capped at `MAX_SCRIPT_ELEMENT_SIZE = 520` B (`446-447`). | Same `BASE` policy flags + `MAX_P2SH_SIGOPS = 15` (`policy.h:38`). | Same `BASE` `SignatureHash`, capped at `520` B redeemScript (cannot host multi-round Binohash pools). |
| **SegWit v0** (`P2WPKH` / `P2WSH`, `SigVersion::WITNESS_V0`) | BIP141, BIP143, BIP147 | `MAX_SCRIPT_SIZE = 10,000` B, `MAX_OPS_PER_SCRIPT = 201`, `MAX_STACK_SIZE = 1,000`, `MAX_SCRIPT_ELEMENT_SIZE = 520` B; automatic `CLEANSTACK` (`1862`); **NO `FindAndDelete`** (`328, 1144`); **NO `uint256::ONE` collapse** (`1599, 1634` — all-zero `hashOutputs`); BIP143 commits `amount` (`1650`). `scriptSig` must be empty (`2033`, or single redeem push for P2SH-wrapped `2077`). | `MINIMALIF`, `NULLFAIL`, `WITNESS_PUBKEYTYPE`, `LOW_S`, `STRICTENC`, `MINIMALDATA`, `MAX_STANDARD_P2WSH_SCRIPT_SIZE = 3,600` B, `MAX_STANDARD_P2WSH_STACK_ITEMS = 100`, `80` B item cap (`policy.h:50-56`). | Exclusively `CheckECDSASignature` -> BIP143 `SignatureHash(..., WITNESS_V0)` (`1618-1656`). |
| **Taproot Key-Path** (`SigVersion::TAPROOT`) | BIP341 | Single `CheckSchnorrSignature(stack[0], program, TAPROOT)` (`1955-1960`); optional annex (`1946-1954`). Equivalent to a 1-slot SSI check. | Annex nonstandard (`IsWitnessStandard`). | Exclusively `SignatureHashSchnorr(..., ext_flag=0)` (`1478-1565`). |
| **Tapscript** (`SigVersion::TAPSCRIPT`, leaf `0xc0`) | BIP341, BIP342 | **Removes** `10,000` B and `201`-op limits (`427, 449`); disables `CHECKMULTISIG`/`VERIFY` (`1107`); adds `OP_CHECKSIGADD` (`1083-1102`); **automatic `MINIMALIF`** (`613-619`), **automatic `CLEANSTACK`** (`1862`), **automatic immediate abort** on non-empty invalid 32-byte Schnorr sig (`369-371`), **automatic `validation_weight_left = 50 + GetSerializeSize(witness.stack)`** decremented by `50` per non-empty sig check (`357-365, 1976`); `OP_SUCCESSx` unconditional accept before stack size check (`1831-1847`); unknown key types (`len ∉ {0, 32}`) succeed unconditionally on non-empty sig (`372-381`); `MAX_SCRIPT_ELEMENT_SIZE = 520` B and `MAX_STACK_SIZE = 1,000` remain; disabled ops (`OP_CAT`, etc.) still consensus-invalid (`456-471`). | `DISCOURAGE_OP_SUCCESS`, `DISCOURAGE_UPGRADABLE_PUBKEYTYPE`, `DISCOURAGE_UPGRADABLE_TAPROOT_VERSION`, `DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM`, `80` B stack-item cap (`policy.h:54`). | Exclusively `CheckSchnorrSignature` on 32-byte keys (`368-371`) -> `SignatureHashSchnorr(..., ext_flag=1, key_version=0)` (`1478-1565`). Out-of-range `SIGHASH_SINGLE` aborts (`1545`). |
| **Transaction-Wide Consensus** (All versions) | Core `tx_check.cpp` & `tx_verify.cpp` | `vin` & `vout` non-empty (`tx_check.cpp:14-17`), non-witness size `* 4 <= MAX_BLOCK_WEIGHT` (`19-21`), `0 <= vout.nValue <= MAX_MONEY` & `MoneyRange(sum)` (`24-34`), no duplicate inputs (`41-45`), coinbase maturity (`tx_verify.cpp:179`), **non-inflation `sum(vout) <= sum(vin)`** (`191-195`), `IsFinalTx` (`17-37`), BIP68 `SequenceLocks` (`39-110`), `GetTransactionSigOpCost` (`143-162`, incl. `vout[k].scriptPubKey` legacy sigops `119-122`). | `MAX_STANDARD_TX_WEIGHT = 400,000`, `MAX_STANDARD_TX_SIGOPS_COST`, dust rules, `v1..v3` version cap (`policy.h:34-42, 148-149`). | Non-inflation `sum(vout) <= sum(vin)` and `vout` legacy sigop count only — never binds individual recipients, amounts, or state commitments to witness proofs. |

### 2.2 Separate Proof Obligations: Forward Correspondence vs. Transformed-Witness Realizability

1. **Fixed-Witness Forward Correspondence (`JBKLVM02.concreteForwardOutputBlindTransfer`):**
   - **Proved directly on concrete `MiniScript`** (no abstract `ScriptTree` middleman) with 3-valued `SigCheckOutcome` (`sigTrue | sigFalse | sigAbort`), `OP_SIZE`, `OP_HASH`, `OP_EQUALVERIFY`, `OP_CLTV`, `OP_CODESEPARATOR`, nested `OP_IF`, and `txWideValid`.
   - **Exact transfer condition:** Whenever `ctx₁.meta = ctx₂.meta`, `ctx₁.txWideValid = ctx₂.txWideValid`, and every `checkSig` query returns the same 3-valued outcome on `ctx₁` and `ctx₂`, the **exact same witness `w`** yields identical acceptance.
   - **Non-`MiniScript` Bitcoin opcodes verified by Core source inspection (`interpreter.cpp:438-1234`):** All remaining stock opcodes (altstack, `PICK`/`ROLL`, 4-byte arithmetic, `SHA1`/`RIPEMD160`/`HASH160`/`HASH256`, `CSV`, `CHECKSIGADD`, `CHECKMULTISIG` after `FindAndDelete`) read ONLY the stack, `nVersion`, `nLockTime`, `nSequence`, and `script` — never `tx.vout` — except through `CheckECDSASignature` / `CheckSchnorrSignature`.
2. **Transformed-Witness Realizability (`JBKLVM02.compileSSI_sound`, `ssiWitnessRealizability`, `concreteEndToEndSSIRealizability`):**
   - **Why naïve tree retargeting fails in concrete Bitcoin Script:** Five concrete obstructions documented and modeled:
     1. *Shared witness slots* (`OP_DUP` / `OP_PICK` feeding two checks with different digests — `concreteSharedSlotBreaksRealizability`);
     2. *Byte-inspection coupling* (`OP_SIZE`, `OP_HASH`, `OP_EQUALVERIFY` on signature slots — `concreteByteConstraintBlocksNaiveResign`);
     3. *3-valued Tapscript abort* (`CHECKSIG OP_NOT` aborts on invalid non-empty 32-byte Schnorr sig — `concreteTapscriptAbortNotCatchable`);
     4. *Tapscript validation-weight budget* (`50 + GetSerializeSize(witness.stack)` — modeled in `klvm02_audit_models.py`, where a 2-byte witness aborts 2 unknown-key sigops while a 64-byte witness passes);
     5. *`OP_CHECKMULTISIG` multi-signature `FindAndDelete` cross-coupling* (`interpreter.cpp:1141-1149`) and bare-legacy non-pushonly `scriptSig` execution (convertible to push-only stack pushes if `<= 10,000` B and each item `<= 520` B).
   - **Positive Realizability Theorem:** Under **Signature-Slot Isolation (SSI)** — `SSITree` with `DistinctSlots`, no byte-inspection on signature slots, compiled via verified compiler `compileSSI` — updating each visited signature slot constructs ONE concrete transformed witness `w'` accepted by the exact same `MiniOp` bytecode (`concreteEndToEndSSIRealizability`; `0/128` mismatches in exhaustive depth-2 concrete simulation).
   - **Explicitly Unsupported / Unmodeled Semantics in `MiniScript`:** Arbitrary dynamic stack indexing (`OP_PICK`/`OP_ROLL` with witness-computed depths), `OP_CHECKMULTISIG` greedy key matching, bare-legacy non-pushonly `scriptSig` opcodes, Taproot annex hashing, and multi-input cross-tx fee/mempool relay rules.

---

## WP3: Repaired Formal Specification & Synthetic Reference Audit

1. **Proof-to-Commitment Consistency Repaired (`klvm02_audit_models.py:run_repaired_txcommit_audit`):**
   - Reproduces JB-KLVM-01's Erratum 2 defect explicitly: baseline unlinked `txcommit_verify` wrongly accepts `(actual=theft, claimed=honest, digest=commit(theft))` (`2` inconsistent accepts across `27` triples).
   - Repaired checker derives `expected = derive_commit(prev, meta, claimed)` and checks `proof_valid(old_state, proof_id, claimed) ∧ supplied_digest == expected ∧ expected == actual_d`: **`0` inconsistent accepts**, **`1` honest accept**.
   - Computational collision-resistance control: replacing `derive_commit` with a colliding hash allows theft even under the repaired linkage check, demonstrating why binding is a **computational assumption**, not a tautology.
2. **Repaired Lean Specification (`AuditCorrespondence.lean` §3):**
   - **Proof Provenance & Computational Soundness (`computationalBindingWithProvenance`):** Replaces literal global injectivity with `hNoAdvCollision` over bounded adversary class `AdvCanProduce`, and binds `extractProof w` directly to the actual `actualOut`.
   - **Computational Unforgeability vs. Public Constructibility (`computationalUnforgeabilityBreaksPublicCompleteness`):** Preserves `∃ sig, verify pk d sig = true` while proving public completeness failure for bounded prover class `PubProverCanFind`.
   - **Finite Menu vs. Unbounded Post-Funding Selection (`finiteMenuMissesUnboundedTarget`):** Proves every finite pre-committed `menu : List Nat` misses `listMax menu + 1`, cleanly separating 2-key allowlists / presigned CET menus from unbounded dynamic post-funding authorization.
   - **Multi-Input / Multi-Output Value Accounting (`multiInputValueAccounting`, `appendedOutputBreaksSingleRowFence`):** Extends value conservation to full input/output lists and proves single-row output pinning fails to fence appended outputs.

---

## WP4: Conditional Obstruction Audit, Fixed-Point Search, and Open Obligations

1. **Fixed-Point Existence vs. Computational Search (`fixedPointExistsYetUnreachableByBoundedQueries`, `run_fixed_point_random_function_audit`):**
   - Exhaustive enumeration over all $N^N$ functions for $N = 1 \dots 5$ (`3,413` functions total) verifies $\mathbb{E}[\#\text{fixed points}] = 1$ and $\Pr[\exists x,\; f(x) = x] = 1 - (1 - 1/N)^N$ (`1`, `3/4`, `19/27`, `175/256`, `2101/3125` $\to 1 - 1/e \approx 0.632121$).
   - By contrast, a bounded $q$-query algorithm finds a fixed point of a uniform random function with probability $1 - (1 - 1/N)^q \le q/N$. Thus pre-funding fixed-digest circularity is a **computational search barrier** ($\Omega(2^{256})$ ROM queries), not a proof that SHA-256d lacks fixed points.
2. **Scoped Resource Bounds (`conditionalInlineVerifierObstruction`):**
   - Separates concrete layout measurements (`18,558` B fixed-key; `192`/`176` ops 9-byte dummy; `3,104,345` B Spiral Circle-STARK) from universal complexity lower bounds.
   - Only claims obstruction for any bare-legacy class satisfying an explicit lower-bound premise `minExtOps + minVerOps > 201` (or byte overflow `> 10,000` B).
3. **Stock-Validity Invariance vs. Network Enforcement (`stockValidityVsUpgradedEnforcement`):**
   - Strictly separates (i) local miner filtering (leaves `stockValid txTheft = true` invariant on unupgraded nodes), (ii) upgraded full-node rejection (`extValid txTheft = false`), and (iii) network activation / chain-split dynamics (economic full nodes + PoW selection).
4. **Alternative Keyless Mechanisms:** No new stock-consensus keyless authorization relation is proposed here; every known candidate achieving full keyless proof-conditioned dynamic output binding (`TXCOMMIT + OP_CAT + P2MR [+ CSFS]`, `KEYTYPE 0x51`) remains in the **soft-fork research lane** requiring new consensus validation rules.

---

## Lean `4.19.0` Axiom Audit Summary (`AuditCorrespondence.lean`, `15/15` Theorems)

Verified locally and in CI (`lean-audit-receipt.txt`): **0 `sorryAx`**, **0 `Classical.choice`**, **0 `Quot.sound`** (`11` zero-axiom, `4` `[propext]`-only):

| # | Theorem (`JBKLVM02.*`) | Axioms | Key Explicit Premises |
|---:|---|---|---|
| 1 | `concreteForwardOutputBlindTransfer` | none | `ctx₁.meta = ctx₂.meta`, `ctx₁.txWideValid = ctx₂.txWideValid`, 3-valued `checkSig` agreement |
| 2 | `concreteTapscriptAbortNotCatchable` | none | `env.checkSig ctx 0 ht pk (w 0) = .sigAbort` |
| 3 | `concreteSharedSlotBreaksRealizability` | none | `sig₁ ≠ sig₂`, unique verifying sig per `codesep` |
| 4 | `concreteByteConstraintBlocksNaiveResign` | none | `Nat.beq limit (env.sizeOf (w 0)) = false` |
| 5 | `compileSSI_sound` | none | Any `SSITree`, witness `w`, context `ctx` |
| 6 | `ssiWitnessRealizability` | `[propext]` | `DistinctSlots tree`, `hSignValid`, `hEmptyFalse`, `evalSSI checkGood w cs tree = true` |
| 7 | `concreteEndToEndSSIRealizability` | `[propext]` | `DistinctSlots tree`, `hSignValid`, `hEmptyFalse`, `txAccepts ... ctxGood = true`, `ctxBad.txWideValid = true` |
| 8 | `computationalBindingWithProvenance` | none | `hProofSound`, `hNoAdvCollision` over `AdvCanProduce`, proof-to-commitment equality |
| 9 | `computationalUnforgeabilityBreaksPublicCompleteness` | none | `∃ sig, verify = true`, `∀ sig, PubProverCanFind → verify = false` |
| 10 | `finiteMenuMissesUnboundedTarget` | `[propext]` | Any finite `menu : List Nat` |
| 11 | `multiInputValueAccounting` | none | `sumOutputValues outs + fee = sumInputValues ins` |
| 12 | `appendedOutputBreaksSingleRowFence` | none | `0 < vExtra` |
| 13 | `fixedPointExistsYetUnreachableByBoundedQueries` | `[propext]` | `target ∉ Q` |
| 14 | `conditionalInlineVerifierObstruction` | none | `hExtLower`, `hVerLower`, `201 < minExtOps + minVerOps` |
| 15 | `stockValidityVsUpgradedEnforcement` | none | `stockValid = true`, `extValid = false`, `localMinerAccept = false` |

---

## Reproduce Locally (CPU-only, <2 seconds)

```sh
# 1. Preserved baseline (JB-KLVM-01)
lean research/jb-klvm-01/KeylessAuthSpec.lean
(cd research/jb-klvm-01 && python -m unittest test_jb_klvm01 -v && python finite_models.py --output /tmp/b.json && diff -u finite-model-receipt.json /tmp/b.json)

# 2. Preserved preflight (JB-KLVM-02)
lean research/jb-klvm-02/ReviewScope.lean
(cd research/jb-klvm-02 && python -m unittest test_review_preflight -v && python review_preflight.py)

# 3. Completed JB-KLVM-02 audit formalization & finite models
lean research/jb-klvm-02/AuditCorrespondence.lean
(cd research/jb-klvm-02 && python -m unittest test_klvm02_audit -v && python klvm02_audit_models.py --output /tmp/a.json && diff -u klvm02-audit-receipt.json /tmp/a.json)
```

---

## Next Mathematical Research Question

> **Can one establish a formal, encoding-independent circuit/opcode lower bound (or construct a counterexample!) for the class of *non-SSI* bare-legacy Bitcoin Scripts — specifically, whether ANY script under `SigVersion::BASE` (`<= 201` non-push opcodes, `<= 10,000` bytes, `OP_CAT`/`OP_MUL`/bitwise disabled, `FindAndDelete` + `OP_SIZE` + single-item `OP_SHA256`/`OP_HASH160` + 4-byte `OP_ADD`/`OP_SUB` permitted) can verify a computationally sound proof binding an extracted transaction digest `J` to a post-funding dynamically selected output without a discretionary secret trapdoor?**
