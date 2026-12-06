/-
  JB-KLVM-01: Formal Authorization Specification, Signature-Oracle Decision Tree
  (SODT) Obstruction Theorems, Binohash Grinding-Asymmetry Boundary, State-Linked
  Induction, and Enforcement-Class Separation.

  Pure Lean 4.19.0 kernel: ZERO `sorryAx`, ZERO `Classical.choice`, ZERO `propext`,
  ZERO external imports. Every theorem is audited with `#print axioms`.

  Methodological discipline:
  - Never conflate an assumed transaction-binding property with a derived
    consensus guarantee.
  - Explicitly separate:
      (1) Unconditional structural obstructions for Signature-Oracle Decision
          Trees (SODTs), which capture stock Bitcoin Script's output interface;
      (2) Conditional equal-density grinding symmetry (the exact scope of
          JB-PQVM-04's KeylessSymmetry.lean);
      (3) Chosen-transcript vs. pinned-target asymmetry for unbounded 2-round
          Binohash + inline verifier (showing grinding symmetry is NOT universal);
      (4) Stock bare-legacy consensus resource ceilings (10,000 B / 201 ops)
          that block inline verification of Binohash digests in legacy Script;
      (5) Conditional safety of state-linked verification given explicit
          TXCOMMIT-style digest binding;
      (6) Soft-fork necessity for any strict consensus restriction V_new ⊊ V_stock.
-/

namespace JBKLVM01

-- ============================================================================
-- Helper arithmetic lemmas (pure Nat, zero axioms)
-- ============================================================================

private theorem nat_add_le_cancel_left {a b c : Nat} (h : a + b ≤ a + c) : b ≤ c :=
  Nat.le_of_add_le_add_left h

private theorem nat_mul_pos {a b : Nat} (ha : 0 < a) (hb : 0 < b) : 0 < a * b :=
  Nat.mul_pos ha hb

-- ============================================================================
-- 1. WP3 Abstract Contract & Authorization Specification
-- ============================================================================

/-- Abstract spending transaction separating:
    - `prev`: the funded UTXO outpoint (authenticating old state and input value),
    - `meta`: non-output transaction metadata readable by stock opcodes
              (nVersion, nLockTime, nSequence, input index),
    - `out`:  the actual output vector (successor state, recipient, amount). -/
structure SpendTx (Outpoint Meta TxOut : Type) where
  prev : Outpoint
  meta : Meta
  out  : TxOut

/-- Application authorization relation R(s_old, π, out) together with a consensus
    acceptance predicate C(tx, w) and funding-UTXO attributes. -/
structure ContractSpec (Outpoint State Proof Meta TxOut Witness : Type) where
  oldState  : Outpoint → State
  inValue   : Outpoint → Nat
  outValue  : TxOut → Nat
  authRel   : State → Proof → TxOut → Prop
  consensus : SpendTx Outpoint Meta TxOut → Witness → Prop

/-- WP3 Property 1 (Completeness): every authorized successor `(s_old, π, out)`
    admits a consensus-accepted spend `(tx, w)` after funding. -/
def SpecCompleteness {O S P M Out W : Type} (spec : ContractSpec O S P M Out W) : Prop :=
  ∀ (u : O) (π : P) (o : Out),
    spec.authRel (spec.oldState u) π o →
    ∃ (m : M) (w : W), spec.consensus ⟨u, m, o⟩ w

/-- WP3 Property 2 (Soundness / Transaction Binding): every consensus-accepted
    spend actually satisfies the application relation for its real `tx.out`. -/
def SpecSoundness {O S P M Out W : Type} (spec : ContractSpec O S P M Out W) : Prop :=
  ∀ (tx : SpendTx O M Out) (w : W),
    spec.consensus tx w →
    ∃ (π : P), spec.authRel (spec.oldState tx.prev) π tx.out

/-- WP3 Property 3 (Post-Funding Output Selection): a single fixed funding output `u`
    admits at least two distinct authorized successors `o₁ ≠ o₂` chosen after funding,
    and excludes at least one unauthorized successor `oBad`. -/
def SpecPostFundingSelection {O S P M Out W : Type}
    (spec : ContractSpec O S P M Out W) (u : O) : Prop :=
  (∃ (π₁ π₂ : P) (o₁ o₂ : Out),
      o₁ ≠ o₂ ∧
      spec.authRel (spec.oldState u) π₁ o₁ ∧
      spec.authRel (spec.oldState u) π₂ o₂) ∧
  (∃ (oBad : Out), ∀ (π : P), ¬ spec.authRel (spec.oldState u) π oBad)

/-- WP3 Property 4 (Value Conservation): no accepted spend creates value beyond `inValue`. -/
def SpecValueConservation {O S P M Out W : Type} (spec : ContractSpec O S P M Out W) : Prop :=
  ∀ (tx : SpendTx O M Out) (w : W),
    spec.consensus tx w → spec.outValue tx.out ≤ spec.inValue tx.prev

/-- WP3 Property 5 (Replay Resistance across outpoints): a witness valid for outpoint `u₁`
    cannot automatically replay on a distinct outpoint `u₂ ≠ u₁` with the same `(meta, out)`
    when consensus binds the spending outpoint. -/
def SpecOutpointReplayResistant {O S P M Out W : Type}
    (spec : ContractSpec O S P M Out W) : Prop :=
  ∀ (u₁ u₂ : O) (m : M) (o : Out) (w : W),
    u₁ ≠ u₂ → spec.consensus ⟨u₁, m, o⟩ w → ¬ spec.consensus ⟨u₂, m, o⟩ w

/-- WP3 Property 7 (Absence of Discretionary Authorization): no unauthorized output `oBad`
    can be made consensus-valid by any witness (including any setup/custody key). -/
def SpecNoDiscretionaryBypass {O S P M Out W : Type}
    (spec : ContractSpec O S P M Out W) (u : O) (oBad : Out) : Prop :=
  (∀ (π : P), ¬ spec.authRel (spec.oldState u) π oBad) →
  ∀ (m : M) (w : W), ¬ spec.consensus ⟨u, m, oBad⟩ w

/-- Theorem 1 (Soundness implies No Discretionary Bypass):
    Any contract satisfying WP3 Soundness automatically rules out unilateral
    discretionary bypass to an unauthorized output `oBad`. -/
theorem soundnessImpliesNoBypass {O S P M Out W : Type}
    (spec : ContractSpec O S P M Out W)
    (hSound : SpecSoundness spec)
    (u : O) (oBad : Out) :
    SpecNoDiscretionaryBypass spec u oBad := by
  intro hDisallowed m w hAcc
  match hSound ⟨u, m, oBad⟩ w hAcc with
  | ⟨π, hAuth⟩ => exact hDisallowed π hAuth

-- ============================================================================
-- 2. WP3 Separation of Proof Validity from Transaction Binding
-- ============================================================================

/-- Theorem 2 (Proof Validity Without Transaction Binding Fails Soundness):
    If consensus checks only `proofValid (oldState tx.prev) (proofOf w) (claimedOutOf w)`
    without binding `claimedOutOf w` to the actual `tx.out`, then a SINGLE valid
    honest proof `(π, oGood)` admits consensus acceptance of EVERY unauthorized
    output `oBad`.
    Models: off-chain/referee-only verification (JB-FAD05) and any on-chain proof
    verifier lacking transaction-output binding. -/
theorem proofValidityWithoutBindingFailsSoundness
    {O S P M Out W : Type}
    (oldState : O → S)
    (inValue : O → Nat)
    (outValue : Out → Nat)
    (authRel : S → P → Out → Prop)
    (proofValid : S → P → Out → Prop)
    (proofOf : W → P)
    (claimedOutOf : W → Out)
    (u : O) (m : M) (wHonest : W) (oBad : Out)
    (hValidHonest : proofValid (oldState u) (proofOf wHonest) (claimedOutOf wHonest))
    (hBadDisallowed : ∀ (π : P), ¬ authRel (oldState u) π oBad) :
    ¬ SpecSoundness
        ({ oldState := oldState
           inValue := inValue
           outValue := outValue
           authRel := authRel
           consensus := fun (tx : SpendTx O M Out) (w : W) =>
             proofValid (oldState tx.prev) (proofOf w) (claimedOutOf w) } : ContractSpec O S P M Out W) := by
  intro hSound
  have hAccBad :
      proofValid (oldState u) (proofOf wHonest) (claimedOutOf wHonest) := hValidHonest
  match hSound ⟨u, m, oBad⟩ wHonest hAccBad with
  | ⟨π, hAuth⟩ => exact hBadDisallowed π hAuth

/-- Theorem 3 (Bare TXCOMMIT Without Proof Gate Is Anyone-Can-Spend):
    Formalizes Spiral Private Signet K3 (`unconstrained_leaf`).
    If consensus checks only `claimedDigest w = actualSigHash tx` with no proof
    predicate restricting `tx.out`, any adversary computing `actualSigHash ⟨u, m, oBad⟩`
    satisfies consensus for any disallowed `oBad`. -/
theorem bareTxCommitWithoutProofFailsSoundness
    {O S P M Out Digest : Type}
    (oldState : O → S)
    (inValue : O → Nat)
    (outValue : Out → Nat)
    (authRel : S → P → Out → Prop)
    (actualSigHash : SpendTx O M Out → Digest)
    (u : O) (m : M) (oBad : Out)
    (hBadDisallowed : ∀ (π : P), ¬ authRel (oldState u) π oBad) :
    ¬ SpecSoundness
        { oldState := oldState
          inValue := inValue
          outValue := outValue
          authRel := authRel
          consensus := fun tx (d : Digest) => d = actualSigHash tx } := by
  intro hSound
  have hAcc : actualSigHash ⟨u, m, oBad⟩ = actualSigHash ⟨u, m, oBad⟩ := rfl
  match hSound ⟨u, m, oBad⟩ (actualSigHash ⟨u, m, oBad⟩) hAcc with
  | ⟨π, hAuth⟩ => exact hBadDisallowed π hAuth

/-- Theorem 4 (Binding + Sound Proof Verifier Jointly Derive Authorization Soundness):
    When consensus enforces BOTH:
      (a) a sound proof verifier `proofValid (oldState tx.prev) (proofOf w) (claimedOutOf w)`
      (b) a TXCOMMIT-style digest check `digestOf tx.prev tx.meta (claimedOutOf w) = actualSigHash tx`
    under the EXPLICIT cryptographic binding hypothesis that `actualSigHash` is
    collision-resistant on `out` (and matches `digestOf`), authorization soundness
    follows strictly as a derived theorem.
    Notice `hDigestSound` and `hProofSound` are explicit hypotheses, never hidden. -/
theorem txCommitPlusProofSoundnessDerivesAuthSoundness
    {O S P M Out W Digest : Type}
    (oldState : O → S)
    (inValue : O → Nat)
    (outValue : Out → Nat)
    (authRel : S → P → Out → Prop)
    (proofValid : S → P → Out → Prop)
    (proofOf : W → P)
    (claimedOutOf : W → Out)
    (digestOf : O → M → Out → Digest)
    (actualSigHash : SpendTx O M Out → Digest)
    (hProofSound : ∀ s π o, proofValid s π o → authRel s π o)
    (hDigestBindsOut :
      ∀ (u : O) (m : M) (oClaimed oActual : Out),
        digestOf u m oClaimed = actualSigHash ⟨u, m, oActual⟩ → oClaimed = oActual) :
    SpecSoundness
      { oldState := oldState
        inValue := inValue
        outValue := outValue
        authRel := authRel
        consensus := fun tx w =>
          proofValid (oldState tx.prev) (proofOf w) (claimedOutOf w) ∧
          digestOf tx.prev tx.meta (claimedOutOf w) = actualSigHash tx } := by
  intro tx w ⟨hPV, hBind⟩
  have hOutEq : claimedOutOf w = tx.out :=
    hDigestBindsOut tx.prev tx.meta (claimedOutOf w) tx.out hBind
  rw [hOutEq] at hPV
  exact ⟨proofOf w, hProofSound (oldState tx.prev) (proofOf w) tx.out hPV⟩

/-- Theorem 5 (Outpoint-Binding Digest Enforces Replay Resistance):
    If the TXCOMMIT digest is collision-resistant on `prev` (`u₁ ≠ u₂ → digest ≠`),
    reusing a witness `(w)` from `u₁` on a distinct funding outpoint `u₂` is rejected. -/
theorem outpointBindingImpliesReplayResistance
    {O S P M Out W Digest : Type}
    (oldState : O → S)
    (inValue : O → Nat)
    (outValue : Out → Nat)
    (authRel : S → P → Out → Prop)
    (witnessDigest : W → Digest)
    (actualSigHash : SpendTx O M Out → Digest)
    (hPrevInjective :
      ∀ (u₁ u₂ : O) (m : M) (o : Out),
        actualSigHash ⟨u₁, m, o⟩ = actualSigHash ⟨u₂, m, o⟩ → u₁ = u₂) :
    SpecOutpointReplayResistant
      { oldState := oldState
        inValue := inValue
        outValue := outValue
        authRel := authRel
        consensus := fun tx w => witnessDigest w = actualSigHash tx } := by
  intro u₁ u₂ m o w hNe hAcc1 hAcc2
  have hEq : actualSigHash ⟨u₁, m, o⟩ = actualSigHash ⟨u₂, m, o⟩ := by
    rw [← hAcc1, hAcc2]
  exact hNe (hPrevInjective u₁ u₂ m o hEq)

-- ============================================================================
-- 3. WP2 Signature-Oracle Decision Tree (SODT) Model of Stock Bitcoin Script
-- ============================================================================

/-- Finite adaptive Signature-Oracle Decision Tree (SODT).
    Models 100% of unmodified stock Bitcoin Script's interaction with `tx.out`:
    Every non-signature opcode (stack, arithmetic, OP_SIZE, OP_EQUAL, hashes,
    OP_CLTV, OP_CSV, OP_CODESEPARATOR, FindAndDelete on stack pushes) depends
    strictly on `(script, witness, prev, meta)` and NOT on `tx.out`.
    Therefore, fixing `(script, witness, prev, meta)` compiles the script's
    dependence on `tx.out` to a finite decision tree whose only `tx.out`-dependent
    queries are signature verification checks `verify pk (sigHash sc ht) sig`. -/
inductive ScriptTree (PubKey Sig ScriptCode HashType : Type) where
  | halt (accept : Bool)
  | checkSig
      (pk : PubKey)
      (sig : Sig)
      (sc : ScriptCode)
      (ht : HashType)
      (onTrue : ScriptTree PubKey Sig ScriptCode HashType)
      (onFalse : ScriptTree PubKey Sig ScriptCode HashType)

/-- Evaluate an SODT against a concrete transaction's `sigHash` oracle and signature
    verification predicate `verify`. -/
def evalTree {PubKey Sig ScriptCode HashType Digest : Type}
    (sigHash : ScriptCode → HashType → Digest)
    (verify : PubKey → Digest → Sig → Bool) :
    ScriptTree PubKey Sig ScriptCode HashType → Bool
  | .halt b => b
  | .checkSig pk sig sc ht onTrue onFalse =>
      match verify pk (sigHash sc ht) sig with
      | true  => evalTree sigHash verify onTrue
      | false => evalTree sigHash verify onFalse

/-- Predicate stating that every signature check in `tree` is output-invariant
    between `sigHash₁` and `sigHash₂` (e.g., no checks, SIGHASH_NONE / 0x82,
    out-of-range SIGHASH_SINGLE constant-one, or stock unknown Tapscript key type). -/
def treeOutputInvariant {PubKey Sig ScriptCode HashType Digest : Type}
    (sigHash₁ sigHash₂ : ScriptCode → HashType → Digest)
    (verify : PubKey → Digest → Sig → Bool) :
    ScriptTree PubKey Sig ScriptCode HashType → Prop
  | .halt _ => True
  | .checkSig pk sig sc ht t f =>
      verify pk (sigHash₁ sc ht) sig = verify pk (sigHash₂ sc ht) sig ∧
      treeOutputInvariant sigHash₁ sigHash₂ verify t ∧
      treeOutputInvariant sigHash₁ sigHash₂ verify f

/-- Theorem 6 (SODT Output-Blind Exact Obstruction — Zero-Work Theft):
    For ANY adaptive ScriptTree whose signature checks are invariant between `oGood`
    and `oBad`, evaluating the EXACT SAME compiled tree (hence the exact same witness)
    on `oBad` yields the exact same acceptance bit as on `oGood`.
    Unconditional, deterministic, zero axioms. Captures:
    - hash-only / timelock-only scripts,
    - JB-FAD03A SIGHASH_ACP|NONE (0x82) payout-alias attack,
    - JB-FAD01/05 SIGHASH_SINGLE constant-one collapse,
    - Spiral Signet Arm B (C1/K3) and JB-PQBIND01 under unmodified stock nodes. -/
theorem sodtOutputBlindPreservesEval
    {PubKey Sig ScriptCode HashType Digest : Type}
    (sigHash₁ sigHash₂ : ScriptCode → HashType → Digest)
    (verify : PubKey → Digest → Sig → Bool)
    (tree : ScriptTree PubKey Sig ScriptCode HashType)
    (hInv : treeOutputInvariant sigHash₁ sigHash₂ verify tree) :
    evalTree sigHash₂ verify tree = evalTree sigHash₁ verify tree := by
  induction tree with
  | halt b => rfl
  | checkSig pk sig sc ht t f ihT ihF =>
      rcases hInv with ⟨hStep, hInvT, hInvF⟩
      dsimp only [evalTree]
      rw [← hStep]
      cases verify pk (sigHash₁ sc ht) sig with
      | true => exact ihT hInvT
      | false => exact ihF hInvF

/-- Retarget an SODT from `sigHashGood` to `sigHashBad` by replacing every passing
    signature with `sign pk (sigHashBad sc ht)` and every failing signature with
    `emptySig` (which fails verification, matching Bitcoin Script's empty push `""`). -/
def retargetTree {PubKey Sig ScriptCode HashType Digest : Type}
    (sigHashGood sigHashBad : ScriptCode → HashType → Digest)
    (verify : PubKey → Digest → Sig → Bool)
    (sign : PubKey → Digest → Sig)
    (emptySig : Sig) :
    ScriptTree PubKey Sig ScriptCode HashType → ScriptTree PubKey Sig ScriptCode HashType
  | .halt b => .halt b
  | .checkSig pk sig sc ht t f =>
      let newSig :=
        match verify pk (sigHashGood sc ht) sig with
        | true  => sign pk (sigHashBad sc ht)
        | false => emptySig
      .checkSig pk newSig sc ht
        (retargetTree sigHashGood sigHashBad verify sign emptySig t)
        (retargetTree sigHashGood sigHashBad verify sign emptySig f)

/-- Theorem 7 (SODT Unconstrained Public-Key Resigning Obstruction):
    In ANY adaptive ScriptTree where the spender has a valid signing map `sign`
    for every queried key (e.g., publicly known private keys, witness-supplied keys,
    or a compromised setup/custody key holder) AND no post-SigHash stack predicate
    rejects the re-signed signature bytes, `retargetTree` preserves the exact
    evaluation outcome on ANY target `sigHashBad` (e.g., theft output `oBad`).
    Works across arbitrary `OP_IF`/`OP_NOT`/`OP_CHECKSIGADD`/`OP_CHECKMULTISIG`
    branching with ZERO axioms. -/
theorem sodtPublicResignPreservesEval
    {PubKey Sig ScriptCode HashType Digest : Type}
    (sigHashGood sigHashBad : ScriptCode → HashType → Digest)
    (verify : PubKey → Digest → Sig → Bool)
    (sign : PubKey → Digest → Sig)
    (emptySig : Sig)
    (hSignValid : ∀ pk d, verify pk d (sign pk d) = true)
    (hEmptyFails : ∀ pk d, verify pk d emptySig = false)
    (tree : ScriptTree PubKey Sig ScriptCode HashType) :
    evalTree sigHashBad verify
      (retargetTree sigHashGood sigHashBad verify sign emptySig tree) =
    evalTree sigHashGood verify tree := by
  induction tree with
  | halt b => rfl
  | checkSig pk sig sc ht t f ihT ihF =>
      dsimp only [retargetTree, evalTree]
      cases hCur : verify pk (sigHashGood sc ht) sig with
      | true =>
          dsimp only
          rw [hSignValid pk (sigHashBad sc ht)]
          exact ihT
      | false =>
          dsimp only
          rw [hEmptyFails pk (sigHashBad sc ht)]
          exact ihF

/-- Predicate stating that a key `pk` is unforgeable on digest `d` for a party
    (no signature the party can produce passes `verify pk d`). -/
def keyUnforgeableAt {PubKey Sig Digest : Type}
    (verify : PubKey → Digest → Sig → Bool) (pk : PubKey) (d : Digest) : Prop :=
  ∀ (sig : Sig), verify pk d sig = false

/-- Theorem 8 (Unforgeable Keyless Gate Breaks Completeness):
    If a contract gates acceptance on passing a signature check under a key `pk`
    whose discrete log nobody holds (e.g., a NUMS point with no pre-signature for
    post-funding digest `d`), then the `onTrue` branch is unreachable and evaluation
    reduces unconditionally to `onFalse` (failing completeness when `onFalse = halt false`). -/
theorem unforgeableKeylessGateForcesFalseBranch
    {PubKey Sig ScriptCode HashType Digest : Type}
    (sigHash : ScriptCode → HashType → Digest)
    (verify : PubKey → Digest → Sig → Bool)
    (pk : PubKey) (sig : Sig) (sc : ScriptCode) (ht : HashType)
    (onTrue onFalse : ScriptTree PubKey Sig ScriptCode HashType)
    (hUnforge : keyUnforgeableAt verify pk (sigHash sc ht)) :
    evalTree sigHash verify (.checkSig pk sig sc ht onTrue onFalse) =
    evalTree sigHash verify onFalse := by
  dsimp only [evalTree]
  rw [hUnforge sig]

/-- Theorem 8b (Single-Party Key Delegation Cannot Enforce Multi-Output Splits or Change):
    Addresses the degenerate special case `<proof_gate> <pk_P> CHECKSIG`:
    while giving unilateral `CHECKSIG` to `pk_P` prevents third-party theft when
    100% of the UTXO belongs unconditionally to `P`, any contract requiring a
    multi-party split (e.g., SHZ-K1/K2 paying Carol + Bob) or keyless reserve
    change (`U_val - payout - fee` back to successor state) is immediately broken
    by `P` itself via `retargetTree`, because `P` holds `sign_P` and can sign any
    shaved or redirected output `oSteal`. -/
theorem singlePartyKeyDelegationBreaksSplitPolicy
    {PubKey Sig ScriptCode HashType Digest : Type}
    (sigHashHonest sigHashSteal : ScriptCode → HashType → Digest)
    (verify : PubKey → Digest → Sig → Bool)
    (signParty : PubKey → Digest → Sig)
    (emptySig : Sig)
    (hSignValid : ∀ pk d, verify pk d (signParty pk d) = true)
    (hEmptyFails : ∀ pk d, verify pk d emptySig = false)
    (pk : PubKey) (honestSig : Sig) (sc : ScriptCode) (ht : HashType)
    (hHonestPass : verify pk (sigHashHonest sc ht) honestSig = true) :
    evalTree sigHashSteal verify
      (retargetTree sigHashHonest sigHashSteal verify signParty emptySig
        (.checkSig pk honestSig sc ht (.halt true) (.halt false))) = true := by
  have hPres :=
    sodtPublicResignPreservesEval sigHashHonest sigHashSteal verify signParty emptySig
      hSignValid hEmptyFails (.checkSig pk honestSig sc ht (.halt true) (.halt false))
  rw [hPres]
  dsimp only [evalTree]
  rw [hHonestPass]

/-- Theorem 9 (Pre-Funding Fixed-Digest Circularity — Jurassic Fact 3 / R2):
    If a locking script bakes a constant target `K` prior to funding, and the
    spending transaction's digest depends on `fundingTxid(K)` such that no
    fixed point `targetDigest (fundingTxid K) = K` is constructible, then no
    pre-funding constant `K` can match the spending transaction's own digest. -/
theorem preFundingFixedDigestImpossible
    {Const TxId Digest : Type}
    (fundingTxid : Const → TxId)
    (targetDigest : TxId → Digest)
    (encodeConst : Const → Digest)
    (hNoFixedPoint : ∀ (k : Const), targetDigest (fundingTxid k) ≠ encodeConst k)
    (k : Const) :
    encodeConst k ≠ targetDigest (fundingTxid k) :=
  fun hEq => hNoFixedPoint k hEq.symm

-- ============================================================================
-- 4. WP2 Binohash Audit: Equal-Density Scope, 2-Round Asymmetry Countermodel,
--    Sighash-Flag Leak Threshold, and Bare-Legacy Resource Ceiling
-- ============================================================================

/-- Exact rational trial law represented as `(acceptingCount, populationSize)`. -/
def TrialLaw (c M : Nat) : Nat × Nat := (c, M)

/-- Exact miss-probability numerator `(M - c)^k` after `k` independent draws. -/
def missNumeratorPow (c M : Nat) : Nat → Nat
  | 0 => 1
  | k + 1 => (M - c) * missNumeratorPow c M k

/-- Theorem 10 (Exact Scope of JB-PQVM-04 Grinding Symmetry):
    Under the EXPLICIT equal accepting-count hypothesis `cGood = cBad` over a
    common finite uniform sampling space of size `M`, honest and attacker have
    identical trial laws and identical miss numerators at every budget step `k`.
    (Does NOT claim that publicness alone implies `cGood = cBad`.) -/
theorem equalDensityExactSymmetry (cGood cBad M k : Nat) (hEq : cGood = cBad) :
    TrialLaw cGood M = TrialLaw cBad M ∧
    missNumeratorPow cGood M k = missNumeratorPow cBad M k := by
  subst hEq
  exact ⟨rfl, rfl⟩

private theorem binohash_mul_reassoc (M c F : Nat) :
    2 * M * (F * c) * (F * c) = (2 * F * F * c) * (M * c) := by
  calc
    2 * M * (F * c) * (F * c)
      = 2 * (M * (F * c)) * (F * c) := by rw [Nat.mul_assoc 2 M (F * c)]
    _ = 2 * ((F * c) * M) * (F * c) := by rw [Nat.mul_comm M (F * c)]
    _ = (2 * (F * c)) * M * (F * c) := by rw [← Nat.mul_assoc 2 (F * c) M]
    _ = (2 * (F * c)) * (M * (F * c)) := by rw [Nat.mul_assoc (2 * (F * c)) M (F * c)]
    _ = (2 * (F * c)) * ((F * c) * M) := by rw [Nat.mul_comm M (F * c)]
    _ = (2 * (F * c)) * (F * (c * M)) := by rw [Nat.mul_assoc F c M]
    _ = (2 * (F * c) * F) * (c * M) := by rw [← Nat.mul_assoc (2 * (F * c)) F (c * M)]
    _ = (2 * F * c * F) * (c * M) := by rw [← Nat.mul_assoc 2 F c]
    _ = (2 * F * (c * F)) * (c * M) := by rw [Nat.mul_assoc (2 * F) c F]
    _ = (2 * F * (F * c)) * (c * M) := by rw [Nat.mul_comm c F]
    _ = (2 * F * F * c) * (c * M) := by rw [← Nat.mul_assoc (2 * F) F c]
    _ = (2 * F * F * c) * (M * c) := by rw [Nat.mul_comm c M]

/-- Theorem 11 (2-Round Chosen-Transcript vs. Pinned-Target Binohash Breaks Symmetry):
    Countermodel to any universal claim that keyless Binohash ALWAYS satisfies
    `W_attacker = W_honest`.
    In an abstract 2-round Binohash + sound inline verifier model with per-round
    nonce space `M`, passing count `c` (`0 < c`, `0 < M`), and `F` uncheckable
    sighash flags (`0 < F`):
    - Honest prover picks `J₁` then `J₂` sequentially: expected work `2 * M / c`.
    - Attacker reusing a sound proof `π` is pinned to `(J₁, J₂)` simultaneously:
      expected work `M² / (F * c)²`.
    Cross-multiplying by `c * (F * c)² > 0`, strict asymmetry `W_attacker > W_honest`
    holds WITHOUT ANY SECRET TRAPDOOR whenever `2 * F * F * c < M`. -/
theorem twoRoundBinohashBreaksSymmetry
    (M c F : Nat) (hM : 0 < M) (hc : 0 < c)
    (hThreshold : 2 * F * F * c < M) :
    2 * M * (F * c) * (F * c) < M * M * c := by
  have hPos : 0 < M * c := nat_mul_pos hM hc
  have hScaled : (2 * F * F * c) * (M * c) < M * (M * c) :=
    Nat.mul_lt_mul_of_pos_right hThreshold hPos
  rw [binohash_mul_reassoc M c F, Nat.mul_assoc M M c]
  exact hScaled

/-- Theorem 12 (Sighash-Flag Leak Erases Asymmetry Below Threshold):
    Whenever `M ≤ 2 * F * F * c` (for example legacy `F = 240`, so `2 * F² = 115,200`,
    which exceeds every toy difficulty `W ≤ 16` bits such as JB-FAD05's `W = 8`),
    the sighash-flag leak reverses the bound: `W_attacker ≤ W_honest`. -/
theorem sighashLeakErasesToyAsymmetry
    (M c F : Nat)
    (hBelow : M ≤ 2 * F * F * c) :
    M * M * c ≤ 2 * M * (F * c) * (F * c) := by
  have hScaled : M * (M * c) ≤ (2 * F * F * c) * (M * c) :=
    Nat.mul_le_mul_right (M * c) hBelow
  rw [binohash_mul_reassoc M c F, Nat.mul_assoc M M c]
  exact hScaled

/-- Concrete legacy Bitcoin bare-script consensus ceilings (SIGVERSION_BASE,
    the ONLY script version where FindAndDelete exists). -/
def legacyMaxBytes : Nat := 10000
def legacyMaxOps   : Nat := 201

structure LegacyInlineBudget where
  extractorBytes : Nat
  verifierBytes  : Nat
  extractorOps   : Nat
  verifierOps    : Nat

def fitsBareLegacyConsensus (b : LegacyInlineBudget) : Prop :=
  b.extractorBytes + b.verifierBytes ≤ legacyMaxBytes ∧
  b.extractorOps + b.verifierOps ≤ legacyMaxOps

/-- Theorem 13a (Legacy Opcode Ceiling Obstruction):
    Any inline Binohash + verifier construction whose combined counted opcodes
    exceed 201 is rejected by unmodified bare-legacy Bitcoin consensus. -/
theorem legacyOpsOverflowObstruction (b : LegacyInlineBudget)
    (hOver : legacyMaxOps < b.extractorOps + b.verifierOps) :
    ¬ fitsBareLegacyConsensus b := by
  intro ⟨_, hLe⟩
  exact Nat.not_lt.mpr hLe hOver

/-- Theorem 13b (Legacy Byte Ceiling Obstruction):
    Any inline Binohash + verifier construction whose combined bare locking script
    exceeds 10,000 bytes is rejected by unmodified bare-legacy Bitcoin consensus.
    Instantiated by JB-FAD05's measured 120C8 x 2 (18,558 B) and 120C8 + HORS (11,996 B). -/
theorem legacyBytesOverflowObstruction (b : LegacyInlineBudget)
    (hOver : legacyMaxBytes < b.extractorBytes + b.verifierBytes) :
    ¬ fitsBareLegacyConsensus b := by
  intro ⟨hLe, _⟩
  exact Nat.not_lt.mpr hLe hOver

/-- Theorem 13c (Concrete JB-FAD05 Measured Ceilings & Residual Op Ceiling):
    Matches exact Bitcoin Core counted opcodes from `scripts/jb_fad05_params.py`:
    (1) 2-round 120C8 fixed-key Binohash alone (18,558 B, 176 ops) exceeds 10,000 B.
    (2) Even with a theoretical 9-byte witness-recovered dummy-signature pool
        (which compresses 120C8 x 2 below 10,000 B), the extractor consumes 192
        counted ops (176 base + 16 recovered-pubkey rolls), leaving at most 9
        non-push opcodes out of 201 for any inline verifier `V(s_old, π, J)`
        (and even dropping pubkey rolls leaves at most 25 ops). -/
theorem concreteLegacyCeilingCorollaries :
    (¬ fitsBareLegacyConsensus ⟨18558, 0, 176, 0⟩) ∧
    (∀ (vBytes vOps : Nat), 10 ≤ vOps → ¬ fitsBareLegacyConsensus ⟨2918, vBytes, 192, vOps⟩) ∧
    (∀ (vBytes vOps : Nat), 26 ≤ vOps → ¬ fitsBareLegacyConsensus ⟨2918, vBytes, 176, vOps⟩) := by
  refine ⟨?_, ?_, ?_⟩
  · exact legacyBytesOverflowObstruction ⟨18558, 0, 176, 0⟩ (by decide)
  · intro vBytes vOps hGe
    have hOver : legacyMaxOps < 192 + vOps := by
      have h1 : 192 + 10 ≤ 192 + vOps := Nat.add_le_add_left hGe 192
      exact Nat.lt_of_lt_of_le (by decide : legacyMaxOps < 192 + 10) h1
    exact legacyOpsOverflowObstruction ⟨2918, vBytes, 192, vOps⟩ hOver
  · intro vBytes vOps hGe
    have hOver : legacyMaxOps < 176 + vOps := by
      have h1 : 176 + 26 ≤ 176 + vOps := Nat.add_le_add_left hGe 176
      exact Nat.lt_of_lt_of_le (by decide : legacyMaxOps < 176 + 26) h1
    exact legacyOpsOverflowObstruction ⟨2918, vBytes, 176, vOps⟩ hOver

-- ============================================================================
-- 5. WP3 Multi-Step State Continuity Induction (Spiral Circle-STARK Reference)
-- ============================================================================

/-- One stage transition in a state-linked UTXO chain `(a_i, s_i) -> (a_{i+1}, s_{i+1})`. -/
structure StageStep (State : Type) where
  oldState : State
  newState : State
  oldValue : Nat
  newValue : Nat

/-- Reflexive-transitive reachability under a single-stage validity predicate `stepRel`. -/
inductive StateReachable {State : Type} (stepRel : State → State → Prop) :
    State → State → Prop where
  | refl (s : State) : StateReachable stepRel s s
  | step {a b c : State} :
      stepRel a b → StateReachable stepRel b c → StateReachable stepRel a c

/-- A chain of transitions is inductively valid with per-step fee `fee` iff each step
    authenticates the carried `(state, value)`, satisfies `stepRel`, and conserves
    value `newValue + fee = oldValue`. -/
def ValidChain {State : Type} (stepRel : State → State → Prop) (fee : Nat) :
    State → Nat → State → Nat → List (StageStep State) → Prop
  | s0, a0, sEnd, aEnd, [] => s0 = sEnd ∧ a0 = aEnd
  | s0, a0, sEnd, aEnd, st :: rest =>
      st.oldState = s0 ∧
      st.oldValue = a0 ∧
      stepRel st.oldState st.newState ∧
      st.newValue + fee = st.oldValue ∧
      ValidChain stepRel fee st.newState st.newValue sEnd aEnd rest

/-- Theorem 14 (State-Linked Inductive Safety & Exact Cumulative Fee Conservation):
    Formalizes the conditional safety argument of Spiral's 72-stage Circle-STARK
    chain (`state-linked-verifier.md`):
    IF every stage authenticates its spent `(oldState, oldValue)` (via `sha_scriptpubkeys`
    and `sha_amounts` inside TXCOMMIT) and binds its successor `(newState, newValue)`
    (via `sha_outputs`), then ANY valid `k`-stage chain preserves reachability from
    `s0` to `sEnd` and exact value conservation `aEnd + k * fee = a0`. -/
theorem stateLinkedInductionSafety {State : Type}
    (stepRel : State → State → Prop) (fee : Nat)
    (steps : List (StageStep State))
    (s0 sEnd : State) (a0 aEnd : Nat)
    (hChain : ValidChain stepRel fee s0 a0 sEnd aEnd steps) :
    StateReachable stepRel s0 sEnd ∧ aEnd + steps.length * fee = a0 := by
  induction steps generalizing s0 a0 with
  | nil =>
      rcases hChain with ⟨hS, hA⟩
      subst hS; subst hA
      refine ⟨StateReachable.refl s0, ?_⟩
      dsimp only [List.length]
      rw [Nat.zero_mul, Nat.add_zero]
  | cons st rest ih =>
      rcases hChain with ⟨hOldS, hOldA, hRel, hFee, hRest⟩
      rcases ih st.newState st.newValue hRest with ⟨hReach, hVal⟩
      subst hOldS
      subst hOldA
      refine ⟨StateReachable.step hRel hReach, ?_⟩
      dsimp only [List.length]
      rw [Nat.add_mul, Nat.one_mul, ← Nat.add_assoc, hVal, hFee]

/-- Theorem 14b (Unauthenticated Old State Admits Invalid State Jump):
    Contrast theorem to `stateLinkedInductionSafety`, matching Spiral's isolated
    binding controls (`state-linked-verifier.md`):
    If a stage verifier checks `stepRel sWitness sNext` on a witness-supplied
    `sWitness` without authenticating `sWitness = actualOldState` (e.g. omitting
    `sha_scriptpubkeys`), then ANY reachable fake edge `stepRel sFake sBad` lets
    an adversary transition from `sActual` to `sBad` even when `¬ stepRel sActual sBad`. -/
theorem unboundOldStateAdmitsInvalidJump
    {State : Type}
    (stepRel : State → State → Prop)
    (sActual sFake sBad : State)
    (hFakeValid : stepRel sFake sBad)
    (hActualForbids : ¬ stepRel sActual sBad) :
    (∃ sWitness, stepRel sWitness sBad) ∧ ¬ stepRel sActual sBad :=
  ⟨⟨sFake, hFakeValid⟩, hActualForbids⟩

/-- Theorem 14c (Exact Payout Conservation Rejects 1-Sat Shave When Output Bound):
    If `outValue oActual = outValue oClaimed` (enforced by output-binding digest)
    and the proof enforces `outValue oClaimed = requiredPayout`, then any shaved
    transaction (`outValue oShaved < requiredPayout`) is rejected. -/
theorem boundPayoutRejectsShave
    {Out : Type}
    (outValue : Out → Nat)
    (requiredPayout : Nat)
    (oClaimed oShaved : Out)
    (hPolicy : outValue oClaimed = requiredPayout)
    (hShaved : outValue oShaved < requiredPayout) :
    oClaimed ≠ oShaved := by
  intro hEq
  rw [hEq] at hPolicy
  rw [hPolicy] at hShaved
  exact Nat.lt_irrefl requiredPayout hShaved

-- ============================================================================
-- 6. WP4 Enforcement-Class Separation (Stock vs. Miner-Local vs. Soft Fork)
-- ============================================================================

/-- Six explicit WP4 enforcement classifications. -/
inductive EnforcementClass where
  | stockConsensus
  | minerLocalInclusionPolicy
  | externalProofVerification
  | optimisticDispute
  | secretDependentAuth
  | proposedConsensusExtension
  deriving DecidableEq

/-- Consensus vs. relay status of a candidate transaction under stock Bitcoin
    and a proposed stricter extension `V_new`. -/
structure ValidationProfile where
  stockValid : Bool
  stdRelayed : Bool
  extValid   : Bool

/-- Single-miner opt-in suffices for INCLUSION of a stock-consensus-valid
    nonstandard transaction (e.g., bare legacy FindAndDelete or >80 B Tapscript). -/
def canIncludeViaOptInMiner (vp : ValidationProfile) (optInHashrate : Nat) : Prop :=
  vp.stockValid = true ∧ 0 < optInHashrate

/-- Enforcing REJECTION of a transaction across the canonical chain requires either
    that stock consensus already rejects it, OR that enforcing miners hold >50%
    hashrate (`optInHashrate > stockHashrate`, i.e., a soft fork). -/
def canEnforceChainRejection (vp : ValidationProfile)
    (optInHashrate stockHashrate : Nat) : Prop :=
  vp.stockValid = false ∨ stockHashrate < optInHashrate

/-- Theorem 15a (Single Opt-In Miner Unlocks Nonstandard Inclusion):
    Nonstandardness (`stdRelayed = false`) does NOT block inclusion when
    `stockValid = true` and `optInHashrate > 0`. -/
theorem optInMinerIncludesStockValidNonstd
    (vp : ValidationProfile) (optInHashrate : Nat)
    (hStock : vp.stockValid = true) (hPos : 0 < optInHashrate) :
    canIncludeViaOptInMiner vp optInHashrate :=
  ⟨hStock, hPos⟩

/-- Theorem 15b (Strict Consensus Extension Requires Soft-Fork Majority):
    For ANY proposed extension where a theft transaction `vpTheft` is accepted by
    stock consensus (`stockValid = true`) and rejected by the extension (`extValid = false`)
    — as empirically demonstrated by Spiral Signet C1 (TXCOMMIT) and JB-PQBIND01
    (CE1–CE5) — NO minority miner coalition (`optInHashrate ≤ stockHashrate`) can
    enforce rejection on the canonical chain. Miner-local policy alone CANNOT
    establish a new consensus authorization rule. -/
theorem strictExtensionRequiresSoftFork
    (vpTheft : ValidationProfile)
    (hStockAccepts : vpTheft.stockValid = true)
    (hExtRejects : vpTheft.extValid = false)
    (optInHashrate stockHashrate : Nat)
    (hMinority : optInHashrate ≤ stockHashrate) :
    vpTheft.stockValid ≠ vpTheft.extValid ∧
    ¬ canEnforceChainRejection vpTheft optInHashrate stockHashrate := by
  refine ⟨?_, ?_⟩
  · rw [hStockAccepts, hExtRejects]
    exact Bool.noConfusion
  · intro hRej
    cases hRej with
    | inl hFalse =>
        rw [hStockAccepts] at hFalse
        exact Bool.noConfusion hFalse
    | inr hGt =>
        exact Nat.not_lt.mpr hMinority hGt

end JBKLVM01

-- ============================================================================
-- Complete Axiom Audit (MUST print zero axioms for every theorem)
-- ============================================================================
#print axioms JBKLVM01.soundnessImpliesNoBypass
#print axioms JBKLVM01.proofValidityWithoutBindingFailsSoundness
#print axioms JBKLVM01.bareTxCommitWithoutProofFailsSoundness
#print axioms JBKLVM01.txCommitPlusProofSoundnessDerivesAuthSoundness
#print axioms JBKLVM01.outpointBindingImpliesReplayResistance
#print axioms JBKLVM01.sodtOutputBlindPreservesEval
#print axioms JBKLVM01.sodtPublicResignPreservesEval
#print axioms JBKLVM01.unforgeableKeylessGateForcesFalseBranch
#print axioms JBKLVM01.singlePartyKeyDelegationBreaksSplitPolicy
#print axioms JBKLVM01.preFundingFixedDigestImpossible
#print axioms JBKLVM01.equalDensityExactSymmetry
#print axioms JBKLVM01.twoRoundBinohashBreaksSymmetry
#print axioms JBKLVM01.sighashLeakErasesToyAsymmetry
#print axioms JBKLVM01.legacyOpsOverflowObstruction
#print axioms JBKLVM01.legacyBytesOverflowObstruction
#print axioms JBKLVM01.concreteLegacyCeilingCorollaries
#print axioms JBKLVM01.stateLinkedInductionSafety
#print axioms JBKLVM01.unboundOldStateAdmitsInvalidJump
#print axioms JBKLVM01.boundPayoutRejectsShave
#print axioms JBKLVM01.optInMinerIncludesStockValidNonstd
#print axioms JBKLVM01.strictExtensionRequiresSoftFork
