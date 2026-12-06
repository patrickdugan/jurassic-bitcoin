/-
  JB-PQVM-02: Extended Lean 4 formalization of post-quantum BitVM transaction binding,
  DLP-break separation, shared-reserve dispute graph safety, negative controls,
  inductive state continuity & conservation, and the Track C public-pool obstruction.

  Kernel-checked with Lean 4.19.0. Zero `sorry`, zero `native_decide`, zero custom axioms.
-/

namespace PQVM02

-- ============================================================================
-- 1. Preserved abstract authorization boundaries from JB-PQVM-01
-- ============================================================================

theorem unrestrictedOwnerCannotEnforce
    {M W : Type} (Accept : M → W → Prop) (Policy : M → Prop)
    (sign : M → W) (complete : ∀ m, Accept m (sign m))
    (bad : ∃ m, ¬ Policy m) :
    ∃ m w, Accept m w ∧ ¬ Policy m := by
  obtain ⟨m, h⟩ := bad
  exact ⟨m, sign m, complete m, h⟩

theorem independentGate
    {M W : Type} (Accept : M → W → Prop) (Policy : M → Prop)
    (m : M) (w : W) (h : Accept m w ∧ Policy m) :
    Policy m := h.2

inductive Msg where
  | valid | invalid
  deriving DecidableEq

def accepts (m w : Msg) : Prop := m = w
def allowed (m : Msg) : Prop := m = Msg.valid

theorem exactBinding : ∀ m₁ m₂ w, accepts m₁ w → accepts m₂ w → m₁ = m₂ := by
  intro m₁ m₂ w h₁ h₂
  exact h₁.trans h₂.symm

theorem exactBindingStillPermitsBad : ∃ m w, accepts m w ∧ ¬ allowed m := by
  refine ⟨Msg.invalid, Msg.invalid, rfl, ?_⟩
  intro h
  cases h

-- ============================================================================
-- 2. DLP-Break Separation: ECDSA / Taproot Key-Path vs PQSB Composite Lock
-- ============================================================================

theorem ecdsaOnlyBrokenUnderDLP
    {M W : Type} (EcdsaAccept : M → W → Prop) (Policy : M → Prop)
    (dlpOracle : M → W) (hDlp : ∀ m, EcdsaAccept m (dlpOracle m))
    (bad : ∃ m, ¬ Policy m) :
    ∃ m w, EcdsaAccept m w ∧ ¬ Policy m :=
  unrestrictedOwnerCannotEnforce EcdsaAccept Policy dlpOracle hDlp bad

def TaprootAccept {M Wk Ws : Type}
    (KeyPath : M → Wk → Prop) (ScriptPath : M → Ws → Prop)
    (m : M) (w : Sum Wk Ws) : Prop :=
  match w with
  | Sum.inl wk => KeyPath m wk
  | Sum.inr ws => ScriptPath m ws

-- Even if every Tapscript leaf enforces Policy (or is permanently unspendable),
-- a DLP oracle on the tweaked output key Q breaks Taproot custody via key-path.
theorem taprootKeyPathBypassUnderDLP
    {M Wk Ws : Type}
    (KeyPath : M → Wk → Prop) (ScriptPath : M → Ws → Prop) (Policy : M → Prop)
    (dlpKeyPath : M → Wk) (hDlp : ∀ m, KeyPath m (dlpKeyPath m))
    (bad : ∃ m, ¬ Policy m) :
    ∃ m w, TaprootAccept KeyPath ScriptPath m w ∧ ¬ Policy m := by
  obtain ⟨m, hBad⟩ := bad
  exact ⟨m, Sum.inl (dlpKeyPath m), hDlp m, hBad⟩

def CompositeAccept {M We Wp : Type}
    (EcdsaAccept : M → We → Prop) (PQAccept : M → Wp → Prop)
    (m : M) (we : We) (wp : Wp) : Prop :=
  EcdsaAccept m we ∧ PQAccept m wp

-- Under a universal DLP oracle, composite (PQSB + ECDSA co-sig) safety reduces
-- strictly to the PQ binding predicate PQAccept.
theorem compositeSafetyReducesToPQ
    {M We Wp : Type}
    (EcdsaAccept : M → We → Prop) (PQAccept : M → Wp → Prop) (Allowed : M → Prop)
    (_dlpOracle : M → We) (_hDlp : ∀ m, EcdsaAccept m (_dlpOracle m))
    (hPQBound : ∀ m wp, PQAccept m wp → Allowed m) :
    ∀ m we wp, CompositeAccept EcdsaAccept PQAccept m we wp → Allowed m := by
  intro m we wp hComp
  exact hPQBound m wp hComp.2

-- One-time reuse monotonicity: disclosing more openings/tags can only expand
-- the forger's admissible arrangement set, and strictly expands it whenever
-- any new cross-disclosure arrangement becomes valid.
theorem oneTimeReuseExpandsForgerSpace
    {Idx Arr : Type}
    (Admissible : (Idx → Prop) → Arr → Prop)
    (S₁ S₂ : Idx → Prop)
    (hSub : ∀ i, S₁ i → S₂ i)
    (hMono : ∀ A B a, (∀ i, A i → B i) → Admissible A a → Admissible B a) :
    (∀ a, Admissible S₁ a → Admissible S₂ a) ∧
    ((∃ a, Admissible S₂ a ∧ ¬ Admissible S₁ a) →
     ∃ a, Admissible S₂ a ∧ ¬ Admissible S₁ a) := by
  refine ⟨fun a ha => hMono S₁ S₂ a hSub ha, fun h => h⟩

-- ============================================================================
-- 3. Finite Shared-Reserve BitVM Dispute Graph & Explicit Assumptions
-- ============================================================================

inductive Dest where
  | reimburse
  | recovery
  | attacker
  deriving DecidableEq

structure SpendRecord where
  txid          : Nat
  spentOutpoint : Nat
  dest          : Dest
  height        : Nat
  deriving DecidableEq

-- Consensus-enforced Bitcoin UTXO & CSV rules on a confirmed chain.
structure ValidChain
    (chain : List SpendRecord) (delta : Nat)
    (assertOut : Nat) (assertHeight : Nat)
    (takeId : Nat) : Prop where
  uniqueOutpointSpend :
    ∀ r₁ r₂, r₁ ∈ chain → r₂ ∈ chain →
      r₁.spentOutpoint = r₂.spentOutpoint → r₁ = r₂
  takeRespectsCSV :
    ∀ r, r ∈ chain → r.txid = takeId → assertHeight + delta ≤ r.height

-- Explicit non-consensus assumptions required for Track B dispute graph safety.
-- Every setup, PQSB binding, hash soundness, and challenger availability premise
-- is surfaced as a named field.
structure GraphAssumptions
    (chain : List SpendRecord) (delta : Nat)
    (assertOut : Nat) (assertHeight : Nat)
    (takeId disproveId : Nat) (claimValid : Bool) : Prop where
  distinctIds : takeId ≠ disproveId
  -- Setup deleted unused P_release / P_disprove pool secrets, and PQSB binds
  -- both branches to their exact presigned outputs (preventing DLP redirection
  -- and preventing front-running of DisproveTx).
  setupPQBinding :
    ∀ r, r ∈ chain → r.spentOutpoint = assertOut →
      (r.txid = takeId ∧ r.dest = Dest.reimburse) ∨
      (r.txid = disproveId ∧ r.dest = Dest.recovery)
  -- SHA-256 preimage soundness: an honest claim reveals no valid disprove pair.
  hashSoundnessForHonest :
    claimValid = true → ∀ r, r ∈ chain → r.txid ≠ disproveId
  -- Challenger availability & censorship resistance within `delta` blocks:
  -- an invalid claim's revealed Lamport preimages let a watcher get DisproveTx
  -- confirmed strictly before CSV(delta) matures.
  challengerLiveness :
    claimValid = false →
      ∃ r, r ∈ chain ∧
           r.txid = disproveId ∧
           r.spentOutpoint = assertOut ∧
           r.dest = Dest.recovery ∧
           r.height < assertHeight + delta

theorem outpointMutualExclusion
    {chain : List SpendRecord} {delta assertOut assertHeight takeId : Nat}
    (hChain : ValidChain chain delta assertOut assertHeight takeId)
    {r₁ r₂ : SpendRecord}
    (h₁ : r₁ ∈ chain) (h₂ : r₂ ∈ chain)
    (hSame : r₁.spentOutpoint = r₂.spentOutpoint) :
    r₁.txid = r₂.txid ∧ r₁.dest = r₂.dest := by
  have hEq : r₁ = r₂ := hChain.uniqueOutpointSpend r₁ r₂ h₁ h₂ hSame
  cases hEq
  exact ⟨rfl, rfl⟩

theorem prematureTakeImpossible
    {chain : List SpendRecord} {delta assertOut assertHeight takeId : Nat}
    (hChain : ValidChain chain delta assertOut assertHeight takeId)
    {r : SpendRecord} (hMem : r ∈ chain) (hTake : r.txid = takeId) :
    ¬ (r.height < assertHeight + delta) := by
  have hGe : assertHeight + delta ≤ r.height := hChain.takeRespectsCSV r hMem hTake
  exact Nat.not_lt.mpr hGe

-- MAIN GRAPH SAFETY THEOREM:
-- Under explicit Bitcoin consensus (ValidChain) + explicit setup/PQSB/hash/challenger
-- assumptions (GraphAssumptions), an INVALID computation claim NEVER releases reserve
-- funds via TakeTx, and any spend of the contested reserve UTXO routes EXCLUSIVELY
-- to the safe recovery destination.
theorem invalidClaimBlockedBeforeRelease
    {chain : List SpendRecord} {delta assertOut assertHeight takeId disproveId : Nat}
    (hChain : ValidChain chain delta assertOut assertHeight takeId)
    (hAssump : GraphAssumptions chain delta assertOut assertHeight takeId disproveId false) :
    (∀ r, r ∈ chain → r.spentOutpoint = assertOut → r.txid ≠ takeId) ∧
    (∀ r, r ∈ chain → r.spentOutpoint = assertOut → r.dest = Dest.recovery) := by
  obtain ⟨rd, hrdMem, hrdId, hrdOut, hrdDest, _hrdLt⟩ := hAssump.challengerLiveness rfl
  constructor
  · intro r hrMem hrOut hIsTake
    have hEq : r = rd := hChain.uniqueOutpointSpend r rd hrMem hrdMem (hrOut.trans hrdOut.symm)
    have hIds : takeId = disproveId := by
      calc takeId = r.txid := hIsTake.symm
      _ = rd.txid := congrArg SpendRecord.txid hEq
      _ = disproveId := hrdId
    exact hAssump.distinctIds hIds
  · intro r hrMem hrOut
    have hEq : r = rd := hChain.uniqueOutpointSpend r rd hrMem hrdMem (hrOut.trans hrdOut.symm)
    rw [hEq, hrdDest]

-- HONEST CLAIM SAFETY (ANTI-FRAMING):
-- When the operator submits a valid claim, DisproveTx cannot confirm, and any
-- spend of the contested reserve UTXO goes to reimburse at height ≥ assertHeight + delta.
theorem honestClaimCannotBeDisproved
    {chain : List SpendRecord} {delta assertOut assertHeight takeId disproveId : Nat}
    (hChain : ValidChain chain delta assertOut assertHeight takeId)
    (hAssump : GraphAssumptions chain delta assertOut assertHeight takeId disproveId true) :
    (∀ r, r ∈ chain → r.txid ≠ disproveId) ∧
    (∀ r, r ∈ chain → r.spentOutpoint = assertOut →
      r.txid = takeId ∧ r.dest = Dest.reimburse ∧ assertHeight + delta ≤ r.height) := by
  have hNoDis := hAssump.hashSoundnessForHonest rfl
  constructor
  · exact hNoDis
  · intro r hrMem hrOut
    rcases hAssump.setupPQBinding r hrMem hrOut with ⟨hId, hDest⟩ | ⟨hId, _⟩
    · exact ⟨hId, hDest, hChain.takeRespectsCSV r hrMem hId⟩
    · exact False.elim (hNoDis r hrMem hId)

-- NEGATIVE CONTROL 1 (NECESSITY OF CHALLENGER LIVENESS):
-- Dropping `challengerLiveness` allows a valid chain in which an invalid claim's
-- TakeTx confirms once `delta` blocks pass (challenger censorship attack).
theorem challengerCensorshipCounterexample
    (delta assertOut assertHeight : Nat) :
    ∃ (chain : List SpendRecord) (r : SpendRecord),
      ValidChain chain delta assertOut assertHeight 1 ∧
      r ∈ chain ∧ r.txid = 1 ∧ r.spentOutpoint = assertOut ∧ r.dest = Dest.reimburse := by
  let r : SpendRecord := ⟨1, assertOut, Dest.reimburse, assertHeight + delta⟩
  refine ⟨[r], r, ?_, List.mem_cons_self .., rfl, rfl, rfl⟩
  refine ⟨?_, ?_⟩
  · intro r₁ r₂ h₁ h₂ _
    cases h₁ with
    | head =>
      cases h₂ with
      | head => rfl
      | tail _ h₂' => cases h₂'
    | tail _ h₁' => cases h₁'
  · intro r₁ h₁ _
    cases h₁ with
    | head => exact Nat.le_refl _
    | tail _ h₁' => cases h₁'

-- NEGATIVE CONTROL 2 (NECESSITY OF PQSB OUTPUT BINDING ON DISPROVE):
-- If Disprove is an unbound hashlock (lacking P_disprove output binding), then
-- even BEFORE `delta` expires, a front-runner can confirm a spend of `assertOut`
-- paying `Dest.attacker`, satisfying ValidChain!
theorem unboundDisproveFrontRunCounterexample
    (delta assertOut assertHeight : Nat) (hDelta : 0 < delta) :
    ∃ (chain : List SpendRecord) (r : SpendRecord),
      ValidChain chain delta assertOut assertHeight 1 ∧
      r ∈ chain ∧ r.spentOutpoint = assertOut ∧
      r.dest = Dest.attacker ∧ r.height < assertHeight + delta := by
  let r : SpendRecord := ⟨2, assertOut, Dest.attacker, assertHeight⟩
  have hLt : assertHeight < assertHeight + delta := by
    cases delta with
    | zero => cases hDelta
    | succ d => exact Nat.lt_succ_of_le (Nat.le_add_right assertHeight d)
  refine ⟨[r], r, ?_, List.mem_cons_self .., rfl, rfl, hLt⟩
  refine ⟨?_, ?_⟩
  · intro r₁ r₂ h₁ h₂ _
    cases h₁ with
    | head =>
      cases h₂ with
      | head => rfl
      | tail _ h₂' => cases h₂'
    | tail _ h₁' => cases h₁'
  · intro r₁ h₁ hTake
    cases h₁ with
    | head => cases hTake
    | tail _ h₁' => cases h₁'

-- ============================================================================
-- 4. Inductive State Continuity & Exact Value Conservation (Spiral-inspired)
-- ============================================================================

structure ReserveState where
  root    : Nat
  balance : Nat
  step    : Nat
  deriving DecidableEq

def ValidTransition
    (H : Nat → Nat → Nat → Nat)
    (s s' : ReserveState) (payout fee : Nat) : Prop :=
  s'.root = H s.root payout fee ∧
  s'.balance + payout + fee = s.balance ∧
  s'.step = s.step + 1

inductive ValidTrace (H : Nat → Nat → Nat → Nat) :
    ReserveState → ReserveState → Nat → Nat → Nat → Prop where
  | refl (s : ReserveState) :
      ValidTrace H s s 0 0 0
  | step {s₀ s₁ s₂ : ReserveState} {pAcc fAcc k p f : Nat}
      (hPrev : ValidTrace H s₀ s₁ pAcc fAcc k)
      (hStep : ValidTransition H s₁ s₂ p f) :
      ValidTrace H s₀ s₂ (pAcc + p) (fAcc + f) (k + 1)

theorem singleStepConservation
    {H : Nat → Nat → Nat → Nat} {s s' : ReserveState} {payout fee : Nat}
    (h : ValidTransition H s s' payout fee) :
    s'.balance + payout + fee = s.balance :=
  h.2.1

theorem multiStepStateContinuityAndConservation
    {H : Nat → Nat → Nat → Nat} {s₀ sₙ : ReserveState} {totalPayout totalFee k : Nat}
    (hTrace : ValidTrace H s₀ sₙ totalPayout totalFee k) :
    sₙ.balance + totalPayout + totalFee = s₀.balance ∧ sₙ.step = s₀.step + k := by
  induction hTrace with
  | refl =>
    exact ⟨Nat.add_zero _, (Nat.add_zero _).symm⟩
  | @step s₁ s₂ pAcc fAcc k' p f _ hStep ih =>
    rcases ih with ⟨hBal, hStepCount⟩
    rcases hStep with ⟨_, hStepBal, hStepInc⟩
    constructor
    · calc
        s₂.balance + (pAcc + p) + (fAcc + f)
            = s₂.balance + (p + pAcc) + (f + fAcc) := by
                rw [Nat.add_comm pAcc p, Nat.add_comm fAcc f]
        _   = ((s₂.balance + p) + pAcc) + (f + fAcc) := by
                rw [Nat.add_assoc s₂.balance p pAcc]
        _   = (s₂.balance + p) + (pAcc + (f + fAcc)) := by
                rw [Nat.add_assoc (s₂.balance + p) pAcc (f + fAcc)]
        _   = (s₂.balance + p) + ((f + fAcc) + pAcc) := by
                rw [Nat.add_comm pAcc (f + fAcc)]
        _   = (s₂.balance + p) + (f + (fAcc + pAcc)) := by
                rw [Nat.add_assoc f fAcc pAcc]
        _   = ((s₂.balance + p) + f) + (fAcc + pAcc) := by
                rw [Nat.add_assoc (s₂.balance + p) f (fAcc + pAcc)]
        _   = s₁.balance + (fAcc + pAcc) := by
                rw [hStepBal]
        _   = s₁.balance + (pAcc + fAcc) := by
                rw [Nat.add_comm fAcc pAcc]
        _   = s₁.balance + pAcc + fAcc := by
                rw [Nat.add_assoc s₁.balance pAcc fAcc]
        _   = s₀.balance := hBal
    · rw [hStepInc, hStepCount, Nat.add_assoc]

-- ============================================================================
-- 5. Track C Public-Pool Obstruction
-- ============================================================================

-- If a PQSB opening pool is publicly derivable (no hidden trapdoor or witness
-- encryption), then any unprivileged party can invoke the honest signing
-- procedure on any policy-invalid message.
theorem publicPoolCollapsesToUnrestrictedOwner
    {Pool M W : Type}
    (Accept : Pool → M → W → Prop)
    (Policy : M → Prop)
    (signFromPool : Pool → M → W)
    (complete : ∀ p m, Accept p m (signFromPool p m))
    (publicPool : Pool)
    (bad : ∃ m, ¬ Policy m) :
    ∃ m w, Accept publicPool m w ∧ ¬ Policy m :=
  unrestrictedOwnerCannotEnforce
    (Accept publicPool) Policy (signFromPool publicPool) (complete publicPool) bad

-- ============================================================================
-- Axiom audits (verified in CI: zero sorryAx, zero custom axioms)
-- ============================================================================

#print axioms unrestrictedOwnerCannotEnforce
#print axioms exactBinding
#print axioms exactBindingStillPermitsBad
#print axioms ecdsaOnlyBrokenUnderDLP
#print axioms taprootKeyPathBypassUnderDLP
#print axioms compositeSafetyReducesToPQ
#print axioms oneTimeReuseExpandsForgerSpace
#print axioms outpointMutualExclusion
#print axioms prematureTakeImpossible
#print axioms invalidClaimBlockedBeforeRelease
#print axioms honestClaimCannotBeDisproved
#print axioms challengerCensorshipCounterexample
#print axioms unboundDisproveFrontRunCounterexample
#print axioms singleStepConservation
#print axioms multiStepStateContinuityAndConservation
#print axioms publicPoolCollapsesToUnrestrictedOwner

end PQVM02
