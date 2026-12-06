/-
  JB-KLVM-02: Independent Mathematical Audit — Concrete MiniScript Semantics,
  3-Valued Abort Correspondence, Witness-Slot Realizability, Repaired Computational
  Authorization Specification, Fixed-Point Search vs. Existence, Conditional
  Resource Bounds, and Stock-Validity vs. Network-Enforcement Separation.

  Pure Lean 4.19.0 kernel: ZERO `sorryAx`, ZERO `Classical.choice`, ZERO `Quot.sound`,
  ZERO external imports. Every theorem is audited with `#print axioms`.

  Scope discipline:
  - Preserves JB-KLVM-01 (`research/jb-klvm-01/KeylessAuthSpec.lean`) and
    JB-KLVM-02 preflight (`ReviewScope.lean`) untouched.
  - Explicitly separates:
      (1) Fixed-witness forward correspondence on a concrete stack machine with
          3-valued abort (`SigCheckOutcome`), `OP_SIZE`, `OP_HASH`, `OP_EQUALVERIFY`,
          `OP_CLTV`, `OP_CODESEPARATOR`, nested `OP_IF`, and tx-wide validity;
      (2) Concrete witness-slot realizability under explicit Signature-Slot
          Isolation (SSI), contrasted with concrete shared-slot and
          byte-constrained countermodels;
      (3) Repaired authorization spec with proof provenance, public
          constructibility, computational collision-resistance, computational
          unforgeability, multi-input value accounting, and finite-menu vs.
          unbounded dynamic output selection;
      (4) Fixed-point existence vs. bounded-query computational search;
      (5) Conditional bare-legacy resource obstruction under explicit verifier
          lower-bound hypotheses (leaving universal circuit lower bounds OPEN);
      (6) Stock-validity invariance under local miner policy vs. upgraded full-node
          and PoW chain-selection dynamics.
-/

namespace JBKLVM02

-- ============================================================================
-- 1. Concrete Mini-Bitcoin-Script Stack Machine with 3-Valued Abort Semantics
-- ============================================================================

/-- Bitcoin Script execution versions (pinned to Bitcoin Core v30.0 `SigVersion`). -/
inductive SigVer where
  | baseLegacy
  | p2shRedeem
  | witnessV0
  | tapscript
  deriving DecidableEq

/-- 3-valued signature-checking outcome matching `EvalChecksig` (`interpreter.cpp:386-391`):
    - `sigTrue`:  check succeeded, pushes true (or increments CHECKSIGADD);
    - `sigFalse`: check returned false WITHOUT aborting (e.g., empty sig in Tapscript,
                  or valid-DER mismatch without NULLFAIL in legacy/SegWit v0);
    - `sigAbort`: immediate script failure (e.g., bad DER under DERSIG, non-empty
                  invalid 32-byte Schnorr sig in Tapscript, or validation weight < 0). -/
inductive SigCheckOutcome where
  | sigTrue
  | sigFalse
  | sigAbort
  deriving DecidableEq

/-- Concrete transaction execution context separating output-blind fields from `out`
    and global transaction-wide consensus checks (`CheckTransaction`, `CheckTxInputs`,
    `IsFinalTx`, `SequenceLocks`, block sigop cap). -/
structure TxCtx where
  prev        : Nat
  meta        : Nat
  out         : Nat
  txWideValid : Bool
  deriving DecidableEq

/-- Concrete MiniScript instruction set with explicit witness-slot indexing (`readWitness`),
    byte inspection (`opSize`, `opHash`, `opEqualVerify`), locktime (`opCheckLockTime`),
    codeseparator (`opCodeSep`), nested conditionals (`opIf`), and signature checks.
    Models the concrete operational semantics directly rather than an uncompiled tree. -/
inductive MiniOp where
  | pushConst (v : Nat)
  | readWitness (slot : Nat)
  | dup
  | drop
  | swap
  | opSize
  | opHash
  | opEqualVerify
  | opCheckLockTime
  | opCodeSep
  | opIf (thenOps elseOps : List MiniOp)
  | opCheckSig (ht : Nat)
  | opCheckSigVerify (ht : Nat)

/-- Concrete execution state of MiniScript (`stack` + last `OP_CODESEPARATOR` index). -/
structure ExecState where
  stack      : List Nat
  codesepPos : Nat

/-- Signature-check oracle: `(ctx, codesepPos, ht, pk, sig) -> SigCheckOutcome`.
    Paired with abstract pure byte-length and hash primitives on `Nat` values. -/
structure MiniEnv where
  sizeOf   : Nat → Nat
  hashOf   : Nat → Nat
  checkSig : TxCtx → Nat → Nat → Nat → Nat → SigCheckOutcome

/- Evaluate a single instruction or list of instructions in `MiniScript`.
   Returns `none` on immediate script abort, or `some st'` on normal continuation. -/
mutual
  def evalOp (env : MiniEnv) (ctx : TxCtx) (w : Nat → Nat) (op : MiniOp)
      (st : ExecState) : Option ExecState :=
    match op with
    | .pushConst v => some { st with stack := v :: st.stack }
    | .readWitness slot => some { st with stack := w slot :: st.stack }
    | .dup =>
        match st.stack with
        | x :: xs => some { st with stack := x :: x :: xs }
        | [] => none
    | .drop =>
        match st.stack with
        | _ :: xs => some { st with stack := xs }
        | [] => none
    | .swap =>
        match st.stack with
        | a :: b :: xs => some { st with stack := b :: a :: xs }
        | _ => none
    | .opSize =>
        match st.stack with
        | x :: xs => some { st with stack := env.sizeOf x :: x :: xs }
        | [] => none
    | .opHash =>
        match st.stack with
        | x :: xs => some { st with stack := env.hashOf x :: xs }
        | [] => none
    | .opEqualVerify =>
        match st.stack with
        | a :: b :: xs =>
            match Nat.beq a b with
            | true  => some { st with stack := xs }
            | false => none
        | _ => none
    | .opCheckLockTime =>
        match st.stack with
        | req :: _ =>
            -- Reads ONLY `ctx.meta` (nLockTime/nSequence), NEVER `ctx.out`.
            match Nat.ble req ctx.meta with
            | true  => some st
            | false => none
        | [] => none
    | .opCodeSep =>
        some { st with codesepPos := st.codesepPos + 1 }
    | .opIf thenOps elseOps =>
        match st.stack with
        | cond :: xs =>
            match Nat.beq cond 0 with
            | true  => evalOps env ctx w elseOps { st with stack := xs }
            | false => evalOps env ctx w thenOps { st with stack := xs }
        | [] => none
    | .opCheckSig ht =>
        match st.stack with
        | pk :: sig :: xs =>
            match env.checkSig ctx st.codesepPos ht pk sig with
            | .sigTrue  => some { st with stack := 1 :: xs }
            | .sigFalse => some { st with stack := 0 :: xs }
            | .sigAbort => none
        | _ => none
    | .opCheckSigVerify ht =>
        match st.stack with
        | pk :: sig :: xs =>
            match env.checkSig ctx st.codesepPos ht pk sig with
            | .sigTrue  => some { st with stack := xs }
            | .sigFalse => none
            | .sigAbort => none
        | _ => none

  def evalOps (env : MiniEnv) (ctx : TxCtx) (w : Nat → Nat)
      (ops : List MiniOp) (st : ExecState) : Option ExecState :=
    match ops with
    | [] => some st
    | op :: rest =>
        match evalOp env ctx w op st with
        | none => none
        | some st' => evalOps env ctx w rest st'
end

/-- Concrete script acceptance: non-aborting execution leaving a non-zero top stack item. -/
def scriptSucceeds (env : MiniEnv) (prog : List MiniOp) (w : Nat → Nat) (ctx : TxCtx) : Bool :=
  match evalOps env ctx w prog ⟨[], 0⟩ with
  | some ⟨top :: _, _⟩ => !(Nat.beq top 0)
  | _ => false

/-- Concrete transaction acceptance: BOTH transaction-wide validity AND script success. -/
def txAccepts (env : MiniEnv) (prog : List MiniOp) (w : Nat → Nat) (ctx : TxCtx) : Bool :=
  ctx.txWideValid && scriptSucceeds env prog w ctx

/- Mutual induction helper for Theorem 1: output-blind agreement of `evalOp` / `evalOps`. -/
mutual
  theorem evalOpOutputBlind
      (env : MiniEnv) (ctx₁ ctx₂ : TxCtx) (w : Nat → Nat)
      (hMeta : ctx₁.meta = ctx₂.meta)
      (hOracle : ∀ cs ht pk sig, env.checkSig ctx₁ cs ht pk sig = env.checkSig ctx₂ cs ht pk sig)
      (op : MiniOp) (st : ExecState) :
      evalOp env ctx₂ w op st = evalOp env ctx₁ w op st := by
    cases op with
    | pushConst v => rfl
    | readWitness slot => rfl
    | dup => rfl
    | drop => rfl
    | swap => rfl
    | opSize => rfl
    | opHash => rfl
    | opEqualVerify => rfl
    | opCheckLockTime =>
        cases st with
        | mk stk cs =>
            cases stk with
            | nil => rfl
            | cons req xs =>
                dsimp only [evalOp]
                rw [hMeta]
    | opCodeSep => rfl
    | opIf thenOps elseOps =>
        cases st with
        | mk stk cs =>
            cases stk with
            | nil => rfl
            | cons cond xs =>
                dsimp only [evalOp]
                cases Nat.beq cond 0 with
                | true =>
                    exact evalOpsOutputBlind env ctx₁ ctx₂ w hMeta hOracle elseOps ⟨xs, cs⟩
                | false =>
                    exact evalOpsOutputBlind env ctx₁ ctx₂ w hMeta hOracle thenOps ⟨xs, cs⟩
    | opCheckSig ht =>
        cases st with
        | mk stk cs =>
            cases stk with
            | nil => rfl
            | cons pk rest =>
                cases rest with
                | nil => rfl
                | cons sig xs =>
                    dsimp only [evalOp]
                    rw [hOracle cs ht pk sig]
    | opCheckSigVerify ht =>
        cases st with
        | mk stk cs =>
            cases stk with
            | nil => rfl
            | cons pk rest =>
                cases rest with
                | nil => rfl
                | cons sig xs =>
                    dsimp only [evalOp]
                    rw [hOracle cs ht pk sig]

  theorem evalOpsOutputBlind
      (env : MiniEnv) (ctx₁ ctx₂ : TxCtx) (w : Nat → Nat)
      (hMeta : ctx₁.meta = ctx₂.meta)
      (hOracle : ∀ cs ht pk sig, env.checkSig ctx₁ cs ht pk sig = env.checkSig ctx₂ cs ht pk sig)
      (ops : List MiniOp) (st : ExecState) :
      evalOps env ctx₂ w ops st = evalOps env ctx₁ w ops st := by
    cases ops with
    | nil => rfl
    | cons op rest =>
        dsimp only [evalOps]
        rw [evalOpOutputBlind env ctx₁ ctx₂ w hMeta hOracle op st]
        cases evalOp env ctx₁ w op st with
        | none => rfl
        | some st' =>
            exact evalOpsOutputBlind env ctx₁ ctx₂ w hMeta hOracle rest st'
end

/-- Theorem 1 (Concrete Fixed-Witness Output-Blind Transfer — Closes WP2 Gap A):
    For ANY concrete `MiniScript` program `prog` (with arbitrary `OP_SIZE`, `OP_HASH`,
    `OP_EQUALVERIFY`, `OP_CLTV`, `OP_CODESEPARATOR`, nested `OP_IF`, and 3-valued
    `opCheckSig`/`opCheckSigVerify`) and ANY fixed witness `w`:
    IF `ctx₁` and `ctx₂` share metadata (`meta`), agree on signature-oracle outcomes
    (e.g., hashlock-only, `SIGHASH_NONE`, out-of-range `SIGHASH_SINGLE`, or stock
    unknown Tapscript key types), AND have the same transaction-wide validity
    (`ctx₁.txWideValid = ctx₂.txWideValid`), THEN `txAccepts` is identical on both.
    No uncompiled `ScriptTree` abstraction or witness transformation is assumed. -/
theorem concreteForwardOutputBlindTransfer
    (env : MiniEnv) (prog : List MiniOp) (w : Nat → Nat) (ctx₁ ctx₂ : TxCtx)
    (hMeta : ctx₁.meta = ctx₂.meta)
    (hTxWide : ctx₁.txWideValid = ctx₂.txWideValid)
    (hOracle : ∀ cs ht pk sig, env.checkSig ctx₁ cs ht pk sig = env.checkSig ctx₂ cs ht pk sig) :
    txAccepts env prog w ctx₂ = txAccepts env prog w ctx₁ := by
  dsimp only [txAccepts, scriptSucceeds]
  rw [hTxWide, evalOpsOutputBlind env ctx₁ ctx₂ w hMeta hOracle prog ⟨[], 0⟩]

/-- Theorem 2 (Tapscript 3-Valued Abort Cannot Be Caught by `OP_IF`/`OP_NOT`):
    Demonstrates concretely why 2-valued SODTs mismodel Tapscript (`interpreter.cpp:369-371`):
    In `readWitness 0; pushConst pk; opCheckSig ht; opIf [pushConst 0] [pushConst 1]`
    (modeling `CHECKSIG OP_NOT`), when `checkSig` returns `sigAbort`, concrete `evalOps`
    returns `none` (fails closed), NOT `some [1]`. -/
theorem concreteTapscriptAbortNotCatchable
    (env : MiniEnv) (ctx : TxCtx) (w : Nat → Nat) (pk ht : Nat)
    (hAbort : env.checkSig ctx 0 ht pk (w 0) = .sigAbort) :
    scriptSucceeds env
      [.readWitness 0, .pushConst pk, .opCheckSig ht,
       .opIf [.pushConst 0] [.pushConst 1]] w ctx = false := by
  dsimp only [scriptSucceeds, evalOps, evalOp]
  rw [hAbort]

/-- Theorem 3 (Concrete Shared-Slot Counterexample to Witness Realizability):
    Two signature checks separated by `opCodeSep` read the SAME witness slot `0`.
    Even if each check individually has a valid signature (`sig₁` for `cs=0`, `sig₂`
    for `cs=1`), if `sig₁ ≠ sig₂` and each check accepts only its own signature,
    NO single concrete witness `w : Nat → Nat` can make the script succeed. -/
theorem concreteSharedSlotBreaksRealizability
    (env : MiniEnv) (ctx : TxCtx) (pk₁ pk₂ ht sig₁ sig₂ : Nat)
    (hNe : sig₁ ≠ sig₂)
    (hOnly1 : ∀ s, env.checkSig ctx 0 ht pk₁ s = .sigTrue → s = sig₁)
    (hOnly2 : ∀ s, env.checkSig ctx 1 ht pk₂ s = .sigTrue → s = sig₂) :
    ∀ (w : Nat → Nat),
      scriptSucceeds env
        [.readWitness 0, .pushConst pk₁, .opCheckSigVerify ht,
         .opCodeSep,
         .readWitness 0, .pushConst pk₂, .opCheckSigVerify ht,
         .pushConst 1] w ctx = false := by
  intro w
  dsimp only [scriptSucceeds, evalOps, evalOp]
  cases h1 : env.checkSig ctx 0 ht pk₁ (w 0) with
  | sigAbort => rfl
  | sigFalse => rfl
  | sigTrue =>
      dsimp only [evalOps, evalOp]
      cases h2 : env.checkSig ctx 1 ht pk₂ (w 0) with
      | sigAbort => rfl
      | sigFalse => rfl
      | sigTrue =>
          have e1 : w 0 = sig₁ := hOnly1 (w 0) h1
          have e2 : w 0 = sig₂ := hOnly2 (w 0) h2
          exact False.elim (hNe (e1.symm.trans e2))

/-- Theorem 4 (Concrete Byte-Constrained Signature Slot Breaks Naïve Retargeting):
    In `readWitness 0; dup; opSize; pushConst limit; opEqualVerify; pushConst pk; opCheckSigVerify ht`
    (modeling Binohash/PQSB `OP_SIZE` constraints), if a retargeted signature `sig'` has
    `Nat.beq limit (sizeOf sig') = false`, concrete execution ABORTS even if `checkSig`
    would return `sigTrue`. -/
theorem concreteByteConstraintBlocksNaiveResign
    (env : MiniEnv) (ctx : TxCtx) (w : Nat → Nat) (limit pk ht : Nat)
    (hWrongSize : Nat.beq limit (env.sizeOf (w 0)) = false) :
    scriptSucceeds env
      [.readWitness 0, .dup, .opSize, .pushConst limit, .opEqualVerify,
       .pushConst pk, .opCheckSigVerify ht, .pushConst 1] w ctx = false := by
  dsimp only [scriptSucceeds, evalOps, evalOp]
  rw [hWrongSize]

-- ============================================================================
-- 2. Positive Concrete Realizability Theorem under Signature-Slot Isolation (SSI)
-- ============================================================================

/-- Syntactic class of Signature-Slot-Isolated (SSI) concrete script trees,
    including `codeSep` (`OP_CODESEPARATOR`), which compiles faithfully to `List MiniOp`.
    Each signature node reads a concrete witness slot `slot`, checks it against a
    constant/data-derived `pk` and `ht` under the current runtime `codesepPos`,
    and branches on the 3-valued `SigCheckOutcome` (`sigAbort` -> immediate `false`). -/
inductive SSITree where
  | halt (accept : Bool)
  | codeSep (next : SSITree)
  | checkSlot
      (slot : Nat)
      (pk : Nat)
      (ht : Nat)
      (onTrue : SSITree)
      (onFalse : SSITree)

/-- Concrete compiler from `SSITree` into `List MiniOp` stack-machine bytecode. -/
def compileSSI : SSITree → List MiniOp
  | .halt true  => [.pushConst 1]
  | .halt false => [.pushConst 0]
  | .codeSep next => .opCodeSep :: compileSSI next
  | .checkSlot slot pk ht t f =>
      [.readWitness slot, .pushConst pk, .opCheckSig ht,
       .opIf (compileSSI t) (compileSSI f)]

/-- Does witness slot `s` appear anywhere in an `SSITree`? -/
def slotInTree (s : Nat) : SSITree → Prop
  | .halt _ => False
  | .codeSep next => slotInTree s next
  | .checkSlot slot _ _ t f => slot = s ∨ slotInTree s t ∨ slotInTree s f

/-- Pairwise distinctness of witness slots across an entire `SSITree` (linearity / SSI). -/
def DistinctSlots : SSITree → Prop
  | .halt _ => True
  | .codeSep next => DistinctSlots next
  | .checkSlot slot _ _ t f =>
      ¬ slotInTree slot t ∧
      ¬ slotInTree slot f ∧
      (∀ s, slotInTree s t → ¬ slotInTree s f) ∧
      DistinctSlots t ∧
      DistinctSlots f

/-- Concrete evaluation of an `SSITree` directly against witness `w`, runtime
    `codesepPos`, and a 3-valued `checkSig` oracle (returning `false` on `sigAbort`). -/
def evalSSI (checkSig : Nat → Nat → Nat → Nat → SigCheckOutcome)
    (w : Nat → Nat) (cs : Nat) : SSITree → Bool
  | .halt b => b
  | .codeSep next => evalSSI checkSig w (cs + 1) next
  | .checkSlot slot pk ht t f =>
      match checkSig cs ht pk (w slot) with
      | .sigTrue  => evalSSI checkSig w cs t
      | .sigFalse => evalSSI checkSig w cs f
      | .sigAbort => false

/-- Update a single witness slot `slot` in witness assignment `w`. -/
def updateSlot (w : Nat → Nat) (slot val : Nat) : Nat → Nat :=
  fun k => match Nat.beq k slot with | true => val | false => w k

/-- Construct a concrete transformed witness `w' : Nat → Nat` for an `SSITree`
    by patching every visited signature slot along the honest evaluation trace. -/
def retargetWitness
    (checkGood : Nat → Nat → Nat → Nat → SigCheckOutcome)
    (signBad : Nat → Nat → Nat → Nat)
    (emptySig : Nat)
    (w : Nat → Nat) (cs : Nat) : SSITree → (Nat → Nat)
  | .halt _ => w
  | .codeSep next => retargetWitness checkGood signBad emptySig w (cs + 1) next
  | .checkSlot slot pk ht t f =>
      match checkGood cs ht pk (w slot) with
      | .sigTrue =>
          retargetWitness checkGood signBad emptySig (updateSlot w slot (signBad cs ht pk)) cs t
      | .sigFalse =>
          retargetWitness checkGood signBad emptySig (updateSlot w slot emptySig) cs f
      | .sigAbort => w

private theorem nat_beq_false_of_ne {a b : Nat} (h : a ≠ b) : Nat.beq a b = false := by
  cases hb : Nat.beq a b with
  | false => rfl
  | true => exact False.elim (h (Nat.eq_of_beq_eq_true hb))

private theorem option_match_id {α : Type} (o : Option α) :
    (match o with | none => none | some x => some x) = o := by
  cases o <;> rfl

/-- Exact stack-result helper for `compileSSI`: compiling an `SSITree` into concrete
    `MiniOp` bytecode yields either `none` (abort, when `evalSSI = false`) or
    `some ⟨(if evalSSI then 1 else 0) :: stk, cs'⟩`. -/
private theorem compileSSI_evalOps_exact
    (env : MiniEnv) (ctx : TxCtx) (w : Nat → Nat)
    (tree : SSITree) (stk : List Nat) (cs : Nat) :
    (match evalOps env ctx w (compileSSI tree) ⟨stk, cs⟩ with
     | some ⟨top :: _, _⟩ => !(Nat.beq top 0)
     | _ => false) = evalSSI (env.checkSig ctx) w cs tree := by
  induction tree generalizing stk cs with
  | halt b =>
      cases b <;> rfl
  | codeSep next ih =>
      dsimp only [compileSSI, evalOps, evalOp, evalSSI]
      exact ih stk (cs + 1)
  | checkSlot slot pk ht t f ihT ihF =>
      dsimp only [compileSSI, evalOps, evalOp, evalSSI]
      cases env.checkSig ctx cs ht pk (w slot) with
      | sigAbort => rfl
      | sigTrue =>
          dsimp only [evalOps, evalOp]
          have hStep := ihT stk cs
          cases hRes : evalOps env ctx w (compileSSI t) ⟨stk, cs⟩ with
          | none =>
              rw [hRes] at hStep
              exact hStep
          | some st' =>
              rw [hRes] at hStep
              exact hStep
      | sigFalse =>
          dsimp only [evalOps, evalOp]
          have hStep := ihF stk cs
          cases hRes : evalOps env ctx w (compileSSI f) ⟨stk, cs⟩ with
          | none =>
              rw [hRes] at hStep
              exact hStep
          | some st' =>
              rw [hRes] at hStep
              exact hStep

/-- Theorem 5a (Verified Concrete Compiler Soundness for `SSITree` -> `MiniOp`):
    For EVERY `SSITree`, witness `w`, and transaction context `ctx`, executing the
    compiled concrete stack-machine bytecode `compileSSI tree` agrees EXACTLY with
    `evalSSI (env.checkSig ctx) w 0 tree` (preserving 3-valued aborts and `OP_CODESEPARATOR`). -/
theorem compileSSI_sound
    (env : MiniEnv) (ctx : TxCtx) (w : Nat → Nat) (tree : SSITree) :
    scriptSucceeds env (compileSSI tree) w ctx = evalSSI (env.checkSig ctx) w 0 tree :=
  compileSSI_evalOps_exact env ctx w tree [] 0

/-- Updating slots outside `tree` leaves `evalSSI` invariant. -/
private theorem evalSSI_congr_outside
    (checkSig : Nat → Nat → Nat → Nat → SigCheckOutcome)
    (w₁ w₂ : Nat → Nat) (cs : Nat) (tree : SSITree)
    (hAgree : ∀ s, slotInTree s tree → w₁ s = w₂ s) :
    evalSSI checkSig w₁ cs tree = evalSSI checkSig w₂ cs tree := by
  induction tree generalizing cs with
  | halt b => rfl
  | codeSep next ih =>
      dsimp only [evalSSI]
      exact ih (cs + 1) hAgree
  | checkSlot slot pk ht t f ihT ihF =>
      dsimp only [evalSSI]
      have hSlot : w₁ slot = w₂ slot := hAgree slot (Or.inl rfl)
      rw [hSlot]
      cases checkSig cs ht pk (w₂ slot) with
      | sigTrue =>
          exact ihT cs (fun s hs => hAgree s (Or.inr (Or.inl hs)))
      | sigFalse =>
          exact ihF cs (fun s hs => hAgree s (Or.inr (Or.inr hs)))
      | sigAbort => rfl

/-- `retargetWitness` only modifies slots that appear inside `tree`. -/
private theorem retargetWitness_preserves_outside
    (checkGood : Nat → Nat → Nat → Nat → SigCheckOutcome)
    (signBad : Nat → Nat → Nat → Nat) (emptySig : Nat)
    (w : Nat → Nat) (cs : Nat) (tree : SSITree) (s : Nat)
    (hOut : ¬ slotInTree s tree) :
    retargetWitness checkGood signBad emptySig w cs tree s = w s := by
  induction tree generalizing w cs with
  | halt b => rfl
  | codeSep next ih =>
      dsimp only [retargetWitness]
      exact ih w (cs + 1) hOut
  | checkSlot slot pk ht t f ihT ihF =>
      have hNe : s ≠ slot := fun h => hOut (Or.inl h.symm)
      have hNotT : ¬ slotInTree s t := fun h => hOut (Or.inr (Or.inl h))
      have hNotF : ¬ slotInTree s f := fun h => hOut (Or.inr (Or.inr h))
      have hBeqFalse : Nat.beq s slot = false := nat_beq_false_of_ne hNe
      dsimp only [retargetWitness]
      cases checkGood cs ht pk (w slot) with
      | sigTrue =>
          dsimp only
          rw [ihT (updateSlot w slot (signBad cs ht pk)) cs hNotT]
          dsimp only [updateSlot]
          rw [hBeqFalse]
      | sigFalse =>
          dsimp only
          rw [ihF (updateSlot w slot emptySig) cs hNotF]
          dsimp only [updateSlot]
          rw [hBeqFalse]
      | sigAbort => rfl

/-- Theorem 5b (Concrete Witness-Slot Realizability under Signature-Slot Isolation):
    Closes WP2 Gap B with explicit, checkable hypotheses. -/
theorem ssiWitnessRealizability
    (checkGood checkBad : Nat → Nat → Nat → Nat → SigCheckOutcome)
    (signBad : Nat → Nat → Nat → Nat) (emptySig : Nat)
    (hSignValid : ∀ cs ht pk, checkBad cs ht pk (signBad cs ht pk) = .sigTrue)
    (hEmptyFalse : ∀ cs ht pk, checkBad cs ht pk emptySig = .sigFalse)
    (tree : SSITree) (hDist : DistinctSlots tree)
    (w : Nat → Nat) (cs : Nat)
    (hGoodAccept : evalSSI checkGood w cs tree = true) :
    evalSSI checkBad (retargetWitness checkGood signBad emptySig w cs tree) cs tree = true := by
  induction tree generalizing w cs with
  | halt b =>
      exact hGoodAccept
  | codeSep next ih =>
      dsimp only [retargetWitness, evalSSI]
      exact ih hDist w (cs + 1) hGoodAccept
  | checkSlot slot pk ht t f ihT ihF =>
      rcases hDist with ⟨hNotInT, hNotInF, _, hDistT, hDistF⟩
      dsimp only [evalSSI] at hGoodAccept
      dsimp only [retargetWitness, evalSSI]
      cases hCur : checkGood cs ht pk (w slot) with
      | sigAbort =>
          rw [hCur] at hGoodAccept
          exact Bool.noConfusion hGoodAccept
      | sigTrue =>
          rw [hCur] at hGoodAccept
          dsimp only
          let w1 := updateSlot w slot (signBad cs ht pk)
          have hSlotKept :
              retargetWitness checkGood signBad emptySig w1 cs t slot = w1 slot :=
            retargetWitness_preserves_outside checkGood signBad emptySig w1 cs t slot hNotInT
          have hW1Slot : w1 slot = signBad cs ht pk := by
            dsimp only [w1, updateSlot]
            rw [Nat.beq_refl slot]
          change
            (match checkBad cs ht pk (retargetWitness checkGood signBad emptySig w1 cs t slot) with
             | .sigTrue  => evalSSI checkBad (retargetWitness checkGood signBad emptySig w1 cs t) cs t
             | .sigFalse => evalSSI checkBad (retargetWitness checkGood signBad emptySig w1 cs t) cs f
             | .sigAbort => false) = true
          rw [hSlotKept, hW1Slot, hSignValid cs ht pk]
          have hGoodT : evalSSI checkGood w1 cs t = true := by
            have hEq := evalSSI_congr_outside checkGood w1 w cs t (by
              intro s hs
              have hNe : s ≠ slot := fun h => hNotInT (h ▸ hs)
              dsimp only [w1, updateSlot]
              rw [nat_beq_false_of_ne hNe])
            rw [hEq]
            exact hGoodAccept
          exact ihT hDistT w1 cs hGoodT
      | sigFalse =>
          rw [hCur] at hGoodAccept
          dsimp only
          let w1 := updateSlot w slot emptySig
          have hSlotKept :
              retargetWitness checkGood signBad emptySig w1 cs f slot = w1 slot :=
            retargetWitness_preserves_outside checkGood signBad emptySig w1 cs f slot hNotInF
          have hW1Slot : w1 slot = emptySig := by
            dsimp only [w1, updateSlot]
            rw [Nat.beq_refl slot]
          change
            (match checkBad cs ht pk (retargetWitness checkGood signBad emptySig w1 cs f slot) with
             | .sigTrue  => evalSSI checkBad (retargetWitness checkGood signBad emptySig w1 cs f) cs t
             | .sigFalse => evalSSI checkBad (retargetWitness checkGood signBad emptySig w1 cs f) cs f
             | .sigAbort => false) = true
          rw [hSlotKept, hW1Slot, hEmptyFalse cs ht pk]
          have hGoodF : evalSSI checkGood w1 cs f = true := by
            have hEq := evalSSI_congr_outside checkGood w1 w cs f (by
              intro s hs
              have hNe : s ≠ slot := fun h => hNotInF (h ▸ hs)
              dsimp only [w1, updateSlot]
              rw [nat_beq_false_of_ne hNe])
            rw [hEq]
            exact hGoodAccept
          exact ihF hDistF w1 cs hGoodF

/-- Theorem 5c (End-to-End Concrete MiniScript SSI Retargeting Theorem):
    Composes `compileSSI_sound` and `ssiWitnessRealizability` with transaction-wide
    validity (`ctxBad.txWideValid = true`):
    For ANY `SSITree` satisfying `DistinctSlots`, on the EXACT SAME compiled concrete
    bytecode `prog := compileSSI tree`, an accepted honest spend `(w, ctxGood)` yields
    a SINGLE CONCRETE WITNESS `w'` accepted by `txAccepts env prog w' ctxBad`. -/
theorem concreteEndToEndSSIRealizability
    (env : MiniEnv) (ctxGood ctxBad : TxCtx)
    (signBad : Nat → Nat → Nat → Nat) (emptySig : Nat)
    (hSignValid : ∀ cs ht pk, env.checkSig ctxBad cs ht pk (signBad cs ht pk) = .sigTrue)
    (hEmptyFalse : ∀ cs ht pk, env.checkSig ctxBad cs ht pk emptySig = .sigFalse)
    (tree : SSITree) (hDist : DistinctSlots tree) (w : Nat → Nat)
    (hGoodTx : txAccepts env (compileSSI tree) w ctxGood = true)
    (hBadTxWide : ctxBad.txWideValid = true) :
    txAccepts env (compileSSI tree)
      (retargetWitness (env.checkSig ctxGood) signBad emptySig w 0 tree) ctxBad = true := by
  dsimp only [txAccepts] at hGoodTx ⊢
  rw [hBadTxWide]
  have hGoodScript : scriptSucceeds env (compileSSI tree) w ctxGood = true := by
    cases hW : ctxGood.txWideValid with
    | false =>
        rw [hW] at hGoodTx
        exact Bool.noConfusion hGoodTx
    | true =>
        rw [hW] at hGoodTx
        exact hGoodTx
  rw [compileSSI_sound env ctxGood w tree] at hGoodScript
  rw [compileSSI_sound env ctxBad _ tree]
  exact ssiWitnessRealizability (env.checkSig ctxGood) (env.checkSig ctxBad)
    signBad emptySig hSignValid hEmptyFalse tree hDist w 0 hGoodScript

-- ============================================================================
-- 3. WP3 Repaired Specification: Provenance, Public Constructibility,
--    Computational Binding, Computational Unforgeability, Multi-Input Value,
--    and Unbounded Dynamic Selection vs. Finite Menu
-- ============================================================================

/-- Multi-input, multi-output transaction representation (repairing JB-KLVM-01's
    single-input-only `SpendTx`). -/
structure MultiTx (Outpoint Meta TxOut : Type) where
  inputs   : List (Outpoint × Nat)
  meta     : Meta
  outputs  : List TxOut

def sumInputValues {O : Type} : List (O × Nat) → Nat
  | [] => 0
  | (_, v) :: xs => v + sumInputValues xs

def sumOutputValues {Out : Type} (valOf : Out → Nat) : List Out → Nat
  | [] => 0
  | o :: xs => valOf o + sumOutputValues valOf xs

/-- Theorem 6 (Repaired Computational Proof-to-Commitment Soundness with Provenance):
    Fixes BOTH Erratum 2 (explicit proof-to-commitment linkage) AND Erratum 6
    (proof provenance + computational collision resistance instead of impossible
    literal global injectivity of a 256-bit hash). -/
theorem computationalBindingWithProvenance
    {State Proof Out Witness Digest : Type}
    (authRel : State → Proof → Out → Prop)
    (proofValid : State → Proof → Out → Prop)
    (extractProof : Witness → Proof)
    (claimedOut : Witness → Out)
    (commit : Out → Digest)
    (actualCommit : Out → Digest)
    (AdvCanProduce : State → Out → Witness → Prop)
    (hProofSound : ∀ s π o, proofValid s π o → authRel s π o)
    (hNoAdvCollision :
      ∀ s o w, AdvCanProduce s o w →
        commit (claimedOut w) = actualCommit o → claimedOut w = o)
    (s : State) (actualOut : Out) (w : Witness)
    (hProd : AdvCanProduce s actualOut w)
    (hCheckProof : proofValid s (extractProof w) (claimedOut w))
    (hCheckBind : commit (claimedOut w) = actualCommit actualOut) :
    authRel s (extractProof w) actualOut := by
  have hEq : claimedOut w = actualOut := hNoAdvCollision s actualOut w hProd hCheckBind
  rw [hEq] at hCheckProof
  exact hProofSound s (extractProof w) actualOut hCheckProof

/-- Theorem 7 (Computational Unforgeability Breaks Public Constructive Completeness):
    Fixes Erratum 4: even when a valid signature mathematically EXISTS
    (`∃ sig, verify pk d sig = true`), if no public prover in `PubProverCanFind`
    can produce one, public constructive completeness fails. -/
theorem computationalUnforgeabilityBreaksPublicCompleteness
    {PubKey Digest Sig : Type}
    (verify : PubKey → Digest → Sig → Bool)
    (PubProverCanFind : PubKey → Digest → Sig → Prop)
    (pk : PubKey) (d : Digest)
    (hExistsMath : ∃ sig, verify pk d sig = true)
    (hCompUnforge : ∀ sig, PubProverCanFind pk d sig → verify pk d sig = false) :
    (∃ sig, verify pk d sig = true) ∧
    ¬ (∃ sig, PubProverCanFind pk d sig ∧ verify pk d sig = true) := by
  refine ⟨hExistsMath, ?_⟩
  intro ⟨sig, hFind, hOk⟩
  have hFalse := hCompUnforge sig hFind
  rw [hOk] at hFalse
  exact Bool.noConfusion hFalse

/-- Helper: maximum element of a `List Nat` using pure `Nat.max`. -/
def listMax : List Nat → Nat
  | [] => 0
  | x :: xs => Nat.max x (listMax xs)

private theorem le_listMax_of_mem (xs : List Nat) (y : Nat) (h : y ∈ xs) :
    y ≤ listMax xs := by
  induction xs with
  | nil => cases h
  | cons x rest ih =>
      dsimp only [listMax]
      cases h with
      | head => exact Nat.le_max_left y (listMax rest)
      | tail _ hMem => exact Nat.le_trans (ih hMem) (Nat.le_max_right x (listMax rest))

/-- Theorem 8 (Finite Pre-Committed Menu Cannot Cover Unbounded Post-Funding Selection):
    Fixes Erratum 6: distinguishes a static pre-funded finite menu (e.g., 2-key allowlist
    or pre-signed CET graph) from unbounded post-funding output selection over `Nat`. -/
theorem finiteMenuMissesUnboundedTarget (menu : List Nat) :
    ∃ (target : Nat), ¬ (target ∈ menu) := by
  refine ⟨listMax menu + 1, ?_⟩
  intro hMem
  have hLe : listMax menu + 1 ≤ listMax menu := le_listMax_of_mem menu (listMax menu + 1) hMem
  exact Nat.not_succ_le_self (listMax menu) hLe

/-- Theorem 9 (Multi-Input Value Conservation & Unfenced Appended Output):
    (a) Exact fee conservation over full input/output lists implies non-inflation.
    (b) Pinning only output 0 (`v0`) does NOT prevent appending a positive output
        `vExtra > 0` that increases total output value strictly above `v0`. -/
theorem multiInputValueAccounting {O Out : Type}
    (valOf : Out → Nat) (ins : List (O × Nat)) (outs : List Out) (fee : Nat)
    (hExact : sumOutputValues valOf outs + fee = sumInputValues ins) :
    sumOutputValues valOf outs ≤ sumInputValues ins := by
  rw [← hExact]
  exact Nat.le_add_right (sumOutputValues valOf outs) fee

theorem appendedOutputBreaksSingleRowFence (v0 vExtra : Nat) (hPos : 0 < vExtra) :
    v0 < v0 + vExtra :=
  Nat.lt_add_of_pos_right hPos

-- ============================================================================
-- 4. WP4 Computational Fixed-Point Search vs. Fixed-Point Existence
-- ============================================================================

/-- Theorem 10 (Fixed-Point Existence Is Compatible with Bounded-Query Unreachability):
    Fixes Erratum 3: even when a non-constant digest dependency `f` DOES possess a
    unique mathematical fixed point (`∃ x, f x = x`, which holds with probability
    `1 - (1 - 1/N)^N -> 1 - 1/e` for a random function), any bounded query list `Q`
    that misses `target` cannot find it (`∀ x ∈ Q, f x ≠ x`).
    Separates logical fixed-point existence from computational search cost. -/
theorem fixedPointExistsYetUnreachableByBoundedQueries
    (target : Nat) (Q : List Nat) (hMiss : ¬ (target ∈ Q)) :
    let f : Nat → Nat := fun x => match Nat.beq x target with | true => target | false => x + 1
    (f target ≠ f (target + 1)) ∧
    (∃ x, f x = x) ∧
    (∀ x, x ∈ Q → f x ≠ x) := by
  dsimp only
  refine ⟨?_, ⟨target, ?_⟩, ?_⟩
  · rw [Nat.beq_refl target, nat_beq_false_of_ne (Nat.succ_ne_self target)]
    dsimp only
    intro hEq
    have hStep : target + 1 ≤ target + 2 := Nat.le_succ (target + 1)
    rw [← hEq] at hStep
    exact Nat.not_succ_le_self target hStep
  · rw [Nat.beq_refl target]
  · intro x hx
    have hNe : x ≠ target := fun h => hMiss (h ▸ hx)
    rw [nat_beq_false_of_ne hNe]
    dsimp only
    exact Nat.succ_ne_self x

-- ============================================================================
-- 5. WP4 Conditional Resource Lower-Bound Boundary & Stock-Validity Separation
-- ============================================================================

def bareLegacyMaxOps   : Nat := 201
def bareLegacyMaxBytes : Nat := 10000

/-- A candidate inline Binohash + verifier construction in bare legacy Script. -/
structure BareLegacyCandidate where
  extractorOps   : Nat
  extractorBytes : Nat
  verifierOps    : Nat
  verifierBytes  : Nat

def fitsBareLegacy (c : BareLegacyCandidate) : Prop :=
  c.extractorOps + c.verifierOps ≤ bareLegacyMaxOps ∧
  c.extractorBytes + c.verifierBytes ≤ bareLegacyMaxBytes

/-- Theorem 11 (Conditional Bare-Legacy Inline Verifier Obstruction):
    Fixes Erratum 5: explicitly takes a class lower bound as a premise rather than
    inferring a universal lower bound from a single measured workload. -/
theorem conditionalInlineVerifierObstruction
    (inClass : BareLegacyCandidate → Prop)
    (minExtOps minVerOps : Nat)
    (hExtLower : ∀ c, inClass c → minExtOps ≤ c.extractorOps)
    (hVerLower : ∀ c, inClass c → minVerOps ≤ c.verifierOps)
    (hOverflow : bareLegacyMaxOps < minExtOps + minVerOps) :
    ∀ c, inClass c → ¬ fitsBareLegacy c := by
  intro c hMem ⟨hOpsLe, _⟩
  have hSumLe : minExtOps + minVerOps ≤ c.extractorOps + c.verifierOps :=
    Nat.add_le_add (hExtLower c hMem) (hVerLower c hMem)
  have hLt : bareLegacyMaxOps < c.extractorOps + c.verifierOps :=
    Nat.lt_of_lt_of_le hOverflow hSumLe
  exact Nat.not_lt.mpr hOpsLe hLt

/-- Theorem 12 (Stock-Validity Invariance vs. Upgraded-Node & Chain-Split Separation):
    Fixes Erratum 7: separates stock-node validity invariance under local miner filtering,
    upgraded full-node rejection, and stock-vs-upgraded disagreement without smuggling in
    a universal hashrate threshold definition. -/
theorem stockValidityVsUpgradedEnforcement
    {Tx : Type}
    (stockValid extValid localMinerAccept : Tx → Bool)
    (txTheft : Tx)
    (hStock : stockValid txTheft = true)
    (hExt : extValid txTheft = false)
    (hLocalBlocks : localMinerAccept txTheft = false) :
    (stockValid txTheft = true) ∧
    (extValid txTheft = false) ∧
    (localMinerAccept txTheft ≠ stockValid txTheft) ∧
    (stockValid txTheft ≠ extValid txTheft) := by
  refine ⟨hStock, hExt, ?_, ?_⟩
  · rw [hLocalBlocks, hStock]
    exact Bool.noConfusion
  · rw [hStock, hExt]
    exact Bool.noConfusion

end JBKLVM02

-- ============================================================================
-- Complete Axiom Audit (MUST print zero sorryAx, zero Classical.choice, zero Quot.sound)
-- ============================================================================
#print axioms JBKLVM02.concreteForwardOutputBlindTransfer
#print axioms JBKLVM02.concreteTapscriptAbortNotCatchable
#print axioms JBKLVM02.concreteSharedSlotBreaksRealizability
#print axioms JBKLVM02.concreteByteConstraintBlocksNaiveResign
#print axioms JBKLVM02.compileSSI_sound
#print axioms JBKLVM02.ssiWitnessRealizability
#print axioms JBKLVM02.concreteEndToEndSSIRealizability
#print axioms JBKLVM02.computationalBindingWithProvenance
#print axioms JBKLVM02.computationalUnforgeabilityBreaksPublicCompleteness
#print axioms JBKLVM02.finiteMenuMissesUnboundedTarget
#print axioms JBKLVM02.multiInputValueAccounting
#print axioms JBKLVM02.appendedOutputBreaksSingleRowFence
#print axioms JBKLVM02.fixedPointExistsYetUnreachableByBoundedQueries
#print axioms JBKLVM02.conditionalInlineVerifierObstruction
#print axioms JBKLVM02.stockValidityVsUpgradedEnforcement
