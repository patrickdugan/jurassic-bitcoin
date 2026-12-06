import Lean

namespace JBKLVM03

-- Shared transcript factorization. All types are abstract; no actual
-- cryptographic or transaction predicate is implemented in this file.
def Accepted {P O Z : Type} (V : P → Z → Prop) (B : O → Z → Prop)
    (p : P) (o : O) : Prop :=
  ∃ z, V p z ∧ B o z

theorem rectangleCrossing {P O Z : Type}
    (V : P → Z → Prop) (B : O → Z → Prop)
    (p p' : P) (o o' : O) (z : Z)
    (hp : V p z) (hp' : V p' z) (ho : B o z) (ho' : B o' z) :
    Accepted V B p o' ∧ Accepted V B p' o :=
  ⟨⟨z,hp,ho'⟩,⟨z,hp',ho⟩⟩

-- Chosen complete transcripts for a fooling set must all be distinct.
-- Providing the witness map avoids any use of a choice axiom.
theorem foolingSetDistinctTranscripts {I P O Z : Type}
    (R : P → O → Prop) (V : P → Z → Prop) (B : O → Z → Prop)
    (proof : I → P) (output : I → O) (tag : I → Z)
    (sound : ∀ p o, Accepted V B p o → R p o)
    (completeLeft : ∀ i, V (proof i) (tag i))
    (completeRight : ∀ i, B (output i) (tag i))
    (fooling : ∀ i j, i ≠ j →
      ¬ R (proof i) (output j) ∨ ¬ R (proof j) (output i))
    (i j : I) (hne : i ≠ j) : tag i ≠ tag j := by
  intro eq
  have hj : B (output j) (tag i) := by
    rw [eq]
    exact completeRight j
  have hi : B (output i) (tag j) := by
    rw [← eq]
    exact completeRight i
  have a : R (proof i) (output j) :=
    sound _ _ ⟨tag i,completeLeft i,hj⟩
  have b : R (proof j) (output i) :=
    sound _ _ ⟨tag j,completeLeft j,hi⟩
  cases fooling i j hne with
  | inl h => exact h a
  | inr h => exact h b

-- Exact diagonal is a special case. Cardinality follows for finite I,Z
-- by the ordinary finite-set injection inequality.
theorem diagonalTranscriptInjective {I Z : Type}
    (V B : I → Z → Prop) (tag : I → Z)
    (sound : ∀ i j, Accepted V B i j → i = j)
    (completeV : ∀ i, V i (tag i))
    (completeB : ∀ i, B i (tag i))
    (i j : I) (eq : tag i = tag j) : i = j := by
  apply sound i j
  refine ⟨tag i, completeV i, ?_⟩
  rw [eq]
  exact completeB j

theorem diagonalTight {I : Type} (i j : I) :
    Accepted (fun a z : I => a = z) (fun b z : I => b = z) i j ↔ i = j := by
  constructor
  · intro ⟨z,hi,hj⟩
    exact hi.trans hj.symm
  · intro eq
    exact ⟨i,rfl,eq.symm⟩

-- A fixed transcript can be represented by local consistency predicates,
-- whose conjunction splits into left-side and right-side checks.
-- A real protocol must independently show it has this representation.
inductive LocalCheck (P O : Type) where
  | left (test : P → Prop)
  | right (test : O → Prop)

def allChecks {P O : Type} (p : P) (o : O) : List (LocalCheck P O) → Prop
  | [] => True
  | .left f :: rest => f p ∧ allChecks p o rest
  | .right g :: rest => g o ∧ allChecks p o rest

def leftChecks {P O : Type} (p : P) : List (LocalCheck P O) → Prop
  | [] => True
  | .left f :: rest => f p ∧ leftChecks p rest
  | .right _ :: rest => leftChecks p rest

def rightChecks {P O : Type} (o : O) : List (LocalCheck P O) → Prop
  | [] => True
  | .left _ :: rest => rightChecks o rest
  | .right g :: rest => g o ∧ rightChecks o rest

theorem localTraceFactorization {P O : Type} (p : P) (o : O)
    (trace : List (LocalCheck P O)) :
    allChecks p o trace ↔ leftChecks p trace ∧ rightChecks o trace := by
  induction trace with
  | nil => simp [allChecks,leftChecks,rightChecks]
  | cons check rest ih =>
    cases check with
    | left f =>
      simp only [allChecks,leftChecks,rightChecks,ih]
      constructor
      · intro ⟨hf,hl,hr⟩
        exact ⟨⟨hf,hl⟩,hr⟩
      · intro ⟨⟨hf,hl⟩,hr⟩
        exact ⟨hf,hl,hr⟩
    | right g =>
      simp only [allChecks,leftChecks,rightChecks,ih]
      constructor
      · intro ⟨hg,hl,hr⟩
        exact ⟨hl,hg,hr⟩
      · intro ⟨hl,hg,hr⟩
        exact ⟨hg,hl,hr⟩

-- Pairwise compatibility of all valid cells assigned the same color is
-- the independent-set property of the conflict graph.
def ColorLeft {P O Z : Type} (R : P → O → Prop) (color : P → O → Z)
    (p : P) (z : Z) : Prop :=
  ∃ o, R p o ∧ color p o = z

def ColorRight {P O Z : Type} (R : P → O → Prop) (color : P → O → Z)
    (o : O) (z : Z) : Prop :=
  ∃ p, R p o ∧ color p o = z

theorem coloringGivesExactFactorization {P O Z : Type}
    (R : P → O → Prop) (color : P → O → Z)
    (compatible : ∀ p p' o o', R p o → R p' o' →
      color p o = color p' o' → R p o')
    (p : P) (o : O) :
    R p o ↔ Accepted (ColorLeft R color) (ColorRight R color) p o := by
  constructor
  · intro h
    exact ⟨color p o,⟨o,h,rfl⟩,⟨p,h,rfl⟩⟩
  · intro ⟨z,⟨o',ha,heqa⟩,⟨p',hb,heqb⟩⟩
    exact compatible p p' o' o ha hb (heqa.trans heqb.symm)

-- Conversely, selecting an accepting rectangle for every valid cell
-- yields a compatible color assignment.
theorem chosenRectanglesGiveCompatibleColoring {P O Z : Type}
    (R : P → O → Prop) (V : P → Z → Prop) (B : O → Z → Prop)
    (color : P → O → Z)
    (sound : ∀ p o, Accepted V B p o → R p o)
    (choose : ∀ p o, R p o → V p (color p o) ∧ B o (color p o))
    (p p' : P) (o o' : O) (ha : R p o) (hb : R p' o')
    (eq : color p o = color p' o') : R p o' := by
  apply sound p o'
  refine ⟨color p o,(choose p o ha).1,?_⟩
  rw [eq]
  exact (choose p' o' hb).2

-- The balancing step preserves total population and decreases sum of
-- squared bucket sizes; this proves the exchange argument used in the
-- exact approximate-completeness bound. a < b means group sizes
-- a and b+1 differ by at least two.
theorem balanceStep (a b : Nat) (h : a < b) :
    (a+1)*(a+1) + b*b < a*a + (b+1)*(b+1) := by
  simp only [Nat.add_mul,Nat.mul_add,Nat.one_mul,Nat.mul_one]
  omega

end JBKLVM03

#print axioms JBKLVM03.rectangleCrossing
#print axioms JBKLVM03.foolingSetDistinctTranscripts
#print axioms JBKLVM03.diagonalTranscriptInjective
#print axioms JBKLVM03.diagonalTight
#print axioms JBKLVM03.localTraceFactorization
#print axioms JBKLVM03.coloringGivesExactFactorization
#print axioms JBKLVM03.chosenRectanglesGiveCompatibleColoring
#print axioms JBKLVM03.balanceStep
