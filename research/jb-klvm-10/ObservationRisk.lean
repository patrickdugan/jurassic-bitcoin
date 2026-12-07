import Lean

namespace JBKLVM10

-- Integer mass measures on a common finite observation catalog.
-- Probabilities are obtained by dividing by the common total mass.
structure MassRow (X : Type) where
  label : X
  good : Nat
  bad : Nat

def goodMass {X : Type} (test : X → Bool) : List (MassRow X) → Nat
  | [] => 0
  | r::rest => (if test r.label then r.good else 0) + goodMass test rest

def badMass {X : Type} (test : X → Bool) : List (MassRow X) → Nat
  | [] => 0
  | r::rest => (if test r.label then r.bad else 0) + badMass test rest

def positiveGap {X : Type} : List (MassRow X) → Nat
  | [] => 0
  | r::rest => (r.good-r.bad) + positiveGap rest

def negativeGap {X : Type} : List (MassRow X) → Nat
  | [] => 0
  | r::rest => (r.bad-r.good) + negativeGap rest

theorem boundedTestGap {X : Type} (test : X → Bool) (rs : List (MassRow X)) :
    goodMass test rs ≤ badMass test rs + positiveGap rs ∧
    badMass test rs ≤ goodMass test rs + negativeGap rs := by
  induction rs with
  | nil => simp [goodMass,badMass,positiveGap,negativeGap]
  | cons r rest ih =>
    have h := ih.1
    have h' := ih.2
    cases ht : test r.label <;>
      simp only [goodMass,badMass,positiveGap,negativeGap,ht,Bool.false_eq_true,if_true,if_false] <;>
      constructor <;> omega

theorem massBalance {X : Type} (rs : List (MassRow X)) :
    goodMass (fun _ => true) rs + negativeGap rs =
      badMass (fun _ => true) rs + positiveGap rs := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    simp only [goodMass,badMass,positiveGap,negativeGap,if_true]
    omega

theorem equalMassGaps {X : Type} (rs : List (MassRow X))
    (equal : goodMass (fun _ => true) rs = badMass (fun _ => true) rs) :
    positiveGap rs = negativeGap rs := by
  have h := massBalance rs
  omega

-- On a catalog with distinct labels the maximizing test exists. The
-- test is explicit here; no choice axiom or efficiency claim is needed.
theorem maximizingTestAttainsGap {X : Type} (test : X → Bool)
    (rs : List (MassRow X))
    (ht : ∀ r, r ∈ rs → (test r.label = true ↔ r.bad < r.good)) :
    goodMass test rs = badMass test rs + positiveGap rs := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    have hr := ht r (by simp)
    have hrst := ih (fun x hx => ht x (List.mem_cons.mpr (Or.inr hx)))
    cases hb : test r.label with
    | false =>
      have h : ¬ r.bad < r.good := by
        intro hn
        have e := hr.mpr hn
        rw [hb] at e
        exact Bool.noConfusion e
      simp only [goodMass,badMass,positiveGap,hb,Bool.false_eq_true,if_false]
      omega
    | true =>
      have h : r.bad < r.good := hr.mp hb
      simp only [goodMass,badMass,positiveGap,hb,if_true]
      omega

-- The statistical gap upper bound is also valid for any test class
-- restricted to deterministic functions of an explicitly supplied view.
theorem viewTestGap {X V : Type} (view : X → V) (test : V → Bool)
    (rs : List (MassRow X)) :
    goodMass (fun x => test (view x)) rs ≤
      badMass (fun x => test (view x)) rs + positiveGap rs :=
  (boundedTestGap (fun x => test (view x)) rs).1

-- Coupling lemma: mass on the diagonal cannot change a test verdict.
structure CoupledRow (X : Type) where
  left : X
  right : X
  weight : Nat

def leftMass {X : Type} (test : X → Bool) : List (CoupledRow X) → Nat
  | [] => 0
  | r::rest => (if test r.left then r.weight else 0) + leftMass test rest

def rightMass {X : Type} (test : X → Bool) : List (CoupledRow X) → Nat
  | [] => 0
  | r::rest => (if test r.right then r.weight else 0) + rightMass test rest

def mismatchMass {X : Type} [DecidableEq X] : List (CoupledRow X) → Nat
  | [] => 0
  | r::rest => (if r.left = r.right then 0 else r.weight) + mismatchMass rest

theorem couplingTestGap {X : Type} [DecidableEq X]
    (test : X → Bool) (rs : List (CoupledRow X)) :
    leftMass test rs ≤ rightMass test rs + mismatchMass rs ∧
    rightMass test rs ≤ leftMass test rs + mismatchMass rs := by
  induction rs with
  | nil => simp [leftMass,rightMass,mismatchMass]
  | cons r rest ih =>
    have h := ih.1
    have h' := ih.2
    by_cases eq : r.left = r.right
    · cases ht : test r.right <;>
        simp only [leftMass,rightMass,mismatchMass,eq,ht,Bool.false_eq_true,if_true,if_false] <;>
        constructor <;> omega
    · cases hl : test r.left <;> cases hr : test r.right <;>
        simp only [leftMass,rightMass,mismatchMass,eq,hl,hr,Bool.false_eq_true,if_true,if_false] <;>
        constructor <;> omega

-- Conditional survival: on every surviving history, or equivalently
-- after aggregation if the corresponding conditional mass inequality
-- is known, the retained fraction is at least a/b. No independence.
theorem survivalProduct (a b : Nat) (surviving : Nat → Nat)
    (h : ∀ i, a * surviving i ≤ b * surviving (i+1)) (n : Nat) :
    a^n * surviving 0 ≤ b^n * surviving n := by
  induction n with
  | zero => simp
  | succ n ih =>
    calc
      a^(n+1) * surviving 0 = a * (a^n * surviving 0) := by
        rw [Nat.pow_succ]
        ac_rfl
      _ ≤ a * (b^n * surviving n) := Nat.mul_le_mul_left a ih
      _ = b^n * (a * surviving n) := by ac_rfl
      _ ≤ b^n * (b * surviving (n+1)) := Nat.mul_le_mul_left _ (h n)
      _ = b^(n+1) * surviving (n+1) := by
        rw [Nat.pow_succ]
        ac_rfl

-- A finite horizon and an aggregate per-stage bound give an additive
-- bound on cumulative first-event mass. The increments can be dependent.
theorem cumulativeFirstEvent (bound : Nat) (hit : Nat → Nat)
    (initial : hit 0 = 0)
    (increment : ∀ i, hit (i+1) ≤ hit i + bound) (n : Nat) :
    hit n ≤ n * bound := by
  induction n with
  | zero => simp [initial]
  | succ n ih =>
    have h := increment n
    rw [Nat.succ_mul]
    omega

end JBKLVM10

#print axioms JBKLVM10.boundedTestGap
#print axioms JBKLVM10.massBalance
#print axioms JBKLVM10.equalMassGaps
#print axioms JBKLVM10.maximizingTestAttainsGap
#print axioms JBKLVM10.viewTestGap
#print axioms JBKLVM10.couplingTestGap
#print axioms JBKLVM10.survivalProduct
#print axioms JBKLVM10.cumulativeFirstEvent
