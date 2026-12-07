import ObservationRisk

namespace JBKLVM11
open JBKLVM10

-- Overlap of two finite integer mass measures on a common catalog.
-- Distinct labels are needed for interpreting the row sum as exact TV.
def overlap {X : Type} : List (MassRow X) → Nat
  | [] => 0
  | r::rest => min r.good r.bad + overlap rest

theorem overlapPlusGap {X : Type} (rs : List (MassRow X)) :
    overlap rs + positiveGap rs = goodMass (fun _ => true) rs := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    simp only [overlap,positiveGap,goodMass,if_true]
    have h : min r.good r.bad + (r.good-r.bad) = r.good := by
      omega
    omega

theorem overlapAppend {X : Type} (a b : List (MassRow X)) :
    overlap (a++b) = overlap a + overlap b := by
  induction a with
  | nil => simp [overlap]
  | cons r rest ih =>
    simp only [List.cons_append,overlap,ih,Nat.add_assoc]

-- Multiplication of prefix masses by conditional kernel numerators.
theorem minProductBound (a b c d : Nat) :
    min a b * min c d ≤ min (a*c) (b*d) := by
  have hl : min a b * min c d ≤ a*c :=
    Nat.le_trans (Nat.mul_le_mul_left _ (Nat.min_le_left c d))
      (Nat.mul_le_mul_right _ (Nat.min_le_left a b))
  have hr : min a b * min c d ≤ b*d :=
    Nat.le_trans (Nat.mul_le_mul_left _ (Nat.min_le_right c d))
      (Nat.mul_le_mul_right _ (Nat.min_le_right a b))
  omega

def scaleRows {P X : Type} (p : P) (a b : Nat) :
    List (MassRow X) → List (MassRow (P × X))
  | [] => []
  | r::rest => ⟨(p,r.label), a*r.good, b*r.bad⟩ :: scaleRows p a b rest

theorem scaleOverlap {P X : Type} (p : P) (a b : Nat)
    (rs : List (MassRow X)) :
    min a b * overlap rs ≤ overlap (scaleRows p a b rs) := by
  induction rs with
  | nil => simp [overlap,scaleRows]
  | cons r rest ih =>
    simp only [overlap,scaleRows,Nat.mul_add]
    exact Nat.add_le_add (minProductBound a b r.good r.bad) ih

-- A complete public prefix label and its two conditional transition
-- laws. Kernels are allowed to depend on the whole prefix.
structure Expansion (P X : Type) where
  parent : MassRow P
  next : List (MassRow X)

def parents {P X : Type} : List (Expansion P X) → List (MassRow P)
  | [] => []
  | e::rest => e.parent :: parents rest

def children {P X : Type} : List (Expansion P X) → List (MassRow (P × X))
  | [] => []
  | e::rest => scaleRows e.parent.label e.parent.good e.parent.bad e.next ++ children rest

-- This bound holds without independence or normalized masses. To use
-- it probabilistically, both conditional laws must have common total
-- mass D; a retained overlap r corresponds to 1-delta = r/D.
theorem expansionOverlap {P X : Type} (es : List (Expansion P X))
    (r : Nat) (localBound : ∀ e, e ∈ es → r ≤ overlap e.next) :
    overlap (parents es) * r ≤ overlap (children es) := by
  induction es with
  | nil => simp [parents,children,overlap]
  | cons e rest ih =>
    have h := localBound e (List.mem_cons.mpr (Or.inl rfl))
    have ht := ih (fun x hx => localBound x (List.mem_cons.mpr (Or.inr hx)))
    have he : min e.parent.good e.parent.bad * r ≤
        overlap (scaleRows e.parent.label e.parent.good e.parent.bad e.next) :=
      Nat.le_trans (Nat.mul_le_mul_left _ h) (scaleOverlap _ _ _ _)
    simp only [parents,children,overlap,overlapAppend,Nat.add_mul]
    exact Nat.add_le_add he ht

-- The context-weighted bound keeps the actual per-prefix overlap,
-- rather than replacing every local transition law with a worst case.
def weightedOverlap {P X : Type} : List (Expansion P X) → Nat
  | [] => 0
  | e::rest => min e.parent.good e.parent.bad * overlap e.next +
      weightedOverlap rest

theorem expansionWeightedOverlap {P X : Type} (es : List (Expansion P X)) :
    weightedOverlap es ≤ overlap (children es) := by
  induction es with
  | nil => exact Nat.zero_le 0
  | cons e rest ih =>
    simp only [weightedOverlap,children,overlapAppend]
    exact Nat.add_le_add (scaleOverlap _ _ _ _) ih

-- Connect the overlap theorem to the actual previous test-gap lemma.
theorem overlapBoundsTest {X : Type} (rs : List (MassRow X))
    (test : X → Bool) (budget : Nat)
    (h : goodMass (fun _ => true) rs ≤ overlap rs + budget) :
    goodMass test rs ≤ badMass test rs + budget := by
  have hb := (boundedTestGap test rs).1
  have ho := overlapPlusGap rs
  omega

-- Iterating a common overlap numerator multiplies the lower bound.
-- The supplied sequence may arise from history-dependent expansions.
theorem iteratedOverlap (r : Nat) (mass : Nat → Nat)
    (step : ∀ i, mass i * r ≤ mass (i+1)) (n : Nat) :
    mass 0 * r^n ≤ mass n := by
  induction n with
  | zero => simp
  | succ n ih =>
    calc
      mass 0 * r^(n+1) = (mass 0 * r^n) * r := by
        rw [Nat.pow_succ,Nat.mul_assoc]
      _ ≤ mass n * r := Nat.mul_le_mul_right _ ih
      _ ≤ mass (n+1) := step n

-- Two approximate simulations through the same ideal experiment.
-- Here probabilities have a common denominator; the inequality is
-- stated on their integer acceptance numerators.
theorem commonSimulatorGap (g b ideal epsG epsB : Nat)
    (hg : g ≤ ideal + epsG) (hb : ideal ≤ b + epsB) :
    g ≤ b + epsG + epsB := by omega

end JBKLVM11

#print axioms JBKLVM11.overlapPlusGap
#print axioms JBKLVM11.overlapAppend
#print axioms JBKLVM11.minProductBound
#print axioms JBKLVM11.scaleOverlap
#print axioms JBKLVM11.expansionOverlap
#print axioms JBKLVM11.expansionWeightedOverlap
#print axioms JBKLVM11.overlapBoundsTest
#print axioms JBKLVM11.iteratedOverlap
#print axioms JBKLVM11.commonSimulatorGap
