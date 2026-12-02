import Std

namespace Binding

-- Each list position is an equiprobable outcome. Duplicates carry multiplicity.
def count (p : α → Bool) (xs : List α) : Nat := (xs.filter p).length

theorem event_subset (xs : List α) (p q : α → Bool)
    (h : ∀ x, p x = true → q x = true) : count p xs ≤ count q xs := by
  induction xs with
  | nil => simp [count]
  | cons x xs ih =>
    cases hp : p x <;> cases hq : q x <;> simp_all [count, List.filter] <;> omega

theorem disclosure (xs : List α) (old extra : α → Bool) :
    count old xs ≤ count (fun x => old x || extra x) xs :=
  event_subset xs _ _ (by intro x hx; simp [hx])

theorem hybrid (xs : List α) (a b : α → Bool) :
    count (fun x => a x && b x) xs ≤ min (count a xs) (count b xs) := by
  apply Nat.le_min.mpr
  constructor <;> apply event_subset <;> simp_all

-- Number of elementary draws, summed over all length-n transcripts until first hit.
-- a labels succeed and f fail on each draw. Divide by (a+f)^n for bounded mean.
def work (a f : Nat) : Nat → Nat
  | 0 => 0
  | n+1 => (a+f)^(n+1) + f * work a f n

theorem finite_wait (a f n : Nat) :
    a * work a f n + (a+f) * f^n = (a+f)^(n+1) := by
  induction n with
  | zero => simp [work]
  | succ n ih =>
    calc
      _ = a * (a+f)^(n+1) + f * (a * work a f n + (a+f) * f^n) := by
        simp only [work, Nat.mul_add, Nat.pow_succ]
        ac_rfl
      _ = (a+f)^(n+1+1) := by rw [ih, Nat.pow_succ (a+f) (n+1), Nat.mul_add]; ac_rfl

-- Independent uniform stage draws, with true/false labels already evaluated.
def transcripts : List (List Bool) → List (List Bool)
  | [] => [[]]
  | s :: ss => s.flatMap fun b => (transcripts ss).map (b :: ·)

def accepted (xs : List Bool) := xs.all id

theorem choices_count (s : List Bool) (rest : List (List Bool)) :
    count accepted (s.flatMap fun b => rest.map (b :: ·)) =
    count id s * count accepted rest := by
  induction s with
  | nil => simp [count]
  | cons b s ih =>
    have ht : (accepted ∘ fun x => true :: x) = accepted := by funext x; simp [accepted]
    cases b <;> simp_all [count, accepted, List.filter_append, List.filter_map,
      List.flatMap_cons, Nat.succ_mul, List.length_filterMap_eq_countP] <;> omega

def product : List Nat → Nat
  | [] => 1
  | h :: t => h * product t

theorem independent_stages (ss : List (List Bool)) :
    count accepted (transcripts ss) = product (ss.map (count id)) := by
  induction ss with
  | nil => decide
  | cons s ss ih => simp [transcripts, choices_count, ih, product]

theorem space_size (ss : List (List Bool)) :
    (transcripts ss).length = product (ss.map List.length) := by
  induction ss with
  | nil => rfl
  | cons s ss ih =>
    simp only [transcripts, List.map_cons, product, ← ih]
    induction s with
    | nil => simp
    | cons b s ind => simp [List.flatMap_cons, ind, Nat.succ_mul, Nat.add_comm]

-- Conditional factorisation for two nonempty uniform event denominators.
-- The hypothesis states Pr[B|A] = Pr[B]; it does not follow from the marginals.
def independentCounts (space a b both : Nat) := both * space = a * b

-- Independent of a particular encoding. Conditional upper bounds on every prefix
-- compose; pairwise independent marginals alone do not supply this hypothesis.
theorem extend_prefix_bound (hits priorHits denom num total n d : Nat)
    (step : hits * denom ≤ priorHits * num) (prev : priorHits * d ≤ total * n) :
    hits * (denom*d) ≤ total * (n*num) := by
  calc
    _ = (hits*denom)*d := by ac_rfl
    _ ≤ (priorHits*num)*d := Nat.mul_le_mul_right d step
    _ = (priorHits*d)*num := by ac_rfl
    _ ≤ (total*n)*num := Nat.mul_le_mul_right num prev
    _ = _ := by ac_rfl

theorem correlated_bits :
    count id [true,false] = 1 ∧ ¬ independentCounts 2 1 1 1 := by unfold independentCounts; decide

-- Linearity for sequential costs holds even with correlation on the same sample.
theorem additive_work (xs : List α) (a b : α → Nat) :
    (xs.map fun x => a x + b x).sum = (xs.map a).sum + (xs.map b).sum := by
  induction xs with
  | nil => simp
  | cons x xs ih => simp only [List.map_cons, List.sum_cons, ih]; ac_rfl

-- If the authority can authorize every destination, validation admits a forbidden one.
theorem retained_authority (valid : α → β → Prop) (policy : α → Prop)
    (signs : ∀ tx, ∃ w, valid tx w) (forbidden : ∃ tx, ¬ policy tx) :
    ∃ tx w, valid tx w ∧ ¬ policy tx := by
  obtain ⟨tx, h⟩ := forbidden
  obtain ⟨w, hw⟩ := signs tx
  exact ⟨tx, w, hw, h⟩

end Binding
