import Lean

/-! Finite counting lemma for the conditional PQSB-06D bound.
    No cryptographic or interpreter assumption is proved here.
    Kernel verification pending. -/
namespace PQSB06D

def mass {Ω : Type} (event : Ω → Bool) : List Ω → Nat
  | [] => 0
  | x :: xs => (if event x then 1 else 0) + mass event xs

def unionEvent {Ω : Type} : List (Ω → Bool) → Ω → Bool
  | [], _ => false
  | e :: es, x => e x || unionEvent es x

def budgets {Ω : Type} : List ((Ω → Bool) × Nat) → Nat
  | [] => 0
  | (_, b) :: es => b + budgets es

theorem massMono {Ω : Type} (a b : Ω → Bool) (xs : List Ω)
    (h : ∀ x, a x = true → b x = true) : mass a xs ≤ mass b xs := by
  induction xs with
  | nil => simp [mass]
  | cons x xs ih =>
    have hh : (if a x then 1 else 0 : Nat) ≤ (if b x then 1 else 0 : Nat) := by
      cases ha : a x with
      | false => simp [ha]
      | true => simp [ha, h x ha]
    exact Nat.add_le_add hh ih

theorem massFalse {Ω : Type} (xs : List Ω) : mass (fun _ => false) xs = 0 := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp [mass, ih]

theorem massOr {Ω : Type} (a b : Ω → Bool) (xs : List Ω) :
    mass (fun x => a x || b x) xs ≤ mass a xs + mass b xs := by
  induction xs with
  | nil => simp [mass]
  | cons x xs ih =>
    simp only [mass]
    cases ha : a x <;> cases hb : b x <;> simp [ha, hb] <;> omega

theorem boundedUnion {Ω : Type} (xs : List Ω) (es : List ((Ω → Bool) × Nat))
    (h : ∀ e ∈ es, mass e.1 xs ≤ e.2) :
    mass (unionEvent (es.map Prod.fst)) xs ≤ budgets es := by
  induction es with
  | nil => simp [unionEvent, budgets, massFalse]
  | cons e es ih =>
    have he : mass e.1 xs ≤ e.2 := h e (by simp)
    have ht : ∀ f ∈ es, mass f.1 xs ≤ f.2 := by
      intro f hf
      exact h f (by simp [hf])
    have hu := massOr e.1 (unionEvent (es.map Prod.fst)) xs
    exact Nat.le_trans hu (Nat.add_le_add he (ih ht))

theorem boundedCover {Ω : Type} (xs : List Ω) (accept : Ω → Bool)
    (es : List ((Ω → Bool) × Nat))
    (cover : ∀ x, accept x = true → unionEvent (es.map Prod.fst) x = true)
    (bounds : ∀ e ∈ es, mass e.1 xs ≤ e.2) :
    mass accept xs ≤ budgets es :=
  Nat.le_trans (massMono accept _ xs cover) (boundedUnion xs es bounds)

end PQSB06D
#print axioms PQSB06D.boundedCover
