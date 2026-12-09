import Std

/-!
REGVM-03: Formal verification of cryptographic agility, hybrid authorization
policies, quantum-sunset migration, and Winternitz one-time reuse forgery.
-/

namespace RegVM03

structure AdversaryCap where
  eccBroken : Bool
  pqBroken : Bool
  deriving DecidableEq

/-- An adversary can forge a primitive iff that primitive is broken. -/
def canForgeECC (adv : AdversaryCap) : Prop := adv.eccBroken = true
def canForgePQ (adv : AdversaryCap) : Prop := adv.pqBroken = true

/-- Hybrid AND policy: requires BOTH ECC and PQ authorization. -/
def hybridAndForged (adv : AdversaryCap) : Prop :=
  canForgeECC adv ∧ canForgePQ adv

/-- Hybrid OR policy: either ECC or PQ suffices. -/
def hybridOrForged (adv : AdversaryCap) : Prop :=
  canForgeECC adv ∨ canForgePQ adv

/-- Sunset migration policy:
    - Before sunset (`h < sunset`): requires Hybrid AND (or ECC+PQ).
    - At/after sunset (`h ≥ sunset`): pure PQ leaf activates (ECC no longer needed,
      still requires PQ to spend). -/
def sunsetPolicyForged (sunset height : Nat) (adv : AdversaryCap) : Prop :=
  if height < sunset then hybridAndForged adv else canForgePQ adv

theorem hybrid_and_survives_ecc_break (adv : AdversaryCap)
    (hPQSafe : adv.pqBroken = false) :
    ¬ hybridAndForged adv := by
  intro ⟨_, hPQ⟩
  simp [canForgePQ, hPQSafe] at hPQ

theorem hybrid_and_survives_pq_break (adv : AdversaryCap)
    (hECCSafe : adv.eccBroken = false) :
    ¬ hybridAndForged adv := by
  intro ⟨hECC, _⟩
  simp [canForgeECC, hECCSafe] at hECC

theorem hybrid_or_broken_by_ecc_alone (adv : AdversaryCap)
    (hECC : adv.eccBroken = true) :
    hybridOrForged adv :=
  Or.inl hECC

theorem sunset_remains_pq_safe_at_all_heights (sunset height : Nat) (adv : AdversaryCap)
    (hPQSafe : adv.pqBroken = false) :
    ¬ sunsetPolicyForged sunset height adv := by
  unfold sunsetPolicyForged
  split
  · exact hybrid_and_survives_ecc_break adv hPQSafe
  · intro hPQ
    simp [canForgePQ, hPQSafe] at hPQ

/-- Abstract Winternitz hash chain: `iterHash f k x` applies `f` `k` times. -/
def iterHash {A : Type} (f : A → A) : Nat → A → A
  | 0, x => x
  | n + 1, x => f (iterHash f n x)

theorem iterHash_add {A : Type} (f : A → A) (a b : Nat) (x : A) :
    iterHash f b (iterHash f a x) = iterHash f (a + b) x := by
  induction b with
  | zero => rfl
  | succ k ih =>
      simp only [iterHash, Nat.add_succ]
      rw [ih]
      rfl

/-- Passive WOTS reuse dominance theorem:
    If an attacker observes signatures at chain positions `d1` and `d2` derived
    from the same secret `sk`, then for ANY lane where `min(d1, d2) ≤ d3 ≤ maxD`,
    the attacker can compute the exact valid signature node `iterHash f d3 sk`
    without knowledge of `sk` by advancing forward from the smaller revealed node. -/
theorem wots_reuse_enables_dominated_forgery {A : Type}
    (f : A → A) (sk : A) (d1 d2 d3 : Nat)
    (hDom : Nat.min d1 d2 ≤ d3) :
    ∃ (revealed : A) (steps : Nat),
      (revealed = iterHash f d1 sk ∨ revealed = iterHash f d2 sk) ∧
      iterHash f steps revealed = iterHash f d3 sk := by
  by_cases hle : d1 ≤ d2
  · have h13 : d1 ≤ d3 := by
      have hm : Nat.min d1 d2 = d1 := Nat.min_eq_left hle
      omega
    refine ⟨iterHash f d1 sk, d3 - d1, Or.inl rfl, ?_⟩
    rw [iterHash_add]
    have heq : d1 + (d3 - d1) = d3 := by omega
    rw [heq]
  · have h23 : d2 ≤ d3 := by
      have hm : Nat.min d1 d2 = d2 := Nat.min_eq_right (by omega)
      omega
    refine ⟨iterHash f d2 sk, d3 - d2, Or.inr rfl, ?_⟩
    rw [iterHash_add]
    have heq : d2 + (d3 - d2) = d3 := by omega
    rw [heq]

/-- Vector form: across `L` independent WOTS lanes, if every lane of `d3` is
    dominated by `min(d1[i], d2[i])`, every lane is passively forgeable. -/
theorem wots_vector_reuse_forgery {A : Type}
    (f : A → A) (sk : Nat → A) (d1 d2 d3 : Nat → Nat) (L : Nat)
    (hAll : ∀ i, i < L → Nat.min (d1 i) (d2 i) ≤ d3 i) :
    ∀ i, i < L →
      ∃ (revealed : A) (steps : Nat),
        (revealed = iterHash f (d1 i) (sk i) ∨ revealed = iterHash f (d2 i) (sk i)) ∧
        iterHash f steps revealed = iterHash f (d3 i) (sk i) := by
  intro i hi
  exact wots_reuse_enables_dominated_forgery f (sk i) (d1 i) (d2 i) (d3 i) (hAll i hi)

#print axioms hybrid_and_survives_ecc_break
#print axioms hybrid_and_survives_pq_break
#print axioms hybrid_or_broken_by_ecc_alone
#print axioms sunset_remains_pq_safe_at_all_heights
#print axioms iterHash_add
#print axioms wots_reuse_enables_dominated_forgery
#print axioms wots_vector_reuse_forgery

end RegVM03
