import Lean

namespace JBKLVM14

-- A semantic view is the policy-relevant information available to an
-- abstract verifier. It is not a cryptographic digest implementation.
def Saturated {X V : Type} (view : X → V) (policy : X → Prop) : Prop :=
  ∀ x y, view x = view y → (policy x ↔ policy y)

def SafeView {X V : Type} (view : X → V) (policy : X → Prop) (v : V) : Prop :=
  ∀ x, view x = v → policy x

theorem safeViewSound {X V : Type} (view : X → V) (policy : X → Prop)
    (x : X) (h : SafeView view policy (view x)) : policy x :=
  h x rfl

-- Among tests using only the declared view, this is the greatest sound
-- predicate. On unreachable view labels it holds vacuously.
theorem safeViewGreatest {X V : Type} (view : X → V) (policy : X → Prop)
    (test : V → Prop) (sound : ∀ x, test (view x) → policy x)
    (v : V) (h : test v) : SafeView view policy v := by
  intro x eq
  apply sound x
  rw [eq]
  exact h

theorem exactViewPolicyIff {X V : Type} (view : X → V) (policy : X → Prop) :
    (∃ test : V → Prop, ∀ x, test (view x) ↔ policy x) ↔
      Saturated view policy := by
  constructor
  · intro ⟨test,exactness⟩ x y eq
    calc
      policy x ↔ test (view x) := (exactness x).symm
      _ ↔ test (view y) := by rw [eq]
      _ ↔ policy y := exactness y
  · intro sat
    refine ⟨SafeView view policy,?_⟩
    intro x
    constructor
    · exact safeViewSound view policy x
    · intro hx y eq
      exact (sat y x eq).mpr hx

-- The current authenticated context is part of each premise.
-- 'verified' and 'bound' are specification predicates, not executables.
theorem policyRelativeComposition {C X V : Type}
    (policy verified : C → X → Prop)
    (view : C → X → V)
    (bound : C → X → X → Prop)
    (accepted : C → X → Prop)
    (proofSound : ∀ c x, verified c x → policy c x)
    (bindingSound : ∀ c x y, bound c x y → view c x = view c y)
    (policyInvariant : ∀ c, Saturated (view c) (policy c))
    (mandatory : ∀ c actual, accepted c actual →
      ∃ certified, verified c certified ∧ bound c certified actual)
    (c : C) (actual : X) (ha : accepted c actual) :
    policy c actual := by
  obtain ⟨certified,hv,hb⟩ := mandatory c actual ha
  exact (policyInvariant c certified actual (bindingSound c certified actual hb)).mp
    (proofSound c certified hv)

-- Same-view claims across contexts do not transfer automatically:
-- this theorem needs authentication of the exact current context.
theorem authenticatedContextComposition {C X V : Type}
    (policy verified : C → X → Prop)
    (view : C → X → V)
    (c c' : C) (certified actual : X)
    (contextEq : c' = c)
    (proofSound : ∀ c x, verified c x → policy c x)
    (invariant : ∀ c, Saturated (view c) (policy c))
    (hv : verified c' certified)
    (he : view c certified = view c actual) :
    policy c actual := by
  subst c'
  exact (invariant c certified actual he).mp (proofSound c certified hv)

-- Local inclusion may remove otherwise-valid transitions. If the
-- consensus acceptance predicate is sound, every filtered subset is.
-- This is a one-way statement and carries no liveness guarantee.
theorem filteringPreservesSoundness {C X : Type}
    (consensus policy filter : C → X → Prop)
    (sound : ∀ c x, consensus c x → policy c x)
    (c : C) (x : X) (h : consensus c x ∧ filter c x) :
    policy c x := sound c x h.1

end JBKLVM14

#print axioms JBKLVM14.safeViewSound
#print axioms JBKLVM14.safeViewGreatest
#print axioms JBKLVM14.exactViewPolicyIff
#print axioms JBKLVM14.policyRelativeComposition
#print axioms JBKLVM14.authenticatedContextComposition
#print axioms JBKLVM14.filteringPreservesSoundness
