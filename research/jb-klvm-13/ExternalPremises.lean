import Lean
namespace JBKLVM13

-- Authorization support of an abstract released capability. The model
-- does not implement witness encryption, signatures or Bitcoin.
def Sound {P C O : Type} (release : P → C → Prop) (allows : C → O → Prop)
    (policy : P → O → Prop) : Prop :=
  ∀ p c o, release p c → allows c o → policy p o

theorem releaseRequiresScope {P C O : Type}
    (release : P → C → Prop) (allows : C → O → Prop)
    (policy : P → O → Prop) (sound : Sound release allows policy)
    (p : P) (c : C) (h : release p c) :
    ∀ o, allows c o → policy p o := by
  intro o ho
  exact sound p c o h ho

-- A capability with unrestricted output support can implement a binary
-- entitlement, but cannot enforce a proper subset once released.
theorem unrestrictedReleaseRequiresFullPolicy {P C O : Type}
    (release : P → C → Prop) (allows : C → O → Prop)
    (policy : P → O → Prop) (sound : Sound release allows policy)
    (p : P) (c : C) (h : release p c)
    (full : ∀ o, allows c o) :
    ∀ o, policy p o := by
  intro o
  exact sound p c o h (full o)

-- Previously disclosed authority remains available under this explicitly
-- persistent, fixed-resource model. Changing eligibility or consuming the
-- resource needs separate enforcement.
theorem persistentReleaseScope {P C O : Type}
    (release : P → C → Prop) (allows : C → O → Prop)
    (policy : P → O → Prop) (reachable : P → C → Prop)
    (persists : ∀ p p' c, release p c → reachable p' c)
    (sound : Sound reachable allows policy)
    (p p' : P) (c : C) (h : release p c) :
    ∀ o, allows c o → policy p' o := by
  intro o ho
  exact sound p' c o (persists p p' c h) ho

-- A stopped-event equality controls only the mass outside the designated
-- event. It says nothing about the distributions within that event.
-- All masses have a common denominator (omitted in this Nat statement).
theorem stoppedMassGap (common a b hitA hitB : Nat)
    (ha : a ≤ hitA) (hb : b ≤ hitB) :
    common+a ≤ common+b+hitA ∧ common+b ≤ common+a+hitB := by
  constructor <;> omega

theorem equalOutsideImpliesEqualResidual (outsideA outsideB residualA residualB total : Nat)
    (ea : outsideA + residualA = total)
    (eb : outsideB + residualB = total)
    (same : outsideA = outsideB) :
    residualA = residualB := by omega

-- Explicit composition obligation: both the verified relation and
-- the binding predicate refer to the same certified output.
theorem linkedChecksSound {P O : Type}
    (policy : P → O → Prop) (verified : P → O → Prop)
    (bound : O → O → Prop)
    (hs : ∀ p o, verified p o → policy p o)
    (hb : ∀ o actual, bound o actual → o = actual)
    (p : P) (certified actual : O)
    (hv : verified p certified) (hm : bound certified actual) :
    policy p actual := by
  rw [← hb certified actual hm]
  exact hs p certified hv

end JBKLVM13

#print axioms JBKLVM13.releaseRequiresScope
#print axioms JBKLVM13.unrestrictedReleaseRequiresFullPolicy
#print axioms JBKLVM13.persistentReleaseScope
#print axioms JBKLVM13.stoppedMassGap
#print axioms JBKLVM13.equalOutsideImpliesEqualResidual
#print axioms JBKLVM13.linkedChecksSound
