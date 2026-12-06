import Lean

namespace PQVM05

-- Uniform independent draws from a finite space. The numerator is the
-- number of successes; the denominator is the common population size.
-- This is not a random-oracle theorem for Bitcoin.
def TrialLaw (count total : Nat) : Nat × Nat := (count,total)

theorem equalCountsEqualTrialLaw (a b n : Nat) (h : a = b) :
    TrialLaw a n = TrialLaw b n := by
  subst b
  rfl

-- The public predicate can itself distinguish outputs. Public access alone
-- does not imply the equal-density premise.
def publicGate (allowed : Bool) (_candidate : Bool) : Bool := allowed

theorem publicPredicateCanDistinguish :
    (∀ n, publicGate true n = true) ∧
    (∀ n, publicGate false n = false) := by
  exact ⟨fun _ => rfl, fun _ => rfl⟩

-- Selected items partition into a contributor's items and all other items.
theorem contributorCoverage
    (h mine others capacity : Nat)
    (partition : mine + others = h)
    (bound : others ≤ capacity) :
    h - capacity ≤ mine := by
  omega

theorem contributorMandatory
    (h mine others capacity : Nat)
    (partition : mine + others = h)
    (bound : others ≤ capacity)
    (threshold : capacity < h) :
    0 < mine := by
  omega

theorem contributorCanBeAbsent
    (h capacity : Nat) (enoughOthers : h ≤ capacity) :
    ∃ mine others : Nat, mine + others = h ∧ others ≤ capacity ∧ mine = 0 := by
  exact ⟨0,h,by simp,enoughOthers,rfl⟩

-- Positive quotas give coverage only if the verifier actually enforces them.
theorem positiveQuotaImpliesCoverage
    (quota selected : Nat) (positive : 0 < quota) (enforced : quota ≤ selected) :
    0 < selected := Nat.lt_of_lt_of_le positive enforced

#print axioms equalCountsEqualTrialLaw
#print axioms publicPredicateCanDistinguish
#print axioms contributorCoverage
#print axioms contributorMandatory
#print axioms contributorCanBeAbsent
#print axioms positiveQuotaImpliesCoverage

end PQVM05
