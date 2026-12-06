namespace JBKLVM02Review

-- Two abstract queries share one witness slot.
-- Independent choices for each query need not give one feasible slot.
theorem separateChoicesNeedNotRealizeWitness :
    (∃ x : Bool, x = false) ∧
    (∃ y : Bool, y = true) ∧
    ¬ (∃ w : Bool, w = false ∧ w = true) := by
  refine ⟨⟨false,rfl⟩,⟨true,rfl⟩,?_⟩
  intro h
  obtain ⟨w,hf,ht⟩ := h
  exact Bool.noConfusion (hf.symm.trans ht)

-- A sound application relation is inherited from the actual checked proof
-- when the claimed and actual state agree.
theorem linkedProofHasActualScope
    {Proof State : Type} (valid : Proof → State → Prop)
    (p : Proof) (claimed actual : State)
    (verified : valid p claimed) (bound : claimed = actual) :
    valid p actual := by
  subst actual
  exact verified

-- This is a Boolean dependency countermodel, not a fixed-point result for SHA256.
theorem nonconstantDependencyCanHaveFixedPoint :
    ∃ f : Bool → Bool, f false ≠ f true ∧ ∃ x, f x = x := by
  refine ⟨fun b => b, ?_, false, rfl⟩
  intro h
  exact Bool.noConfusion h

theorem realizedAcceptance
    {Witness Tree : Type} (compile : Witness → Tree)
    (accept : Tree → Prop)
    (t : Tree) (ht : accept t)
    (realizable : ∃ w, compile w = t) :
    ∃ w, accept (compile w) := by
  obtain ⟨w, hw⟩ := realizable
  refine ⟨w, ?_⟩
  rw [hw]
  exact ht

end JBKLVM02Review

#print axioms JBKLVM02Review.separateChoicesNeedNotRealizeWitness
#print axioms JBKLVM02Review.linkedProofHasActualScope
#print axioms JBKLVM02Review.nonconstantDependencyCanHaveFixedPoint
#print axioms JBKLVM02Review.realizedAcceptance
