import Lean

namespace PQVM

-- An abstract signature relation. Owner completeness for all messages
-- cannot imply a stricter application policy.
theorem unrestrictedOwnerCannotEnforce
    {M W : Type} (Accept : M → W → Prop) (Policy : M → Prop)
    (sign : M → W) (complete : ∀ m, Accept m (sign m))
    (bad : ∃ m, ¬ Policy m) :
    ∃ m w, Accept m w ∧ ¬ Policy m := by
  obtain ⟨m, h⟩ := bad
  exact ⟨m, sign m, complete m, h⟩

theorem independentGate
    {M W : Type} (Accept : M → W → Prop) (Policy : M → Prop)
    (m : M) (w : W) (h : Accept m w ∧ Policy m) :
    Policy m := h.2

-- Fixed-transcript binding alone is insufficient even if exact.
inductive Msg where
  | valid | invalid
  deriving DecidableEq

def accepts (m w : Msg) : Prop := m = w
def allowed (m : Msg) : Prop := m = Msg.valid

theorem exactBinding : ∀ m₁ m₂ w, accepts m₁ w → accepts m₂ w → m₁ = m₂ := by
  intro m₁ m₂ w h₁ h₂
  exact h₁.trans h₂.symm

theorem exactBindingStillPermitsBad : ∃ m w, accepts m w ∧ ¬ allowed m := by
  refine ⟨Msg.invalid, Msg.invalid, rfl, ?_⟩
  intro h
  cases h

#print axioms unrestrictedOwnerCannotEnforce
#print axioms exactBinding
#print axioms exactBindingStillPermitsBad

end PQVM
