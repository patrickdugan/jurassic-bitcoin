import Lean

namespace CheckpointContinuity

def evalSteps {S : Type} (step : Nat → S → S) (i : Nat) (s : S) : Nat → S
  | 0 => s
  | n+1 => step (i+n) (evalSteps step i s n)

theorem evalAppend {S : Type} (step : Nat → S → S) (i a b : Nat) (s : S) :
    evalSteps step i s (a+b) =
    evalSteps step (i+a) (evalSteps step i s a) b := by
  induction b with
  | zero => simp [evalSteps]
  | succ b ih =>
    change step (i + (a+b)) (evalSteps step i s (a+b)) =
      step ((i+a)+b) (evalSteps step (i+a) (evalSteps step i s a) b)
    rw [ih, Nat.add_assoc]

-- An indexed sequence of locally verified segments, with exact shared
-- boundary states. The premises represent actual verification, not merely
-- the authentication of claimed checkpoints.
inductive VerifiedChain {S : Type} (step : Nat → S → S) : Nat → S → Nat → S → Prop
  | start (i : Nat) (s : S) : VerifiedChain step i s 0 s
  | append {i a b : Nat} {s t u : S} :
      VerifiedChain step i s a t →
      u = evalSteps step (i+a) t b →
      VerifiedChain step i s (a+b) u

theorem verifiedChainSound {S : Type} (step : Nat → S → S)
    {i n : Nat} {s t : S} (h : VerifiedChain step i s n t) :
    t = evalSteps step i s n := by
  induction h with
  | start => rfl
  | append hpre hlast ih =>
    rw [evalAppend, ← ih]
    exact hlast

-- At the terminal dispute interval, a common left endpoint and distinct
-- right endpoint establish an inconsistent candidate transition.
theorem inconsistentStep {S : Type} (step : Nat → S → S) (i : Nat)
    (leftA leftB rightA rightB : S)
    (hLeft : leftA = leftB) (hRight : rightA ≠ rightB)
    (hValid : step i leftA = rightA) :
    step i leftB ≠ rightB := by
  intro hb
  apply hRight
  calc
    rightA = step i leftA := hValid.symm
    _ = step i leftB := congrArg (step i) hLeft
    _ = rightB := hb

-- A deterministic identity transition can have the correct endpoints
-- while a supplied intermediate state fails both local transitions.
theorem matchingEndpointsInsufficient :
    ∃ mid : Bool, evalSteps (fun _ x => x) 0 false 2 = false ∧
      ¬ (mid = false ∧ false = mid) := by
  exact ⟨true, rfl, by decide⟩

-- Joining two nonempty local full binary trees by one binary selection
-- adds two edges and exactly recovers the flat-tree edge count.
theorem splitEdges (a b : Nat) (ha : 0 < a) (hb : 0 < b) :
    (2*a-2) + (2*b-2) + 2 = 2*(a+b)-2 := by
  omega

#print axioms evalAppend
#print axioms verifiedChainSound
#print axioms inconsistentStep
#print axioms matchingEndpointsInsufficient
#print axioms splitEdges

end CheckpointContinuity
