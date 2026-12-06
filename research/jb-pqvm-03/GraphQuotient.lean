import Lean

namespace GraphQuotient

-- Abstract exact-prevout commitment. This premise is not a cryptographic
-- proof or a claim that every possible Bitcoin authorization has this scope.
theorem exactPrevoutCannotShare {Outpoint Template : Type}
    (committed : Template → Outpoint)
    (accept : Template → Outpoint → Prop)
    (binding : ∀ t p, accept t p → committed t = p)
    (t : Template) (p q : Outpoint)
    (hp : accept t p) (hq : accept t q) :
    p = q :=
  (binding t p hp).symm.trans (binding t q hq)

theorem distinctPrevoutsNeedDistinctTemplates {Outpoint Template : Type}
    (committed : Template → Outpoint)
    (accept : Template → Outpoint → Prop)
    (binding : ∀ t p, accept t p → committed t = p)
    (p q : Outpoint) (t u : Template)
    (hne : p ≠ q) (hp : accept t p) (hq : accept u q) :
    t ≠ u := by
  intro heq
  subst u
  exact hne (exactPrevoutCannotShare committed accept binding t p q hp hq)

-- Witness labels can be irrelevant to continuation ONLY under a
-- stipulated state-binding premise and identical physical successor.
theorem fixedSuccessorWitnessIndependence {W Outpoint State : Type}
    (out : W → Outpoint) (state : W → State)
    (committedState : Outpoint → State)
    (valid : W → Prop)
    (bind : ∀ w, valid w → state w = committedState (out w))
    (w z : W) (hw : valid w) (hz : valid z) (same : out w = out z) :
    state w = state z := by
  calc
    state w = committedState (out w) := bind w hw
    _ = committedState (out z) := congrArg committedState same
    _ = state z := (bind z hz).symm

def treeEdges : Nat → Nat
  | 0 => 0
  | d+1 => 2 + 2 * treeEdges d

theorem treeEdgesClosed (d : Nat) : treeEdges d + 2 = 2^(d+1) := by
  induction d with
  | zero => rfl
  | succ d ih =>
    rw [treeEdges, Nat.pow_succ, ← ih]
    omega

def sharedEdges : Nat → Nat
  | 0 => 0
  | d+1 => 1 + sharedEdges d

theorem sharedEdgesClosed (d : Nat) : sharedEdges d = d := by
  induction d with
  | zero => rfl
  | succ d ih =>
    rw [sharedEdges, ih]
    omega

#print axioms exactPrevoutCannotShare
#print axioms distinctPrevoutsNeedDistinctTemplates
#print axioms fixedSuccessorWitnessIndependence
#print axioms treeEdgesClosed
#print axioms sharedEdgesClosed

end GraphQuotient
