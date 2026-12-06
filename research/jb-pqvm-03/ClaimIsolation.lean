import Lean

namespace ClaimIsolation

abbrev Claim := Bool × Bool

def Valid (p : Claim) : Prop := p.1 ≠ p.2

-- An observation is qualified by the claim domain. The fixed-claim compiler
-- is assumed to enforce this invariant. No hash or Script soundness is proved.
def FixedDomain {Id : Type} (expected : Id → Claim)
    (hist : List (Id × Claim)) : Prop :=
  ∀ i p, (i,p) ∈ hist → p = expected i

def FraudAt {Id : Type} (hist : List (Id × Claim)) (i : Id) : Prop :=
  ∃ (b : Bool) (p q : Claim),
    (i,p) ∈ hist ∧ (i,q) ∈ hist ∧ p.1 = b ∧ q.2 = b

theorem noFraudAtValidDomain {Id : Type} (expected : Id → Claim)
    (hist : List (Id × Claim)) (i : Id)
    (h : FixedDomain expected hist) (v : Valid (expected i)) :
    ¬ FraudAt hist i := by
  rintro ⟨b,p,q,hp,hq,hx,hy⟩
  rw [h i p hp] at hx
  rw [h i q hq] at hy
  exact v (hx.trans hy.symm)

theorem invalidDomainDisclosure {Id : Type}
    (hist : List (Id × Claim)) (i : Id) (p : Claim)
    (hp : (i,p) ∈ hist) (bad : p.1 = p.2) :
    FraudAt hist i :=
  ⟨p.1,p,p,hp,hp,rfl,bad.symm⟩

theorem noDistinctClaimsAtOneDomain {Id : Type} (expected : Id → Claim)
    (hist : List (Id × Claim)) (i : Id) (p q : Claim)
    (h : FixedDomain expected hist)
    (hp : (i,p) ∈ hist) (hq : (i,q) ∈ hist) : p = q :=
  (h i p hp).trans (h i q hq).symm

theorem fixedDomainUnderAppend {Id : Type} (expected : Id → Claim)
    (a b : List (Id × Claim))
    (ha : FixedDomain expected a) (hb : FixedDomain expected b) :
    FixedDomain expected (a ++ b) := by
  intro i p hp
  rcases List.mem_append.mp hp with h | h
  · exact ha i p h
  · exact hb i p h

-- Choosing one of the presigned alternatives must bind the actual successor.
-- The abstract proof makes the transaction-binding premise explicit.
theorem chosenSuccessorIdentity {Id Out W : Type}
    (commit : Id → Out) (accept : Id → Out → W → Prop)
    (binding : ∀ i o w, accept i o w → o = commit i)
    (injective : ∀ i j, commit i = commit j → i = j)
    (i j : Id) (o : Out) (w z : W)
    (a : accept i o w) (b : accept j o z) : i = j :=
  injective i j ((binding i o w a).symm.trans (binding j o z b))

#print axioms noFraudAtValidDomain
#print axioms invalidDomainDisclosure
#print axioms noDistinctClaimsAtOneDomain
#print axioms fixedDomainUnderAppend
#print axioms chosenSuccessorIdentity

end ClaimIsolation
