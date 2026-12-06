import Lean

namespace ClaimHistory

abbrev Claim := Bool × Bool
def Valid (p : Claim) : Prop := p.1 ≠ p.2
def Invalid (p : Claim) : Prop := p.1 = p.2

-- Opening disclosure is monotone and is not undone by a chain reorganization.
def XSeen (history : List Claim) (x : Bool) : Prop :=
  ∃ p ∈ history, p.1 = x
def YSeen (history : List Claim) (y : Bool) : Prop :=
  ∃ p ∈ history, p.2 = y
def FraudWitness (history : List Claim) : Prop :=
  ∃ b, XSeen history b ∧ YSeen history b

theorem fraudMonotone {a b : List Claim}
    (inc : ∀ p, p ∈ a → p ∈ b)
    (h : FraudWitness a) : FraudWitness b := by
  obtain ⟨bit, ⟨p, hp, hx⟩, ⟨q, hq, hy⟩⟩ := h
  exact ⟨bit, ⟨p, inc p hp, hx⟩, ⟨q, inc q hq, hy⟩⟩

theorem oneValidDisclosureNoFraud (p : Claim) (hv : Valid p) :
    ¬ FraudWitness [p] := by
  intro h
  obtain ⟨bit, ⟨q, hq, hx⟩, ⟨r, hr, hy⟩⟩ := h
  have eqQ : q = p := by simpa using hq
  have eqR : r = p := by simpa using hr
  subst q
  subst r
  exact hv (hx.trans hy.symm)

theorem priorInvalidDisclosureAllowsFraud (p : Claim) (h : Invalid p)
    (hist : List Claim) (hp : p ∈ hist) : FraudWitness hist := by
  exact ⟨p.1, ⟨p, hp, rfl⟩, ⟨p, hp, h.symm⟩⟩

def goodA : Claim := (false,true)
def goodB : Claim := (true,false)

theorem twoLocallyValidClaimsCanMix :
    Valid goodA ∧ Valid goodB ∧ FraudWitness [goodA,goodB] := by
  refine ⟨by change false ≠ true; decide, by change true ≠ false; decide, ?_⟩
  exact ⟨false,
    ⟨goodA, by simp, rfl⟩,
    ⟨goodB, by simp, rfl⟩⟩

-- General product-closure obstruction: per-coordinate openings certify a
-- rectangle, not necessarily a signed row of a non-rectangular relation.
def ProductClosure {X Y : Type} (R : X → Y → Prop) (x : X) (y : Y) : Prop :=
  (∃ y', R x y') ∧ (∃ x', R x' y)
theorem mixingClosure {X Y : Type} (R : X → Y → Prop)
    (x x' : X) (y y' : Y)
    (ha : R x y') (hb : R x' y) : ProductClosure R x y :=
  ⟨⟨y',ha⟩,⟨x',hb⟩⟩

-- An output-specific identity can separate histories, under the explicit
-- assumption that a disproof cannot consume an output of a different identity.
theorem distinctIdentitySeparates
    {Id Proof : Type} (Accept : Id → Proof → Prop)
    (proofId : Proof → Id)
    (bind : ∀ i p, Accept i p → proofId p = i)
    (i j : Id) (p : Proof) (hne : i ≠ j)
    (hp : proofId p = i) : ¬ Accept j p := by
  intro h
  exact hne (hp.symm.trans (bind j p h))

-- Sequential independent signing hops only constrain the eventual outcome
-- if the preceding transitions are themselves constrained to the intended next
-- output. An unrestricted first owner can choose a bad terminal outcome.
theorem unrestrictedFirstHopBypasses
    {M W : Type} (Accept : M → W → Prop) (Next : M → Prop)
    (sign : M → W) (complete : ∀ m, Accept m (sign m))
    (bad : ∃ m, ¬ Next m) :
    ∃ m w, Accept m w ∧ ¬ Next m := by
  obtain ⟨m,hm⟩ := bad
  exact ⟨m,sign m,complete m,hm⟩

#print axioms fraudMonotone
#print axioms oneValidDisclosureNoFraud
#print axioms priorInvalidDisclosureAllowsFraud
#print axioms twoLocallyValidClaimsCanMix
#print axioms mixingClosure
#print axioms distinctIdentitySeparates
#print axioms unrestrictedFirstHopBypasses

end ClaimHistory
