import Lean

namespace JBKLVM05

-- Abstract local predicates with one common assignment and disjoint
-- private assignments. The split into these predicates is a hypothesis,
-- not an assertion about all Script programs.
def JoinAccept {P O S L R : Type}
    (left : P → S → L → Prop) (right : O → S → R → Prop)
    (p : P) (o : O) : Prop :=
  ∃ s l r, left p s l ∧ right o s r

def LeftProfile {P S L : Type} (left : P → S → L → Prop)
    (p : P) (s : S) : Prop := ∃ l, left p s l

def RightProfile {O S R : Type} (right : O → S → R → Prop)
    (o : O) (s : S) : Prop := ∃ r, right o s r

theorem eliminatePrivateAssignments {P O S L R : Type}
    (left : P → S → L → Prop) (right : O → S → R → Prop)
    (p : P) (o : O) :
    JoinAccept left right p o ↔
      ∃ s, LeftProfile left p s ∧ RightProfile right o s := by
  constructor
  · intro ⟨s,l,r,hl,hr⟩
    exact ⟨s,⟨l,hl⟩,⟨r,hr⟩⟩
  · intro ⟨s,⟨l,hl⟩,⟨r,hr⟩⟩
    exact ⟨s,l,r,hl,hr⟩

-- Gluing separated views of a slot assignment via a single shared value.
-- This avoids treating repeated reads as independent existential choices.
inductive Slot (S L R : Type) where
  | shared (s : S)
  | privateL (l : L)
  | privateR (r : R)

def glue {S L R A : Type} (shared : S → A) (left : L → A)
    (right : R → A) : Slot S L R → A
  | .shared s => shared s
  | .privateL l => left l
  | .privateR r => right r

def LeftView {S L R A : Type} (w : Slot S L R → A) : S ⊕ L → A
  | .inl s => w (.shared s)
  | .inr l => w (.privateL l)

def RightView {S L R A : Type} (w : Slot S L R → A) : S ⊕ R → A
  | .inl s => w (.shared s)
  | .inr r => w (.privateR r)

theorem viewsAgreeOnSeparator {S L R A : Type} (w : Slot S L R → A)
    (s : S) : LeftView w (.inl s) = RightView w (.inl s) := rfl

theorem glueRealizesCompatibleViews {S L R A : Type}
    (l : S ⊕ L → A) (r : S ⊕ R → A)
    (agree : ∀ s, l (.inl s) = r (.inl s)) :
    ∃ w : Slot S L R → A,
      (∀ i, LeftView w i = l i) ∧ (∀ j, RightView w j = r j) := by
  refine ⟨glue (fun s => l (.inl s)) (fun x => l (.inr x))
    (fun y => r (.inr y)),?_,?_⟩
  · intro i
    cases i <;> rfl
  · intro j
    cases j with
    | inl s => exact agree s
    | inr x => rfl

-- Repeated and reordered reads of the same slots respect the same assignment.
def ReadTrace {S A : Type} (w : S → A) (trace : List S) : List A :=
  trace.map w

theorem traceDependsOnlyOnFootprint {S A : Type}
    (w w' : S → A) (trace : List S)
    (same : ∀ s, s ∈ trace → w s = w' s) :
    ReadTrace w trace = ReadTrace w' trace := by
  induction trace with
  | nil => rfl
  | cons s rest ih =>
    have h := same s (by simp)
    have hrest : ∀ t, t ∈ rest → w t = w' t := by
      intro t ht
      exact same t (by simp [ht])
    simp only [ReadTrace,List.map_cons]
    rw [h]
    exact congrArg (List.cons (w' s)) (ih hrest)

-- Exact finite enumeration for two sets of shared values. The
-- heterogeneous product law extends by induction over slot domains.
theorem cartesianEnumerationLength {A B : Type} (xs : List A) (ys : List B) :
    (xs.flatMap (fun a => ys.map (fun b => (a,b)))).length =
      xs.length * ys.length := by
  induction xs with
  | nil => simp
  | cons a rest ih =>
    simp [List.flatMap_cons,ih,Nat.add_mul,Nat.one_mul,Nat.add_comm]

def Accepted {P O S : Type} (left : P → S → Prop) (right : O → S → Prop)
    (p : P) (o : O) : Prop := ∃ s, left p s ∧ right o s

-- Coalesce separator values by their observable right-side profile.
-- The left predicate projects existentially onto the profile class.
def QuotLeft {P S Q : Type} (left : P → S → Prop) (profile : S → Q)
    (p : P) (q : Q) : Prop := ∃ s, left p s ∧ profile s = q

theorem quotientByRightProfile {P O S Q : Type}
    (left : P → S → Prop) (right : O → S → Prop)
    (profile : S → Q) (observed : O → Q → Prop)
    (h : ∀ o s, right o s ↔ observed o (profile s))
    (p : P) (o : O) :
    Accepted left right p o ↔ Accepted (QuotLeft left profile) observed p o := by
  constructor
  · intro ⟨s,hl,hr⟩
    exact ⟨profile s,⟨s,hl,rfl⟩,(h o s).mp hr⟩
  · intro ⟨q,⟨s,hl,heq⟩,hr⟩
    refine ⟨s,hl,(h o s).mpr ?_⟩
    rw [heq]
    exact hr

def QuotRight {O S Q : Type} (right : O → S → Prop) (profile : S → Q)
    (o : O) (q : Q) : Prop := ∃ s, right o s ∧ profile s = q

theorem quotientByLeftProfile {P O S Q : Type}
    (left : P → S → Prop) (right : O → S → Prop)
    (profile : S → Q) (observed : P → Q → Prop)
    (h : ∀ p s, left p s ↔ observed p (profile s))
    (p : P) (o : O) :
    Accepted left right p o ↔ Accepted observed (QuotRight right profile) p o := by
  constructor
  · intro ⟨s,hl,hr⟩
    exact ⟨profile s,(h p s).mp hl,⟨s,hr,rfl⟩⟩
  · intro ⟨q,hl,⟨s,hr,heq⟩⟩
    refine ⟨s,(h p s).mpr ?_,hr⟩
    rw [heq]
    exact hl

-- Removing an advice value is harmless if a retained value covers both
-- local supports. The replacement need not preserve witness identities;
-- the claim is equality of abstract accepted pairs only.
theorem removeDominatedProfiles {P O S : Type}
    (left : P → S → Prop) (right : O → S → Prop)
    (keep : S → Prop) (representative : S → S)
    (retained : ∀ s, keep (representative s))
    (lsub : ∀ p s, left p s → left p (representative s))
    (rsub : ∀ o s, right o s → right o (representative s))
    (p : P) (o : O) :
    Accepted left right p o ↔
      ∃ s, keep s ∧ left p s ∧ right o s := by
  constructor
  · intro ⟨s,hl,hr⟩
    exact ⟨representative s,retained s,lsub p s hl,rsub o s hr⟩
  · intro ⟨s,_,hl,hr⟩
    exact ⟨s,hl,hr⟩

end JBKLVM05

#print axioms JBKLVM05.eliminatePrivateAssignments
#print axioms JBKLVM05.viewsAgreeOnSeparator
#print axioms JBKLVM05.glueRealizesCompatibleViews
#print axioms JBKLVM05.traceDependsOnlyOnFootprint
#print axioms JBKLVM05.cartesianEnumerationLength
#print axioms JBKLVM05.quotientByRightProfile
#print axioms JBKLVM05.quotientByLeftProfile
#print axioms JBKLVM05.removeDominatedProfiles
