import Lean

namespace JBKLVM09

-- Fixed local initial data determines one finite response tree.
-- Query labels are complete abstract descriptors, not cryptographic code.
inductive QueryTree (Q : Type) where
  | halt (accept : Bool)
  | ask (query : Q) (no yes : QueryTree Q)

def traces {Q : Type} : QueryTree Q → List (List (Q × Bool))
  | .halt false => []
  | .halt true => [[]]
  | .ask q n y =>
      (traces n).map (List.cons (q,false)) ++
      (traces y).map (List.cons (q,true))

def responses {Q : Type} (tr : List (Q × Bool)) : List Bool :=
  tr.map Prod.snd

def decode {Q : Type} : QueryTree Q → List Bool → Option (List (Q × Bool))
  | .halt true, [] => some []
  | .ask q n y, b::rest =>
      (decode (if b then y else n) rest).map (List.cons (q,b))
  | _, _ => none

-- The complete request sequence is determined by the initial tree and
-- response sequence. An accepting sequence has no accepting extension.
theorem decodeAccepted {Q : Type} (t : QueryTree Q)
    (tr : List (Q × Bool)) (h : tr ∈ traces t) (suffix : List Bool) :
    decode t (responses tr ++ suffix) =
      if suffix.isEmpty then some tr else none := by
  induction t generalizing tr with
  | halt b =>
    cases b with
    | false => simp [traces] at h
    | true =>
      have eq : tr = [] := by simpa [traces] using h
      subst tr
      cases suffix <;> rfl
  | ask q n y ihN ihY =>
    simp only [traces] at h
    cases List.mem_append.mp h with
    | inl hn =>
      obtain ⟨r,hr,rfl⟩ := List.mem_map.mp hn
      have ih := ihN r hr
      simp only [responses,List.map_cons,List.cons_append,decode,Bool.false_eq_true,if_false]
      change (decode n (responses r ++ suffix)).map (List.cons (q,false)) = _
      rw [ih]
      cases suffix <;> rfl
    | inr hy =>
      obtain ⟨r,hr,rfl⟩ := List.mem_map.mp hy
      have ih := ihY r hr
      simp only [responses,List.map_cons,List.cons_append,decode,if_true]
      change (decode y (responses r ++ suffix)).map (List.cons (q,true)) = _
      rw [ih]
      cases suffix <;> rfl

theorem responsesDetermineAcceptedTrace {Q : Type} (t : QueryTree Q)
    (a b : List (Q × Bool)) (ha : a ∈ traces t) (hb : b ∈ traces t)
    (heq : responses a = responses b) : a = b := by
  have ea := decodeAccepted t a ha []
  have eb := decodeAccepted t b hb []
  simp only [List.append_nil,List.isEmpty_nil,if_true] at ea eb
  rw [heq,eb] at ea
  exact (Option.some.inj ea).symm

theorem noProperAcceptedResponseExtension {Q : Type} (t : QueryTree Q)
    (a b : List (Q × Bool)) (ha : a ∈ traces t) (hb : b ∈ traces t)
    (suffix : List Bool) (hne : suffix ≠ [])
    (heq : responses b = responses a ++ suffix) : False := by
  have ea := decodeAccepted t a ha suffix
  have eb := decodeAccepted t b hb []
  have ne : suffix.isEmpty = false := by
    cases suffix with
    | nil => exact False.elim (hne rfl)
    | cons _ _ => rfl
  simp only [ne,if_false] at ea
  simp only [List.append_nil,List.isEmpty_nil,if_true] at eb
  rw [heq,ea] at eb
  exact Option.noConfusion eb

def Fits {Q : Type} : Nat → QueryTree Q → Prop
  | _, .halt _ => True
  | 0, .ask _ _ _ => False
  | d+1, .ask _ n y => Fits d n ∧ Fits d y

theorem treeCapacity {Q : Type} (d : Nat) (t : QueryTree Q)
    (h : Fits d t) : (traces t).length ≤ 2^d := by
  induction d generalizing t with
  | zero =>
    cases t with
    | halt b => cases b <;> simp [traces]
    | ask _ _ _ => exact False.elim h
  | succ d ih =>
    cases t with
    | halt b =>
      have hp : 0 < (2:Nat)^(d+1) := Nat.pow_pos (by decide)
      cases b <;> simp only [traces,List.length_nil,List.length_cons] <;> omega
    | ask q n y =>
      simp only [traces,List.length_append,List.length_map,Nat.pow_succ,Nat.mul_two]
      exact Nat.add_le_add (ih n h.1) (ih y h.2)

-- Enumerate a catalog of fixed initial inputs once. Distinct traces
-- across different initial inputs can overlap; this is an upper bound.
theorem catalogCapacity {I Q : Type} (xs : List I)
    (tree : I → QueryTree Q) (d : Nat)
    (h : ∀ i, i ∈ xs → Fits d (tree i)) :
    (xs.flatMap (fun i => traces (tree i))).length ≤ xs.length * 2^d := by
  induction xs with
  | nil => simp
  | cons i rest ih =>
    have hi := treeCapacity d (tree i) (h i (by simp))
    have hr := ih (fun j hj => h j (by simp [hj]))
    simp only [List.flatMap_cons,List.length_append,List.length_cons,Nat.add_mul,Nat.one_mul]
    omega

-- All byte strings of lengths 0..n, before parsing or validation.
def rawWordCount : Nat → Nat
  | 0 => 1
  | n+1 => 1 + 256 * rawWordCount n

theorem rawWordCountBounds (n : Nat) :
    256^n ≤ rawWordCount n ∧ rawWordCount n < 2*256^n := by
  induction n with
  | zero => decide
  | succ n ih =>
    simp only [rawWordCount,Nat.pow_succ]
    omega

end JBKLVM09

#print axioms JBKLVM09.decodeAccepted
#print axioms JBKLVM09.responsesDetermineAcceptedTrace
#print axioms JBKLVM09.noProperAcceptedResponseExtension
#print axioms JBKLVM09.treeCapacity
#print axioms JBKLVM09.catalogCapacity
#print axioms JBKLVM09.rawWordCountBounds
