import Lean

namespace JBKLVM04

-- Finite injection inequality without a cardinality library.
theorem finiteInjectionCapacity (K L : Nat) (f : Nat → Nat)
    (hr : ∀ i, i < K → f i < L)
    (hi : ∀ i j, i < K → j < K → f i = f j → i = j) :
    K ≤ L := by
  induction K generalizing L f with
  | zero => exact Nat.zero_le _
  | succ k ih =>
    have pivot : f k < L := hr k (by omega)
    let g : Nat → Nat := fun i => if f i < f k then f i else f i - 1
    have hne : ∀ i, i < k → f i ≠ f k := by
      intro i h eq
      have e := hi i k (by omega) (by omega) eq
      omega
    have rg : ∀ i, i < k → g i < L - 1 := by
      intro i h
      have r := hr i (by omega)
      have n := hne i h
      by_cases a : f i < f k
      · simp only [g, if_pos a]
        omega
      · simp only [g, if_neg a]
        omega
    have ig : ∀ i j, i < k → j < k → g i = g j → i = j := by
      intro i j a b eq
      have ni := hne i a
      have nj := hne j b
      apply hi i j (by omega) (by omega)
      by_cases u : f i < f k <;> by_cases v : f j < f k
      <;> simp [g,u,v] at eq <;> omega
    have cap := ih (L-1) g rg ig
    omega

-- Partial-domain soundness: forbidden cells and required cells are disjoint.
def Accepted {P O Z : Type} (V : P → Z → Prop) (B : O → Z → Prop)
    (p : P) (o : O) : Prop := ∃ z, V p z ∧ B o z

def ColorLeft {P O Z : Type} (R : P → O → Prop) (color : P → O → Z)
    (p : P) (z : Z) : Prop := ∃ o, R p o ∧ color p o = z

def ColorRight {P O Z : Type} (R : P → O → Prop) (color : P → O → Z)
    (o : O) (z : Z) : Prop := ∃ p, R p o ∧ color p o = z

theorem partialColorGivesCover {P O Z : Type}
    (R N : P → O → Prop) (color : P → O → Z)
    (compatible : ∀ p p' o o', R p o → R p' o' →
      color p o = color p' o' → ¬ N p o') :
    (∀ p o, R p o → Accepted (ColorLeft R color) (ColorRight R color) p o) ∧
    (∀ p o, Accepted (ColorLeft R color) (ColorRight R color) p o → ¬ N p o) := by
  constructor
  · intro p o h
    exact ⟨color p o,⟨o,h,rfl⟩,⟨p,h,rfl⟩⟩
  · intro p o ⟨z,⟨o',ha,heqa⟩,⟨p',hb,heqb⟩⟩
    exact compatible p p' o' o ha hb (heqa.trans heqb.symm)

theorem partialCoverGivesColor {P O Z : Type}
    (R N : P → O → Prop) (V : P → Z → Prop) (B : O → Z → Prop)
    (color : P → O → Z)
    (sound : ∀ p o, Accepted V B p o → ¬ N p o)
    (choose : ∀ p o, R p o → V p (color p o) ∧ B o (color p o))
    (p p' : P) (o o' : O) (ha : R p o) (hb : R p' o')
    (eq : color p o = color p' o') : ¬ N p o' := by
  apply sound p o'
  refine ⟨color p o,(choose p o ha).1,?_⟩
  rw [eq]
  exact (choose p' o' hb).2

theorem boundedDiagonalCapacity (K L : Nat)
    (V B : Nat → Nat → Prop) (tag : Nat → Nat)
    (hr : ∀ i, i < K → tag i < L)
    (hv : ∀ i, i < K → V i (tag i))
    (hb : ∀ i, i < K → B i (tag i))
    (sound : ∀ i j, i < K → j < K → Accepted V B i j → i = j) :
    K ≤ L := by
  apply finiteInjectionCapacity K L tag hr
  intro i j ri rj eq
  apply sound i j ri rj
  refine ⟨tag i,hv i ri,?_⟩
  rw [eq]
  exact hb j rj

-- Abstract fixed local decision tree, not a Script interpreter.
inductive LocalTree (P O : Type) where
  | halt (result : Bool)
  | left (test : P → Bool) (yes no : LocalTree P O)
  | right (test : O → Bool) (yes no : LocalTree P O)

structure Rect (P O : Type) where
  l : P → Prop
  r : O → Prop

def run {P O : Type} : LocalTree P O → P → O → Bool
  | .halt b, _, _ => b
  | .left f y n, p, o => if f p then run y p o else run n p o
  | .right f y n, p, o => if f o then run y p o else run n p o

def guardL {P O : Type} (f : P → Bool) (b : Bool) (r : Rect P O) : Rect P O :=
  ⟨fun p => f p = b ∧ r.l p, r.r⟩

def guardR {P O : Type} (f : O → Bool) (b : Bool) (r : Rect P O) : Rect P O :=
  ⟨r.l, fun o => f o = b ∧ r.r o⟩

def compile {P O : Type} : LocalTree P O → List (Rect P O)
  | .halt true => [⟨fun _ => True, fun _ => True⟩]
  | .halt false => []
  | .left f y n => (compile y).map (guardL f true) ++ (compile n).map (guardL f false)
  | .right f y n => (compile y).map (guardR f true) ++ (compile n).map (guardR f false)

def Covered {P O : Type} (rs : List (Rect P O)) (p : P) (o : O) : Prop :=
  ∃ r, r ∈ rs ∧ r.l p ∧ r.r o

private theorem coveredAppend {P O : Type} (a b : List (Rect P O)) (p : P) (o : O) :
    Covered (a++b) p o ↔ Covered a p o ∨ Covered b p o := by
  constructor
  · intro ⟨r,h,hl,hr⟩
    cases List.mem_append.mp h with
    | inl h => exact Or.inl ⟨r,h,hl,hr⟩
    | inr h => exact Or.inr ⟨r,h,hl,hr⟩
  · intro h
    cases h with
    | inl h =>
      obtain ⟨r,hm,hl,hr⟩ := h
      exact ⟨r,List.mem_append.mpr (Or.inl hm),hl,hr⟩
    | inr h =>
      obtain ⟨r,hm,hl,hr⟩ := h
      exact ⟨r,List.mem_append.mpr (Or.inr hm),hl,hr⟩

private theorem coveredGuardL {P O : Type} (rs : List (Rect P O))
    (f : P → Bool) (b : Bool) (p : P) (o : O) :
    Covered (rs.map (guardL f b)) p o ↔ f p = b ∧ Covered rs p o := by
  constructor
  · intro ⟨r,hm,hl,hr⟩
    obtain ⟨s,hs,rfl⟩ := List.mem_map.mp hm
    exact ⟨hl.1,⟨s,hs,hl.2,hr⟩⟩
  · intro ⟨hf,⟨s,hs,hl,hr⟩⟩
    exact ⟨guardL f b s,List.mem_map.mpr ⟨s,hs,rfl⟩,⟨hf,hl⟩,hr⟩

private theorem coveredGuardR {P O : Type} (rs : List (Rect P O))
    (f : O → Bool) (b : Bool) (p : P) (o : O) :
    Covered (rs.map (guardR f b)) p o ↔ f o = b ∧ Covered rs p o := by
  constructor
  · intro ⟨r,hm,hl,hr⟩
    obtain ⟨s,hs,rfl⟩ := List.mem_map.mp hm
    exact ⟨hr.1,⟨s,hs,hl,hr.2⟩⟩
  · intro ⟨hf,⟨s,hs,hl,hr⟩⟩
    exact ⟨guardR f b s,List.mem_map.mpr ⟨s,hs,rfl⟩,hl,⟨hf,hr⟩⟩

theorem localTreeRepresentation {P O : Type} (t : LocalTree P O) (p : P) (o : O) :
    run t p o = true ↔ Covered (compile t) p o := by
  induction t with
  | halt b => cases b <;> simp [run,compile,Covered]
  | left f y n iy ineg =>
    simp only [run,compile,coveredAppend,coveredGuardL,← iy,← ineg]
    cases h : f p <;> simp [h]
  | right f y n iy ineg =>
    simp only [run,compile,coveredAppend,coveredGuardR,← iy,← ineg]
    cases h : f o <;> simp [h]

def Budget {P O : Type} : Nat → LocalTree P O → Prop
  | _, .halt _ => True
  | 0, .left _ _ _ => False
  | 0, .right _ _ _ => False
  | d+1, .left _ y n => Budget d y ∧ Budget d n
  | d+1, .right _ y n => Budget d y ∧ Budget d n

def capacity : Nat → Nat
  | 0 => 1
  | d+1 => capacity d + capacity d

private theorem capacityPos (d : Nat) : 0 < capacity d := by
  induction d with
  | zero => decide
  | succ d ih =>
    simp only [capacity]
    omega

theorem capacityPow (d : Nat) : capacity d = 2^d := by
  induction d with
  | zero => rfl
  | succ d ih => simp [capacity,ih,Nat.pow_succ,Nat.mul_two]

theorem localTreeLeafCapacity {P O : Type} (d : Nat) (t : LocalTree P O)
    (h : Budget d t) : (compile t).length ≤ capacity d := by
  induction d generalizing t with
  | zero =>
    cases t with
    | halt b => cases b <;> simp only [compile,List.length_nil,List.length_cons,capacity] <;> omega
    | left _ _ _ => exact False.elim h
    | right _ _ _ => exact False.elim h
  | succ d ih =>
    cases t with
    | halt b =>
      have hp := capacityPos (d+1)
      cases b <;> simp only [compile,List.length_nil,List.length_cons] <;> omega
    | left f y n =>
      simp only [compile,List.length_append,List.length_map,capacity]
      exact Nat.add_le_add (ih y h.1) (ih n h.2)
    | right f y n =>
      simp only [compile,List.length_append,List.length_map,capacity]
      exact Nat.add_le_add (ih y h.1) (ih n h.2)

-- Integer tangent proof of the global balanced-bucket lower bound.
-- For every integer n,q, (n-q)(n-q-1) is nonnegative.
theorem bucketTangent (n q : Int) :
    (q+q)*n - q*(q+1) ≤ n*(n-1) := by
  by_cases h : q < n
  · have hp := Int.mul_nonneg (show 0 ≤ n-q by omega)
                               (show 0 ≤ n-q-1 by omega)
    simp only [Int.mul_sub,Int.sub_mul,Int.mul_one] at hp
    have hcomm : q*n = n*q := Int.mul_comm q n
    simp only [Int.add_mul,Int.mul_add,Int.mul_sub,Int.mul_one]
    omega
  · have hp := Int.mul_nonneg (show 0 ≤ q-n by omega)
                               (show 0 ≤ q+1-n by omega)
    simp only [Int.mul_sub,Int.sub_mul,Int.mul_add,Int.add_mul,Int.mul_one,Int.one_mul] at hp
    have hcomm : q*n = n*q := Int.mul_comm q n
    simp only [Int.add_mul,Int.mul_add,Int.mul_sub,Int.mul_one]
    omega

def population : List Int → Int
  | [] => 0
  | a::rest => a + population rest

def slots : List Int → Int
  | [] => 0
  | _::rest => 1 + slots rest

def cost : List Int → Int
  | [] => 0
  | a::rest => a*(a-1) + cost rest

theorem globalTangent (xs : List Int) (q : Int) :
    (q+q)*population xs - slots xs*(q*(q+1)) ≤ cost xs := by
  induction xs with
  | nil => simp [population,slots,cost]
  | cons n rest ih =>
    have h := bucketTangent n q
    simp only [population,slots,cost,Int.mul_add,Int.add_mul,Int.one_mul,Int.mul_sub,Int.mul_one] at h ih ⊢
    omega

theorem balancedBucketEquality (n q : Int) (h : n=q ∨ n=q+1) :
    (q+q)*n - q*(q+1) = n*(n-1) := by
  rcases h with h | h
  · subst n
    simp only [Int.add_mul,Int.mul_add,Int.mul_sub,Int.mul_one]
    omega
  · subst n
    simp only [Int.add_mul,Int.mul_add,Int.mul_sub,Int.mul_one,Int.one_mul]
    omega

theorem balancedGlobalEquality (xs : List Int) (q : Int)
    (h : ∀ n, n ∈ xs → n=q ∨ n=q+1) :
    (q+q)*population xs - slots xs*(q*(q+1)) = cost xs := by
  induction xs with
  | nil => simp [population,slots,cost]
  | cons n rest ih =>
    have h1 := balancedBucketEquality n q (h n (by simp))
    have h2 := ih (fun x hx => h x (by simp [hx]))
    simp only [population,slots,cost,Int.mul_add,Int.add_mul,Int.one_mul,Int.mul_sub,Int.mul_one] at h1 h2 ⊢
    omega

end JBKLVM04

#print axioms JBKLVM04.finiteInjectionCapacity
#print axioms JBKLVM04.partialColorGivesCover
#print axioms JBKLVM04.partialCoverGivesColor
#print axioms JBKLVM04.boundedDiagonalCapacity
#print axioms JBKLVM04.localTreeRepresentation
#print axioms JBKLVM04.capacityPow
#print axioms JBKLVM04.localTreeLeafCapacity
#print axioms JBKLVM04.bucketTangent
#print axioms JBKLVM04.globalTangent
#print axioms JBKLVM04.balancedBucketEquality
#print axioms JBKLVM04.balancedGlobalEquality
