/-
HBS-11: Exact Joint Signing and Verification Capacity Theorem
=============================================================

Formalized in Lean 4.19.0 using ONLY standard Lean + `Std` (no Mathlib,
no `sorry`, no `admit`, no `native_decide`, no `Lean.ofReduceBool`, no
`Lean.trustCompiler`).

## Explicit Scope and Non-Claims

This file proves the exact combinatorial capacity theorem from `PAPER.md` §2:
for `n ≥ 1` independent finite hash chains with arbitrary integer caps
`caps : List Nat` of length `n`, verification-link budget `V`, and
signing-link budget `S`, the maximum cardinality of a feasible antichain
`A` (under pointwise forward chain order `Forward`) is exactly

  `capacity n S V = coeff (balanced n (S + V)) (min S V)`
                  `= coeff (balanced n (S + V)) V`.

Explicit model assumptions:
  1. Fixed product of independent finite chains (`InProd caps w`).
  2. One word per label; forward-only hashing along each chain (`Forward`).
  3. Verification cost equals coordinate sum `w.sum ≤ V`; signing cost from
     chain starts equals `caps.sum - w.sum ≤ S`.

Explicit non-claims:
  - This theorem is a necessary combinatorial ceiling in the fixed product-of-chains
    model; it does NOT establish cryptographic unforgeability or security bits.
  - It is NOT a general post-quantum signature lower bound.
  - It excludes variable-length code selection, correlated chains, secret chain
    caches, aggregate proofs, and encodings that obtain security outside
    chain-order incomparability.
-/

import Std

namespace HBS

/-! ## Section 1: Chain Products, Forward Order, Antichains, and Feasibility -/

/-- A word `w` lies in the product of chains with upper bounds `caps`
iff it has the same length and every coordinate satisfies `w[i] ≤ caps[i]`. -/
inductive InProd : List Nat → List Nat → Prop where
  | nil : InProd [] []
  | cons {a x : Nat} {caps w : List Nat} :
      x ≤ a → InProd caps w → InProd (a :: caps) (x :: w)

/-- Pointwise forward order along independent chains. -/
inductive Forward : List Nat → List Nat → Prop where
  | nil : Forward [] []
  | cons {a b : Nat} {xs ys : List Nat} :
      a ≤ b → Forward xs ys → Forward (a :: xs) (b :: ys)

/-- An antichain is a duplicate-free list of pairwise incomparable words under `Forward`. -/
def Antichain (A : List (List Nat)) : Prop :=
  A.Nodup ∧ ∀ x ∈ A, ∀ y ∈ A, Forward x y → x = y

/-- Budget feasibility for signing budget `S` and verification budget `V`
in the chain product `caps`. -/
def Feasible (caps : List Nat) (S V : Nat) (A : List (List Nat)) : Prop :=
  Antichain A ∧ ∀ x ∈ A, InProd caps x ∧ x.sum ≤ V ∧ caps.sum - x.sum ≤ S

theorem Forward.refl : ∀ x : List Nat, Forward x x
  | [] => .nil
  | _ :: xs => .cons (Nat.le_refl _) (Forward.refl xs)

theorem Forward.trans {x y z : List Nat} (h1 : Forward x y) (h2 : Forward y z) :
    Forward x z := by
  induction h1 generalizing z with
  | nil => cases h2; exact .nil
  | cons hab _ ih =>
    cases h2 with
    | cons hbc h2' => exact .cons (Nat.le_trans hab hbc) (ih h2')

theorem Forward.length_eq {x y : List Nat} (h : Forward x y) : x.length = y.length := by
  induction h with
  | nil => rfl
  | cons _ _ ih => simp [ih]

theorem Forward.sum_le {x y : List Nat} (h : Forward x y) : x.sum ≤ y.sum := by
  induction h with
  | nil => exact Nat.le_refl 0
  | cons hab _ ih => simp only [List.sum_cons]; omega

theorem Forward.eq_of_sum_eq {x y : List Nat} (h : Forward x y) (heq : x.sum = y.sum) :
    x = y := by
  induction h with
  | nil => rfl
  | @cons a b xs ys hab h' ih =>
    have hsum := h'.sum_le
    simp only [List.sum_cons] at heq
    have h1 : a = b := by omega
    rw [h1, ih (by omega)]

theorem Forward.append {x1 y1 x2 y2 : List Nat}
    (h1 : Forward x1 y1) (h2 : Forward x2 y2) :
    Forward (x1 ++ x2) (y1 ++ y2) := by
  induction h1 with
  | nil => exact h2
  | cons hab _ ih => exact .cons hab ih

theorem InProd.length_eq {caps w : List Nat} (h : InProd caps w) : w.length = caps.length := by
  induction h with
  | nil => rfl
  | cons _ _ ih => simp [ih]

theorem InProd.sum_le {caps w : List Nat} (h : InProd caps w) : w.sum ≤ caps.sum := by
  induction h with
  | nil => exact Nat.le_refl 0
  | cons hle _ ih => simp only [List.sum_cons]; omega

theorem InProd.mono {caps caps' w : List Nat} (hw : InProd caps w) (hf : Forward caps caps') :
    InProd caps' w := by
  induction hw generalizing caps' with
  | nil => cases hf; exact .nil
  | cons hle _ ih =>
    cases hf with
    | cons hab hf' => exact .cons (Nat.le_trans hle hab) (ih hf')

theorem InProd.append {c1 w1 c2 w2 : List Nat} (h1 : InProd c1 w1) (h2 : InProd c2 w2) :
    InProd (c1 ++ c2) (w1 ++ w2) := by
  induction h1 with
  | nil => exact h2
  | cons hle _ ih => exact .cons hle ih

theorem InProd.replicate_of_le {n B : Nat} {w : List Nat}
    (hlen : w.length = n) (hle : ∀ x ∈ w, x ≤ B) :
    InProd (List.replicate n B) w := by
  induction w generalizing n with
  | nil =>
    cases hlen
    exact .nil
  | cons a ws ih =>
    cases n with
    | zero => simp at hlen
    | succ k =>
      simp only [List.replicate_succ]
      exact .cons (hle a (by simp)) (ih (by simpa using hlen) (fun x hx => hle x (by simp [hx])))

/-! ## Section 2: Finite Sums, Convolution, Rank Coefficients, and Balancing -/

/-- Inclusive finite sum `f 0 + f 1 + ... + f k`. -/
def sumUpTo (f : Nat → Nat) : Nat → Nat
  | 0 => f 0
  | k + 1 => sumUpTo f k + f (k + 1)

theorem sumUpTo_congr {f g : Nat → Nat} {n : Nat} (h : ∀ i ≤ n, f i = g i) :
    sumUpTo f n = sumUpTo g n := by
  induction n with
  | zero => exact h 0 (Nat.le_refl 0)
  | succ k ih =>
    simp only [sumUpTo]
    rw [ih (fun i hi => h i (Nat.le_succ_of_le hi)), h (k + 1) (Nat.le_refl _)]

theorem sumUpTo_le {f g : Nat → Nat} {n : Nat} (h : ∀ i ≤ n, f i ≤ g i) :
    sumUpTo f n ≤ sumUpTo g n := by
  induction n with
  | zero => exact h 0 (Nat.le_refl 0)
  | succ k ih =>
    simp only [sumUpTo]
    exact Nat.add_le_add (ih (fun i hi => h i (Nat.le_succ_of_le hi))) (h (k + 1) (Nat.le_refl _))

theorem sumUpTo_zero {f : Nat → Nat} {n : Nat} (h : ∀ i ≤ n, f i = 0) :
    sumUpTo f n = 0 := by
  induction n with
  | zero => exact h 0 (Nat.le_refl 0)
  | succ k ih =>
    simp only [sumUpTo, ih (fun i hi => h i (Nat.le_succ_of_le hi)), h (k + 1) (Nat.le_refl _)]

theorem sumUpTo_add (f g : Nat → Nat) (n : Nat) :
    sumUpTo (fun i => f i + g i) n = sumUpTo f n + sumUpTo g n := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp only [sumUpTo, ih]
    omega

theorem sumUpTo_mul_left (c : Nat) (f : Nat → Nat) (n : Nat) :
    sumUpTo (fun i => c * f i) n = c * sumUpTo f n := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp only [sumUpTo, ih, Nat.mul_add]

theorem sumUpTo_mul_right (f : Nat → Nat) (c : Nat) (n : Nat) :
    sumUpTo (fun i => f i * c) n = sumUpTo f n * c := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp only [sumUpTo, ih, Nat.add_mul]

theorem sumUpTo_comm (f : Nat → Nat → Nat) (m n : Nat) :
    sumUpTo (fun i => sumUpTo (fun j => f i j) n) m =
    sumUpTo (fun j => sumUpTo (fun i => f i j) m) n := by
  induction m with
  | zero => rfl
  | succ k ih =>
    simp only [sumUpTo, ih, sumUpTo_add]

theorem sumUpTo_shift (f : Nat → Nat) (n : Nat) :
    sumUpTo f (n + 1) = f 0 + sumUpTo (fun i => f (i + 1)) n := by
  induction n with
  | zero => rfl
  | succ k ih =>
    change sumUpTo f (k + 1) + f (k + 2) = f 0 + (sumUpTo (fun i => f (i + 1)) k + f (k + 2))
    rw [ih]
    omega

theorem sumUpTo_rev (f : Nat → Nat) (n : Nat) :
    sumUpTo (fun i => f (n - i)) n = sumUpTo f n := by
  induction n generalizing f with
  | zero => rfl
  | succ k ih =>
    rw [sumUpTo_shift (fun i => f (k + 1 - i)) k]
    simp only [Nat.sub_zero]
    have h1 : sumUpTo (fun i => f (k + 1 - (i + 1))) k = sumUpTo (fun i => f (k - i)) k := by
      apply sumUpTo_congr
      intro i _
      congr 1
      omega
    rw [h1, ih f]
    simp only [sumUpTo]
    omega

theorem sumUpTo_extend {f : Nat → Nat} {m n : Nat} (hmn : m ≤ n)
    (hz : ∀ i, m < i → i ≤ n → f i = 0) :
    sumUpTo f m = sumUpTo f n := by
  induction n with
  | zero =>
    have hm : m = 0 := by omega
    subst hm; rfl
  | succ k ih =>
    by_cases hmk : m ≤ k
    · simp only [sumUpTo]
      rw [← ih hmk (fun i h1 h2 => hz i h1 (Nat.le_succ_of_le h2)),
          hz (k + 1) (by omega) (Nat.le_refl _), Nat.add_zero]
    · have hm : m = k + 1 := by omega
      subst hm; rfl

theorem sumUpTo_ite_eq {f : Nat → Nat} (n a : Nat) :
    sumUpTo (fun i => if i = a then f i else 0) n = if a ≤ n then f a else 0 := by
  induction n with
  | zero =>
    by_cases ha : a = 0
    · subst ha; simp [sumUpTo]
    · have ha' : ¬ a ≤ 0 := by omega
      simp [sumUpTo, ha, ha', eq_comm]
  | succ k ih =>
    simp only [sumUpTo, ih]
    by_cases h1 : a ≤ k
    · have h2 : a ≤ k + 1 := by omega
      have h3 : k + 1 ≠ a := by omega
      simp [h1, h2, h3]
    · by_cases h2 : k + 1 = a
      · subst h2
        have h3 : ¬ (k + 1 ≤ k) := by omega
        simp [h3]
      · have h3 : ¬ (a ≤ k + 1) := by omega
        simp [h1, h2, h3]

/-- Exact rank-`r` coefficient `[z^r] ∏_{a ∈ caps} (1 + z + ... + z^a)`. -/
def coeff : List Nat → Nat → Nat
  | [], r => if r = 0 then 1 else 0
  | a :: caps, r => sumUpTo (fun d => if d ≤ r then coeff caps (r - d) else 0) a

/-- Balanced cap tuple of length `n` summing to `T`. -/
def balanced (n T : Nat) : List Nat :=
  if n = 0 then []
  else List.replicate (n - T % n) (T / n) ++ List.replicate (T % n) (T / n + 1)

/-- Exact joint capacity for `n` chains with signing budget `S` and verification budget `V`. -/
def capacity (n S V : Nat) : Nat :=
  coeff (balanced n (S + V)) (min S V)

theorem balanced_length {n T : Nat} (hn : 1 ≤ n) : (balanced n T).length = n := by
  have hn0 : n ≠ 0 := by omega
  have hmod : T % n < n := Nat.mod_lt T (by omega)
  simp only [balanced, hn0, ↓reduceIte, List.length_append, List.length_replicate]
  omega

theorem list_sum_append : ∀ (l1 l2 : List Nat), (l1 ++ l2).sum = l1.sum + l2.sum
  | [], l2 => by simp
  | x :: xs, l2 => by
    simp only [List.cons_append, List.sum_cons, list_sum_append xs l2]
    omega

theorem list_sum_replicate : ∀ (n a : Nat), (List.replicate n a).sum = n * a
  | 0, _ => by simp
  | n + 1, a => by
    simp only [List.replicate_succ, List.sum_cons, list_sum_replicate n a, Nat.succ_mul]
    omega

theorem balanced_sum {n T : Nat} (hn : 1 ≤ n) : (balanced n T).sum = T := by
  have hn0 : n ≠ 0 := by omega
  have hmod : T % n < n := Nat.mod_lt T (by omega)
  have hdiv := Nat.div_add_mod T n
  simp only [balanced, hn0, ↓reduceIte, list_sum_append, list_sum_replicate]
  have h1 : (n - T % n) * (T / n) + T % n * (T / n + 1) = n * (T / n) + T % n := by
    rw [Nat.mul_add, Nat.mul_one, ← Nat.add_assoc, ← Nat.add_mul]
    rw [Nat.sub_add_cancel (Nat.le_of_lt hmod)]
  omega

theorem coeff_eq_zero_of_gt : ∀ (caps : List Nat) (r : Nat), caps.sum < r → coeff caps r = 0
  | [], r, h => by
    simp only [List.sum_nil] at h
    have hr : r ≠ 0 := by omega
    simp [coeff, hr]
  | a :: caps, r, h => by
    simp only [List.sum_cons] at h
    simp only [coeff]
    apply sumUpTo_zero
    intro d hd
    split
    · exact coeff_eq_zero_of_gt caps (r - d) (by omega)
    · rfl

theorem coeff_single (a r : Nat) : coeff [a] r = if r ≤ a then 1 else 0 := by
  simp only [coeff]
  have h : sumUpTo (fun d => if d ≤ r then (if r - d = 0 then 1 else 0) else 0) a =
      sumUpTo (fun d => if d = r then 1 else 0) a := by
    apply sumUpTo_congr
    intro d _
    by_cases h1 : d = r
    · subst h1; simp
    · by_cases h2 : d ≤ r
      · have h3 : r - d ≠ 0 := by omega
        simp [h1, h2, h3]
      · simp [h1, h2]
  rw [h, sumUpTo_ite_eq]

/-- Discrete convolution of two sequences. -/
def conv (f g : Nat → Nat) (r : Nat) : Nat :=
  sumUpTo (fun k => f k * g (r - k)) r

theorem conv_mono_left {f1 f2 g : Nat → Nat} (h : ∀ r, f1 r ≤ f2 r) (r : Nat) :
    conv f1 g r ≤ conv f2 g r := by
  apply sumUpTo_le
  intro k _
  exact Nat.mul_le_mul_right _ (h k)

theorem conv_comm (f g : Nat → Nat) (r : Nat) : conv f g r = conv g f r := by
  unfold conv
  rw [← sumUpTo_rev (fun k => f k * g (r - k)) r]
  apply sumUpTo_congr
  intro i hi
  rw [Nat.sub_sub_self hi, Nat.mul_comm]

theorem conv_assoc (f g h : Nat → Nat) (r : Nat) :
    conv (conv f g) h r = conv f (conv g h) r := by
  unfold conv
  have lhs_eq :
      sumUpTo (fun k => sumUpTo (fun j => f j * g (k - j)) k * h (r - k)) r =
      sumUpTo (fun k => sumUpTo (fun j => if j ≤ k then f j * g (k - j) * h (r - k) else 0) r) r := by
    apply sumUpTo_congr
    intro k hk
    rw [← sumUpTo_mul_right]
    have h1 : sumUpTo (fun j => f j * g (k - j) * h (r - k)) k =
        sumUpTo (fun j => if j ≤ k then f j * g (k - j) * h (r - k) else 0) k := by
      apply sumUpTo_congr
      intro j hj
      simp [hj]
    rw [h1]
    apply sumUpTo_extend hk
    intro j hj _
    have : ¬ j ≤ k := by omega
    simp [this]
  rw [lhs_eq, sumUpTo_comm]
  apply sumUpTo_congr
  intro j hj
  rw [← sumUpTo_mul_left]
  -- Reindex `k = j + t` in the inner sum.
  have hshift :
      sumUpTo (fun k => if j ≤ k then f j * g (k - j) * h (r - k) else 0) r =
      sumUpTo (fun t => f j * (g t * h (r - j - t))) (r - j) := by
    have hsplit : ∀ m, j + m ≤ r →
        sumUpTo (fun k => if j ≤ k then f j * g (k - j) * h (r - k) else 0) (j + m) =
        sumUpTo (fun t => f j * (g t * h (r - j - t))) m := by
      intro m hm
      induction m with
      | zero =>
        simp only [Nat.add_zero]
        by_cases hj0 : j = 0
        · subst hj0; simp [sumUpTo, Nat.mul_assoc]
        · obtain ⟨j', rfl⟩ := Nat.exists_eq_succ_of_ne_zero hj0
          simp only [sumUpTo]
          have hz : sumUpTo (fun k => if j' + 1 ≤ k then f (j' + 1) * g (k - (j' + 1)) * h (r - k) else 0) j' = 0 := by
            apply sumUpTo_zero
            intro k hk
            have : ¬ j' + 1 ≤ k := by omega
            simp [this]
          rw [hz, Nat.zero_add]
          simp [Nat.mul_assoc]
      | succ m' ih =>
        have hstep : j + (m' + 1) = (j + m') + 1 := by omega
        rw [hstep]
        simp only [sumUpTo]
        rw [ih (by omega)]
        have hle : j ≤ j + m' + 1 := by omega
        simp only [hle, ↓reduceIte]
        have hsub1 : j + m' + 1 - j = m' + 1 := by omega
        have hsub2 : r - (j + m' + 1) = r - j - (m' + 1) := by omega
        rw [hsub1, hsub2, Nat.mul_assoc]
    have := hsplit (r - j) (by omega)
    rw [Nat.add_sub_cancel' hj] at this
    exact this
  exact hshift

theorem coeff_cons_eq_conv (a : Nat) (caps : List Nat) (r : Nat) :
    coeff (a :: caps) r = conv (coeff [a]) (coeff caps) r := by
  unfold conv
  have h1 : ∀ k, coeff [a] k * coeff caps (r - k) = if k ≤ a then coeff caps (r - k) else 0 := by
    intro k
    rw [coeff_single]
    split <;> simp
  simp only [h1]
  simp only [coeff]
  by_cases har : a ≤ r
  · rw [← sumUpTo_extend har]
    · apply sumUpTo_congr
      intro d hd
      have hdr : d ≤ r := Nat.le_trans hd har
      simp [hd, hdr]
    · intro i hi _
      have : ¬ i ≤ a := by omega
      simp [this]
  · have hra : r ≤ a := by omega
    symm
    rw [← sumUpTo_extend hra]
    · apply sumUpTo_congr
      intro d hd
      have hda : d ≤ a := Nat.le_trans hd hra
      simp [hd, hda]
    · intro i hi _
      have : ¬ i ≤ r := by omega
      simp [this]

theorem conv_congr {f1 f2 g1 g2 : Nat → Nat}
    (hf : ∀ r, f1 r = f2 r) (hg : ∀ r, g1 r = g2 r) (r : Nat) :
    conv f1 g1 r = conv f2 g2 r := by
  unfold conv
  apply sumUpTo_congr
  intro k _
  rw [hf k, hg (r - k)]

theorem coeff_append (c1 c2 : List Nat) (r : Nat) :
    coeff (c1 ++ c2) r = conv (coeff c1) (coeff c2) r := by
  induction c1 generalizing r with
  | nil =>
    simp only [List.nil_append, conv]
    have h : sumUpTo (fun k => coeff [] k * coeff c2 (r - k)) r =
        sumUpTo (fun k => if k = 0 then coeff c2 (r - k) else 0) r := by
      apply sumUpTo_congr
      intro k _
      simp only [coeff]
      split <;> simp
    rw [h, sumUpTo_ite_eq]
    simp
  | cons a cs ih =>
    simp only [List.cons_append]
    rw [coeff_cons_eq_conv]
    have hcongr : conv (coeff [a]) (coeff (cs ++ c2)) r =
        conv (coeff [a]) (conv (coeff cs) (coeff c2)) r :=
      conv_congr (fun _ => rfl) ih r
    rw [hcongr, ← conv_assoc]
    exact conv_congr (fun k => (coeff_cons_eq_conv a cs k).symm) (fun _ => rfl) r

theorem coeff_swap (a b : Nat) (caps : List Nat) (r : Nat) :
    coeff (a :: b :: caps) r = coeff (b :: a :: caps) r := by
  have h1 : coeff (a :: b :: caps) r = conv (coeff [a]) (conv (coeff [b]) (coeff caps)) r := by
    rw [coeff_cons_eq_conv]
    exact conv_congr (fun _ => rfl) (fun k => coeff_cons_eq_conv b caps k) r
  have h2 : coeff (b :: a :: caps) r = conv (coeff [b]) (conv (coeff [a]) (coeff caps)) r := by
    rw [coeff_cons_eq_conv]
    exact conv_congr (fun _ => rfl) (fun k => coeff_cons_eq_conv a caps k) r
  rw [h1, h2, ← conv_assoc, ← conv_assoc]
  exact conv_congr (fun k => conv_comm (coeff [a]) (coeff [b]) k) (fun _ => rfl) r

theorem coeff_perm {c1 c2 : List Nat} (hp : c1.Perm c2) : ∀ r, coeff c1 r = coeff c2 r := by
  induction hp with
  | nil => intro _; rfl
  | cons a _ ih =>
    intro r
    simp only [coeff]
    apply sumUpTo_congr
    intro d _
    split
    · exact ih (r - d)
    · rfl
  | swap a b l =>
    intro r
    exact coeff_swap b a l r
  | trans _ _ ih1 ih2 =>
    intro r
    exact Eq.trans (ih1 r) (ih2 r)

/-- Exact symmetry of rank coefficients: `coeff caps r = coeff caps (caps.sum - r)` for `r ≤ caps.sum`. -/
theorem coeff_symm : ∀ (caps : List Nat) (r : Nat), r ≤ caps.sum →
    coeff caps r = coeff caps (caps.sum - r)
  | [], r, hr => by
    simp only [List.sum_nil] at hr
    have : r = 0 := by omega
    subst this; rfl
  | a :: caps, r, hr => by
    simp only [List.sum_cons] at hr ⊢
    simp only [coeff]
    rw [← sumUpTo_rev (fun d => if d ≤ a + caps.sum - r then coeff caps (a + caps.sum - r - d) else 0) a]
    apply sumUpTo_congr
    intro d hd
    by_cases h1 : d ≤ r
    · by_cases h2 : r - d ≤ caps.sum
      · have h3 : a - d ≤ a + caps.sum - r := by omega
        have h4 : a + caps.sum - r - (a - d) = caps.sum - (r - d) := by omega
        simp only [h1, h3, ↓reduceIte, h4]
        exact coeff_symm caps (r - d) h2
      · have h3 : ¬ (a - d ≤ a + caps.sum - r) := by omega
        simp only [h1, h3, ↓reduceIte]
        exact coeff_eq_zero_of_gt caps (r - d) (by omega)
    · have h3 : a - d ≤ a + caps.sum - r := by omega
      have h4 : caps.sum < a + caps.sum - r - (a - d) := by omega
      simp only [h1, h3, ↓reduceIte]
      exact (coeff_eq_zero_of_gt caps _ h4).symm

theorem capacity_eq_verify (n S V : Nat) (hn : 1 ≤ n) :
    capacity n S V = coeff (balanced n (S + V)) V := by
  unfold capacity
  by_cases h : S ≤ V
  · rw [Nat.min_eq_left h]
    have hsum : (balanced n (S + V)).sum = S + V := balanced_sum hn
    rw [coeff_symm (balanced n (S + V)) S (by omega), hsum]
    have hsub : S + V - S = V := by omega
    rw [hsub]
  · rw [Nat.min_eq_right (by omega)]

/-- Closed form for a two-chain product: `coeff [a, b] t = min a t + 1 - (t - b)`. -/
theorem coeff_pair (a b t : Nat) : coeff [a, b] t = min a t + 1 - (t - b) := by
  change sumUpTo (fun d => if d ≤ t then coeff [b] (t - d) else 0) a = min a t + 1 - (t - b)
  have hstep : ∀ k, sumUpTo (fun d => if d ≤ t then coeff [b] (t - d) else 0) k =
      min k t + 1 - (t - b) := by
    intro k
    induction k with
    | zero =>
      simp only [sumUpTo, coeff_single, Nat.zero_le, ↓reduceIte, Nat.sub_zero]
      by_cases h2 : t ≤ b <;> simp [h2] <;> omega
    | succ m ih =>
      rw [sumUpTo, ih, coeff_single]
      by_cases h1 : m + 1 ≤ t <;> by_cases h2 : t - (m + 1) ≤ b <;> simp [h1, h2] <;> omega
  exact hstep a

/-- Two-cap balancing inequality: shifting a gap `a + 2 ≤ b` inward never decreases any rank coefficient. -/
theorem coeff_two_balance {a b : Nat} (hgap : a + 2 ≤ b) (t : Nat) :
    coeff [a, b] t ≤ coeff [a + 1, b - 1] t := by
  rw [coeff_pair, coeff_pair]
  omega

/-- Monotone substitution of a two-cap prefix inside a larger product. -/
theorem coeff_balance_step {a b : Nat} (hgap : a + 2 ≤ b) (rest : List Nat) (r : Nat) :
    coeff (a :: b :: rest) r ≤ coeff ((a + 1) :: (b - 1) :: rest) r := by
  have h1 : a :: b :: rest = [a, b] ++ rest := rfl
  have h2 : (a + 1) :: (b - 1) :: rest = [a + 1, b - 1] ++ rest := rfl
  rw [h1, h2, coeff_append, coeff_append]
  exact conv_mono_left (coeff_two_balance hgap) r

/-- Sum-of-squares potential for balancing termination. -/
def sumSq : List Nat → Nat
  | [] => 0
  | x :: xs => x * x + sumSq xs

theorem sumSq_perm {c1 c2 : List Nat} (hp : c1.Perm c2) : sumSq c1 = sumSq c2 := by
  induction hp with
  | nil => rfl
  | cons a _ ih => simp [sumSq, ih]
  | swap a b l => simp only [sumSq]; omega
  | trans _ _ ih1 ih2 => exact Eq.trans ih1 ih2

theorem sumSq_balance_lt {a b : Nat} (hgap : a + 2 ≤ b) (rest : List Nat) :
    sumSq ((a + 1) :: (b - 1) :: rest) < sumSq (a :: b :: rest) := by
  simp only [sumSq]
  have hb : b = (b - 1) + 1 := by omega
  have hsq : (a + 1) * (a + 1) + (b - 1) * (b - 1) < a * a + b * b := by
    have h1 : (a + 1) * (a + 1) = a * a + 2 * a + 1 := by
      rw [Nat.add_mul, Nat.mul_add]; omega
    have h2 : b * b = (b - 1) * (b - 1) + 2 * (b - 1) + 1 := by
      conv => lhs; rw [hb]
      rw [Nat.add_mul, Nat.mul_add]; omega
    omega
  omega

/-- Minimum element of a nonempty list (returns 0 on empty list). -/
def listMin : List Nat → Nat
  | [] => 0
  | [x] => x
  | x :: y :: xs => min x (listMin (y :: xs))

theorem listMin_mem : ∀ (l : List Nat), l ≠ [] → listMin l ∈ l
  | [], h => absurd rfl h
  | [x], _ => by simp [listMin]
  | x :: y :: xs, _ => by
    simp only [listMin]
    by_cases h : x ≤ listMin (y :: xs)
    · rw [Nat.min_eq_left h]; simp
    · rw [Nat.min_eq_right (by omega)]
      exact List.mem_cons_of_mem x (listMin_mem (y :: xs) (by simp))

theorem listMin_le : ∀ (l : List Nat) (a : Nat), a ∈ l → listMin l ≤ a
  | [], _, h => by cases h
  | [x], a, h => by
    simp only [List.mem_singleton] at h
    subst h; exact Nat.le_refl _
  | x :: y :: xs, a, h => by
    simp only [listMin]
    rcases List.mem_cons.mp h with rfl | h'
    · exact Nat.min_le_left _ _
    · exact Nat.le_trans (Nat.min_le_right _ _) (listMin_le (y :: xs) a h')

/-- A list whose entries all lie in `{m, m + 1}` is a permutation of replicated `m` and `m + 1`. -/
theorem perm_two_values (m : Nat) : ∀ (l : List Nat),
    (∀ x ∈ l, x = m ∨ x = m + 1) →
    l.Perm (List.replicate (l.count m) m ++ List.replicate (l.count (m + 1)) (m + 1)) ∧
    l.count m + l.count (m + 1) = l.length ∧
    l.sum = l.length * m + l.count (m + 1)
  | [], _ => by simp
  | x :: xs, hx => by
    have ⟨hperm, hlen, hsum⟩ := perm_two_values m xs (fun y hy => hx y (List.mem_cons_of_mem x hy))
    rcases hx x (by simp) with hxm | hxm1
    · subst hxm
      have hne' : (x == x + 1) = false := by simp
      refine ⟨?_, ?_, ?_⟩
      · simp only [List.count_cons, beq_self_eq_true, ↓reduceIte, hne', Bool.false_eq_true,
                   List.replicate_succ, List.cons_append]
        exact hperm.cons x
      · simp only [List.count_cons, beq_self_eq_true, ↓reduceIte, hne', Bool.false_eq_true,
                   List.length_cons]
        omega
      · simp only [List.sum_cons, List.length_cons, List.count_cons, hne', Bool.false_eq_true,
                   ↓reduceIte, Nat.add_mul, Nat.one_mul]
        omega
    · subst hxm1
      have hne : (m + 1 == m) = false := by simp
      refine ⟨?_, ?_, ?_⟩
      · simp only [List.count_cons, beq_self_eq_true, ↓reduceIte, hne, Bool.false_eq_true,
                   List.replicate_succ]
        exact (hperm.cons (m + 1)).trans List.perm_middle.symm
      · simp only [List.count_cons, beq_self_eq_true, ↓reduceIte, hne, Bool.false_eq_true,
                   List.length_cons]
        omega
      · simp only [List.sum_cons, List.length_cons, List.count_cons, beq_self_eq_true,
                   ↓reduceIte, Nat.add_mul, Nat.one_mul]
        omega

/-- Helper to pull an element to the head via a permutation. -/
theorem exists_perm_cons_of_mem {α : Type} {a : α} : ∀ {l : List α}, a ∈ l → ∃ l', l.Perm (a :: l')
  | [], h => by cases h
  | x :: xs, h => by
    rcases List.mem_cons.mp h with rfl | h'
    · exact ⟨xs, List.Perm.refl _⟩
    · obtain ⟨l', hl'⟩ := exists_perm_cons_of_mem h'
      exact ⟨x :: l', (hl'.cons x).trans (List.Perm.swap a x l')⟩

/-- Helper to pull two distinct elements out of a list. -/
theorem exists_perm_pair {l : List Nat} {a b : Nat} (ha : a ∈ l) (hb : b ∈ l) (hne : a ≠ b) :
    ∃ rest, l.Perm (a :: b :: rest) := by
  obtain ⟨l1, hl1⟩ := exists_perm_cons_of_mem ha
  have hb1 : b ∈ a :: l1 := hl1.subset hb
  rcases List.mem_cons.mp hb1 with rfl | hb'
  · exact absurd rfl hne
  · obtain ⟨rest, hrest⟩ := exists_perm_cons_of_mem hb'
    exact ⟨rest, hl1.trans (hrest.cons a)⟩

theorem list_sum_perm {c1 c2 : List Nat} (hp : c1.Perm c2) : c1.sum = c2.sum := by
  induction hp with
  | nil => rfl
  | cons a _ ih => simp [ih]
  | swap a b l => simp only [List.sum_cons]; omega
  | trans _ _ ih1 ih2 => exact Eq.trans ih1 ih2

theorem exists_not_of_not_forall_mem {α : Type} {P : α → Prop} [DecidablePred P] :
    ∀ {l : List α}, ¬ (∀ x ∈ l, P x) → ∃ x ∈ l, ¬ P x
  | [], h => absurd (fun _ hx => by cases hx) h
  | a :: as, h =>
    if ha : P a then
      have h' : ¬ (∀ x ∈ as, P x) := fun hall => h fun x hx =>
        match List.mem_cons.mp hx with
        | .inl rfl => ha
        | .inr hx' => hall x hx'
      let ⟨x, hx, hnx⟩ := exists_not_of_not_forall_mem h'
      ⟨x, List.mem_cons_of_mem a hx, hnx⟩
    else
      ⟨a, by simp, ha⟩

/-- Either `caps` contains two elements differing by at least 2, or `caps` is already
a permutation of `balanced caps.length caps.sum`. -/
theorem exists_gap_or_balanced (caps : List Nat) :
    (∃ a b rest, caps.Perm (a :: b :: rest) ∧ a + 2 ≤ b) ∨
    caps.Perm (balanced caps.length caps.sum) := by
  by_cases h : ∀ a ∈ caps, ∀ b ∈ caps, b ≤ a + 1
  · right
    cases caps with
    | nil => simp [balanced]
    | cons x xs =>
      let l := x :: xs
      have hne : l ≠ [] := by simp [l]
      let m := listMin l
      have hm_mem : m ∈ l := listMin_mem l hne
      have htwo : ∀ y ∈ l, y = m ∨ y = m + 1 := by
        intro y hy
        have h1 : m ≤ y := listMin_le l y hy
        have h2 : y ≤ m + 1 := h m hm_mem y hy
        omega
      have ⟨hperm, hcnt, hsum⟩ := perm_two_values m l htwo
      have hcm_pos : 0 < l.count m := List.count_pos_iff.mpr hm_mem
      have hlen_pos : 0 < l.length := by simp [l]
      have hk_lt : l.count (m + 1) < l.length := by omega
      have hdiv : l.sum / l.length = m := by
        rw [hsum, Nat.mul_add_div hlen_pos, Nat.div_eq_of_lt hk_lt, Nat.add_zero]
      have hmod : l.sum % l.length = l.count (m + 1) := by
        rw [hsum, Nat.mul_add_mod, Nat.mod_eq_of_lt hk_lt]
      have hlen0 : l.length ≠ 0 := by omega
      change l.Perm (balanced l.length l.sum)
      simp only [balanced, hlen0, ↓reduceIte, hdiv, hmod]
      have hsub : l.length - l.count (m + 1) = l.count m := by omega
      rw [hsub]
      exact hperm
  · left
    obtain ⟨a, ha, hna⟩ := exists_not_of_not_forall_mem h
    obtain ⟨b, hb, hnb⟩ := exists_not_of_not_forall_mem hna
    have hgap : a + 2 ≤ b := by omega
    obtain ⟨rest, hperm⟩ := exists_perm_pair ha hb (by omega)
    exact ⟨a, b, rest, hperm, hgap⟩

/-- Coefficient balancing theorem: for ANY cap tuple `caps` and ANY rank `r`,
`coeff caps r ≤ coeff (balanced caps.length caps.sum) r`. -/
theorem coeff_le_balanced (caps : List Nat) (r : Nat) :
    coeff caps r ≤ coeff (balanced caps.length caps.sum) r := by
  suffices ∀ S (cs : List Nat), sumSq cs ≤ S → coeff cs r ≤ coeff (balanced cs.length cs.sum) r from
    this (sumSq caps) caps (Nat.le_refl _)
  intro S
  induction S with
  | zero =>
    intro cs hsq
    rcases exists_gap_or_balanced cs with ⟨a, b, rest, hperm, hgap⟩ | hbal
    · have hlt := sumSq_balance_lt hgap rest
      rw [← sumSq_perm hperm] at hlt
      omega
    · exact Nat.le_of_eq (coeff_perm hbal r)
  | succ S ih =>
    intro cs hsq
    rcases exists_gap_or_balanced cs with ⟨a, b, rest, hperm, hgap⟩ | hbal
    · have hlen : ((a + 1) :: (b - 1) :: rest).length = cs.length := by
        simpa using hperm.length_eq.symm
      have hsum : ((a + 1) :: (b - 1) :: rest).sum = cs.sum := by
        have hp := list_sum_perm hperm
        simp only [List.sum_cons] at hp ⊢
        omega
      have hsq' : sumSq ((a + 1) :: (b - 1) :: rest) ≤ S := by
        have hlt := sumSq_balance_lt hgap rest
        rw [← sumSq_perm hperm] at hlt
        omega
      have hstep : coeff cs r ≤ coeff ((a + 1) :: (b - 1) :: rest) r := by
        rw [coeff_perm hperm r]
        exact coeff_balance_step hgap rest r
      have hrec := ih ((a + 1) :: (b - 1) :: rest) hsq'
      rw [hlen, hsum] at hrec
      exact Nat.le_trans hstep hrec
    · exact Nat.le_of_eq (coeff_perm hbal r)

/-! ## Section 3: Extension and Complementation -/

/-- Coordinate-wise complement `w ↦ caps - w` within a product `InProd caps`. -/
def complement : List Nat → List Nat → List Nat
  | [], _ => []
  | _, [] => []
  | a :: cs, x :: ws => (a - x) :: complement cs ws

theorem complement_inProd {caps w : List Nat} (hw : InProd caps w) :
    InProd caps (complement caps w) := by
  induction hw with
  | nil => exact .nil
  | cons hle _ ih => exact .cons (Nat.sub_le _ _) ih

theorem complement_sum {caps w : List Nat} (hw : InProd caps w) :
    (complement caps w).sum = caps.sum - w.sum := by
  induction hw with
  | nil => rfl
  | @cons a x cs ws hle hws ih =>
    have hsum := hws.sum_le
    simp only [complement, List.sum_cons, ih]
    omega

theorem complement_involutive {caps w : List Nat} (hw : InProd caps w) :
    complement caps (complement caps w) = w := by
  induction hw with
  | nil => rfl
  | @cons a x cs ws hle _ ih =>
    simp only [complement, ih]
    have h : a - (a - x) = x := by omega
    rw [h]

theorem complement_forward {caps x y : List Nat}
    (hx : InProd caps x) (hy : InProd caps y) (hf : Forward x y) :
    Forward (complement caps y) (complement caps x) := by
  induction hx generalizing y with
  | nil =>
    cases hy
    exact .nil
  | @cons a x0 cs xs hxa hxs ih =>
    cases hy with
    | @cons _ y0 _ ys hya hys =>
      cases hf with
      | cons hxy hf' =>
        exact .cons (by omega) (ih hys hf')

theorem nodup_map_on {α β : Type} {f : α → β} :
    ∀ {l : List α}, l.Nodup → (∀ x ∈ l, ∀ y ∈ l, f x = f y → x = y) → (l.map f).Nodup
  | [], _, _ => List.nodup_nil
  | a :: as, hnd, hinj => by
    rw [List.nodup_cons] at hnd
    simp only [List.map_cons, List.nodup_cons]
    refine ⟨?_, nodup_map_on hnd.2 (fun x hx y hy h => hinj x (List.mem_cons_of_mem a hx) y (List.mem_cons_of_mem a hy) h)⟩
    intro hmem
    rcases List.mem_map.mp hmem with ⟨x, hx, hfx⟩
    have hxa : x = a := hinj x (List.mem_cons_of_mem a hx) a (by simp) hfx
    subst hxa
    exact hnd.1 hx

theorem complement_antichain {caps : List Nat} {A : List (List Nat)}
    (hA : Antichain A) (hIn : ∀ x ∈ A, InProd caps x) :
    Antichain (A.map (complement caps)) := by
  refine ⟨nodup_map_on hA.1 ?_, ?_⟩
  · intro x hx y hy heq
    have h1 := complement_involutive (hIn x hx)
    have h2 := complement_involutive (hIn y hy)
    rw [← h1, heq, h2]
  · intro u hu v hv huv
    rcases List.mem_map.mp hu with ⟨x, hx, rfl⟩
    rcases List.mem_map.mp hv with ⟨y, hy, rfl⟩
    have hfx := hIn x hx
    have hfy := hIn y hy
    have hrev := complement_forward (complement_inProd hfx) (complement_inProd hfy) huv
    rw [complement_involutive hfx, complement_involutive hfy] at hrev
    have hxy := hA.2 y hy x hx hrev
    rw [hxy]

/-- Extend the first cap of a nonempty cap list by slack `d`. -/
def extendCaps : List Nat → Nat → List Nat
  | [], _ => []
  | a :: cs, d => (a + d) :: cs

theorem extendCaps_length (caps : List Nat) (d : Nat) :
    (extendCaps caps d).length = caps.length := by
  cases caps <;> simp [extendCaps]

theorem extendCaps_sum {caps : List Nat} (hne : 1 ≤ caps.length) (d : Nat) :
    (extendCaps caps d).sum = caps.sum + d := by
  cases caps with
  | nil => simp at hne
  | cons a cs => simp only [extendCaps, List.sum_cons]; omega

theorem extendCaps_forward (caps : List Nat) (d : Nat) :
    Forward caps (extendCaps caps d) := by
  cases caps with
  | nil => exact .nil
  | cons a cs => exact .cons (Nat.le_add_right a d) (Forward.refl cs)

/-- Nonempty feasible families force `caps.sum ≤ S + V`, can be oriented toward `min S V`
via complementation, and embed into an extended product `caps'` of sum `S + V`. -/
theorem feasible_orient_and_extend {caps : List Nat} {S V : Nat} {A : List (List Nat)}
    (hn : 1 ≤ caps.length) (hF : Feasible caps S V A) (hne : A ≠ []) :
    caps.sum ≤ S + V ∧
    ∃ caps' A',
      caps'.length = caps.length ∧
      caps'.sum = S + V ∧
      Forward caps caps' ∧
      Antichain A' ∧
      A'.length = A.length ∧
      (∀ x ∈ A', InProd caps' x ∧ x.sum ≤ min S V) := by
  -- Extract a witness word in `A` to bound `caps.sum ≤ S + V`.
  have hex : ∃ w, w ∈ A := by
    cases A with
    | nil => exact absurd rfl hne
    | cons w _ => exact ⟨w, by simp⟩
  obtain ⟨w0, hw0⟩ := hex
  have ⟨_, hw0_v, hw0_s⟩ := hF.2 w0 hw0
  have hsum_le : caps.sum ≤ S + V := by omega
  refine ⟨hsum_le, ?_⟩
  let caps' := extendCaps caps ((S + V) - caps.sum)
  have hlen' : caps'.length = caps.length := extendCaps_length caps _
  have hsum' : caps'.sum = S + V := by
    change (extendCaps caps ((S + V) - caps.sum)).sum = S + V
    rw [extendCaps_sum hn]
    omega
  have hfwd' : Forward caps caps' := extendCaps_forward caps _
  by_cases hSV : S < V
  · -- Orient via complementation so every word has rank ≤ S = min S V.
    refine ⟨caps', A.map (complement caps), hlen', hsum', hfwd',
      complement_antichain hF.1 (fun x hx => (hF.2 x hx).1), List.length_map _, ?_⟩
    intro y hy
    rcases List.mem_map.mp hy with ⟨x, hx, rfl⟩
    have ⟨hIn, _, hxS⟩ := hF.2 x hx
    refine ⟨(complement_inProd hIn).mono hfwd', ?_⟩
    rw [complement_sum hIn]
    omega
  · -- Already oriented toward V = min S V.
    refine ⟨caps', A, hlen', hsum', hfwd', hF.1, rfl, ?_⟩
    intro x hx
    have ⟨hIn, hxV, _⟩ := hF.2 x hx
    exact ⟨hIn.mono hfwd', by omega⟩

/-! ## Section 4: Rank-Word Enumerator and Attaining Antichain -/

/-- Exact list of all words in `InProd caps` with coordinate sum `r`. -/
def rankWords : List Nat → Nat → List (List Nat)
  | [], r => if r = 0 then [[]] else []
  | a :: caps, r =>
    (List.range (a + 1)).flatMap fun d =>
      if d ≤ r then (rankWords caps (r - d)).map (d :: ·) else []

theorem length_flatMap_range (f : Nat → List α) :
    ∀ a : Nat, ((List.range (a + 1)).flatMap f).length = sumUpTo (fun d => (f d).length) a
  | 0 => by simp [List.range_succ, sumUpTo]
  | a + 1 => by
    rw [List.range_succ, List.flatMap_append, List.length_append, length_flatMap_range f a]
    simp [sumUpTo]

theorem rankWords_mem : ∀ (caps : List Nat) (r : Nat) (w : List Nat),
    w ∈ rankWords caps r ↔ InProd caps w ∧ w.sum = r
  | [], r, w => by
    simp only [rankWords]
    constructor
    · intro h
      by_cases hr : r = 0
      · subst hr
        simp only [↓reduceIte, List.mem_singleton] at h
        subst h
        exact ⟨.nil, rfl⟩
      · simp [hr] at h
    · rintro ⟨hw, hsum⟩
      cases hw
      simp at hsum
      subst hsum
      simp
  | a :: caps, r, w => by
    simp only [rankWords, List.mem_flatMap, List.mem_range]
    constructor
    · rintro ⟨d, hd, hmem⟩
      by_cases hdr : d ≤ r
      · simp only [hdr, ↓reduceIte, List.mem_map] at hmem
        rcases hmem with ⟨ws, hws, rfl⟩
        have ⟨hIn, hsum⟩ := (rankWords_mem caps (r - d) ws).mp hws
        exact ⟨.cons (by omega) hIn, by simp only [List.sum_cons]; omega⟩
      · simp [hdr] at hmem
    · rintro ⟨hw, hsum⟩
      cases hw with
      | @cons _ d _ ws hda hws =>
        simp only [List.sum_cons] at hsum
        refine ⟨d, by omega, ?_⟩
        have hdr : d ≤ r := by omega
        simp only [hdr, ↓reduceIte, List.mem_map]
        exact ⟨ws, (rankWords_mem caps (r - d) ws).mpr ⟨hws, by omega⟩, rfl⟩

theorem nodup_append_iff {α : Type} :
    ∀ {l1 l2 : List α}, (l1 ++ l2).Nodup ↔ l1.Nodup ∧ l2.Nodup ∧ (∀ x ∈ l1, x ∉ l2)
  | [], l2 => by simp
  | a :: as, l2 => by
    simp only [List.cons_append, List.nodup_cons, List.mem_append, nodup_append_iff, not_or]
    constructor
    · rintro ⟨⟨hna1, hna2⟩, has, hl2, hdisj⟩
      refine ⟨⟨hna1, has⟩, hl2, fun x hx => ?_⟩
      rcases List.mem_cons.mp hx with rfl | hx'
      · exact hna2
      · exact hdisj x hx'
    · rintro ⟨⟨hna1, has⟩, hl2, hdisj⟩
      exact ⟨⟨hna1, hdisj a (by simp)⟩, has, hl2, fun x hx => hdisj x (List.mem_cons_of_mem a hx)⟩

theorem flatMap_eq_flatten_map {α β : Type} (f : α → List β) :
    ∀ (l : List α), l.flatMap f = (l.map f).flatten
  | [] => rfl
  | a :: as => by simp [List.flatMap_cons, List.map_cons, flatMap_eq_flatten_map f as]

theorem nodup_of_getElem_inj {α : Type} :
    ∀ {l : List α},
      (∀ i j (hi : i < l.length) (hj : j < l.length), l[i]'hi = l[j]'hj → i = j) →
      l.Nodup
  | [], _ => List.nodup_nil
  | a :: as, hinj => by
    rw [List.nodup_cons]
    refine ⟨?_, nodup_of_getElem_inj ?_⟩
    · intro hmem
      rcases List.getElem_of_mem hmem with ⟨j, hj, hjeq⟩
      have h0 : (a :: as)[0]'(by simp) = (a :: as)[j + 1]'(by simpa using hj) := hjeq.symm
      have := hinj 0 (j + 1) (by simp) (by simpa using hj) h0
      omega
    · intro i j hi hj heq
      have h1 : (a :: as)[i + 1]'(by simpa using hi) = (a :: as)[j + 1]'(by simpa using hj) := heq
      have := hinj (i + 1) (j + 1) (by simpa using hi) (by simpa using hj) h1
      omega

/-- `Nodup` characterization for flattened lists: every sublist is `Nodup` and
distinct indices are pairwise disjoint. -/
theorem nodup_flatten_iff {α : Type} :
    ∀ (ls : List (List α)),
      ls.flatten.Nodup ↔
      (∀ c ∈ ls, c.Nodup) ∧
      (∀ i j (hi : i < ls.length) (hj : j < ls.length),
        i ≠ j → ∀ x, x ∈ ls[i] → x ∉ ls[j])
  | [] => by simp
  | c :: cs => by
    simp only [List.flatten_cons, nodup_append_iff]
    rw [nodup_flatten_iff cs]
    constructor
    · rintro ⟨hc, ⟨hcs, hdisj⟩, hcross⟩
      refine ⟨?_, ?_⟩
      · intro d hd
        rcases List.mem_cons.mp hd with rfl | hd'
        · exact hc
        · exact hcs d hd'
      · intro i j hi hj hne x hxi hxj
        cases i with
        | zero =>
          cases j with
          | zero => exact hne rfl
          | succ j' =>
            simp only [List.getElem_cons_zero] at hxi
            simp only [List.getElem_cons_succ] at hxj
            have hj' : j' < cs.length := by simpa using hj
            have hmem : x ∈ cs.flatten := List.mem_flatten.mpr ⟨cs[j']'hj', List.getElem_mem hj', hxj⟩
            exact hcross x hxi hmem
        | succ i' =>
          cases j with
          | zero =>
            simp only [List.getElem_cons_succ] at hxi
            simp only [List.getElem_cons_zero] at hxj
            have hi' : i' < cs.length := by simpa using hi
            have hmem : x ∈ cs.flatten := List.mem_flatten.mpr ⟨cs[i']'hi', List.getElem_mem hi', hxi⟩
            exact hcross x hxj hmem
          | succ j' =>
            simp only [List.getElem_cons_succ] at hxi hxj
            exact hdisj i' j' (by simpa using hi) (by simpa using hj) (by omega) x hxi hxj
    · rintro ⟨hall, hdisj⟩
      refine ⟨hall c (by simp), ⟨fun d hd => hall d (List.mem_cons_of_mem c hd), ?_⟩, ?_⟩
      · intro i j hi hj hne x hxi hxj
        exact hdisj (i + 1) (j + 1) (by simpa using hi) (by simpa using hj) (by omega) x hxi hxj
      · intro x hxc hxf
        rcases List.mem_flatten.mp hxf with ⟨d, hd, hxd⟩
        rcases List.getElem_of_mem hd with ⟨j, hj, rfl⟩
        exact hdisj 0 (j + 1) (by simp) (by simpa using hj) (by omega) x hxc hxd

theorem rankWords_nodup : ∀ (caps : List Nat) (r : Nat), (rankWords caps r).Nodup
  | [], r => by
    simp only [rankWords]
    split <;> simp
  | a :: caps, r => by
    simp only [rankWords]
    rw [flatMap_eq_flatten_map]
    apply (nodup_flatten_iff _).mpr
    refine ⟨?_, ?_⟩
    · intro c hc
      rcases List.mem_map.mp hc with ⟨d, _, rfl⟩
      split
      · exact nodup_map_on (rankWords_nodup caps (r - d)) (fun _ _ _ _ h => List.cons.inj h |>.2)
      · exact List.nodup_nil
    · intro i j hi hj hne w hwi hwj
      simp only [List.length_map, List.length_range] at hi hj
      simp only [List.getElem_map, List.getElem_range] at hwi hwj
      split at hwi
      · rcases List.mem_map.mp hwi with ⟨ws1, _, rfl⟩
        split at hwj
        · rcases List.mem_map.mp hwj with ⟨ws2, _, heq⟩
          exact hne (List.cons.inj heq).1.symm
        · cases hwj
      · cases hwi

theorem rankWords_length : ∀ (caps : List Nat) (r : Nat),
    (rankWords caps r).length = coeff caps r
  | [], r => by
    simp only [rankWords, coeff]
    split <;> rfl
  | a :: caps, r => by
    simp only [rankWords, coeff]
    rw [length_flatMap_range]
    apply sumUpTo_congr
    intro d _
    split
    · simp [rankWords_length caps (r - d)]
    · rfl

theorem rankWords_antichain (caps : List Nat) (r : Nat) :
    Antichain (rankWords caps r) := by
  refine ⟨rankWords_nodup caps r, ?_⟩
  intro x hx y hy hxy
  have hxsum := ((rankWords_mem caps r x).mp hx).2
  have hysum := ((rankWords_mem caps r y).mp hy).2
  exact hxy.eq_of_sum_eq (by omega)

theorem rankWords_feasible_balanced {n S V : Nat} (hn : 1 ≤ n) :
    Feasible (balanced n (S + V)) S V (rankWords (balanced n (S + V)) V) := by
  refine ⟨rankWords_antichain _ _, ?_⟩
  intro x hx
  have ⟨hIn, hsum⟩ := (rankWords_mem _ _ _).mp hx
  have htsum : (balanced n (S + V)).sum = S + V := balanced_sum hn
  exact ⟨hIn, by omega, by omega⟩

/-! ## Section 5: Constructive Rectangle Peeling into Saturated Symmetric Chains (SCD) -/

/-- Extract the `k`-th peeled chain from the product of chain `c` and `{0, ..., b}`. -/
def peelStep (b : Nat) (c : List (List Nat)) (k : Nat) : List (List Nat) :=
  let a := c.length - 1
  (c.take (a - k + 1)).map (k :: ·) ++
  (List.range (b - k)).map (fun t => (k + 1 + t) :: c.getD (a - k) [])

/-- Peel the rectangle `c × {0, ..., b}` into `min (c.length - 1) b + 1` chains. -/
def peelChain (b : Nat) (c : List (List Nat)) : List (List (List Nat)) :=
  let a := c.length - 1
  (List.range (min a b + 1)).map (peelStep b c)

/-- Constructive symmetric chain decomposition of an arbitrary product `caps`. -/
def scd : List Nat → List (List (List Nat))
  | [] => [[[]]]
  | b :: cs => (scd cs).flatMap (peelChain b)

/-- A saturated symmetric chain in `InProd caps`. -/
structure SatSymChain (caps : List Nat) (c : List (List Nat)) : Prop where
  nonempty : 0 < c.length
  inProd : ∀ w ∈ c, InProd caps w
  step : ∀ i (h : i + 1 < c.length),
    Forward (c[i]'(Nat.lt_of_succ_lt h)) c[i + 1] ∧
    (c[i + 1]).sum = (c[i]'(Nat.lt_of_succ_lt h)).sum + 1
  symm : (c[0]'nonempty).sum + (c[c.length - 1]'(Nat.sub_lt nonempty (by decide))).sum = caps.sum

theorem SatSymChain.sum_getElem {caps : List Nat} {c : List (List Nat)} (hc : SatSymChain caps c) :
    ∀ i (hi : i < c.length), (c[i]'hi).sum = (c[0]'hc.nonempty).sum + i := by
  intro i
  induction i with
  | zero => intro _; simp
  | succ k ih =>
    intro hk
    have hstep := (hc.step k hk).2
    rw [hstep, ih (Nat.lt_of_succ_lt hk)]
    omega

theorem SatSymChain.forward_of_le {caps : List Nat} {c : List (List Nat)} (hc : SatSymChain caps c) :
    ∀ i j (hij : i ≤ j) (hj : j < c.length),
      Forward (c[i]'(Nat.lt_of_le_of_lt hij hj)) (c[j]'hj) := by
  intro i j hij hj
  induction j with
  | zero =>
    have hi : i = 0 := by omega
    subst hi
    exact Forward.refl _
  | succ k ih =>
    by_cases h : i = k + 1
    · subst h
      exact Forward.refl _
    · have hik : i ≤ k := by omega
      exact (ih hik (Nat.lt_of_succ_lt hj)).trans (hc.step k hj).1

theorem SatSymChain.comparable {caps : List Nat} {c : List (List Nat)} (hc : SatSymChain caps c)
    {x y : List Nat} (hx : x ∈ c) (hy : y ∈ c) :
    Forward x y ∨ Forward y x := by
  rcases List.getElem_of_mem hx with ⟨i, hi, rfl⟩
  rcases List.getElem_of_mem hy with ⟨j, hj, rfl⟩
  by_cases hij : i ≤ j
  · exact Or.inl (hc.forward_of_le i j hij hj)
  · exact Or.inr (hc.forward_of_le j i (by omega) hi)

theorem SatSymChain.getElem_inj {caps : List Nat} {c : List (List Nat)} (hc : SatSymChain caps c)
    {i j : Nat} (hi : i < c.length) (hj : j < c.length) (heq : c[i]'hi = c[j]'hj) : i = j := by
  have h1 := hc.sum_getElem i hi
  have h2 := hc.sum_getElem j hj
  rw [heq] at h1
  omega

theorem SatSymChain.nodup {caps : List Nat} {c : List (List Nat)} (hc : SatSymChain caps c) :
    c.Nodup :=
  nodup_of_getElem_inj (fun _ _ hi hj heq => hc.getElem_inj hi hj heq)

theorem SatSymChain.symm_arith {caps : List Nat} {c : List (List Nat)} (hc : SatSymChain caps c) :
    2 * (c[0]'hc.nonempty).sum + (c.length - 1) = caps.sum := by
  have h := hc.symm
  rw [hc.sum_getElem (c.length - 1) (Nat.sub_lt hc.nonempty (by decide))] at h
  omega

theorem peelStep_length {b k : Nat} {c : List (List Nat)} (hc : 0 < c.length) :
    (peelStep b c k).length = (c.length - 1 - k + 1) + (b - k) := by
  simp only [peelStep, List.length_append, List.length_map, List.length_take, List.length_range]
  have hmin : min (c.length - 1 - k + 1) c.length = c.length - 1 - k + 1 := by omega
  rw [hmin]

theorem getD_eq_getElem {α : Type} {l : List α} {i : Nat} (hi : i < l.length) (d : α) :
    l.getD i d = l[i]'hi := by
  simp [List.getD_eq_getElem?_getD, hi]

theorem peelStep_getElem_left {b k idx : Nat} {c : List (List Nat)}
    (hc : 0 < c.length) (hidx : idx < c.length - 1 - k + 1) :
    (peelStep b c k)[idx]'(by rw [peelStep_length hc]; omega) =
    k :: c[idx]'(by omega) := by
  have hlen1 : ((c.take (c.length - 1 - k + 1)).map (k :: ·)).length = c.length - 1 - k + 1 := by
    simp only [List.length_map, List.length_take]
    omega
  simp only [peelStep]
  rw [List.getElem_append_left (by omega)]
  simp only [List.getElem_map, List.getElem_take]

theorem peelStep_getElem_right {b k idx : Nat} {c : List (List Nat)}
    (hc : 0 < c.length)
    (hlo : c.length - 1 - k + 1 ≤ idx)
    (hhi : idx < (c.length - 1 - k + 1) + (b - k)) :
    (peelStep b c k)[idx]'(by rw [peelStep_length hc]; exact hhi) =
    (k + 1 + (idx - (c.length - 1 - k + 1))) :: c[c.length - 1 - k]'(by omega) := by
  have hlen1 : ((c.take (c.length - 1 - k + 1)).map (k :: ·)).length = c.length - 1 - k + 1 := by
    simp only [List.length_map, List.length_take]
    omega
  simp only [peelStep]
  rw [List.getElem_append_right (by omega)]
  simp only [List.getElem_map, List.getElem_range, hlen1, getD_eq_getElem (by omega : c.length - 1 - k < c.length)]

theorem peelStep_satSym {b k : Nat} {cs : List Nat} {c : List (List Nat)}
    (hc : SatSymChain cs c) (hk : k ≤ min (c.length - 1) b) :
    SatSymChain (b :: cs) (peelStep b c k) := by
  have hc_pos : 0 < c.length := hc.nonempty
  have hka : k ≤ c.length - 1 := Nat.le_trans hk (Nat.min_le_left _ _)
  have hkb : k ≤ b := Nat.le_trans hk (Nat.min_le_right _ _)
  have hlen : (peelStep b c k).length = (c.length - 1 - k + 1) + (b - k) :=
    peelStep_length hc_pos
  have hne : 0 < (peelStep b c k).length := by omega
  refine ⟨hne, ?_, ?_, ?_⟩
  · -- inProd
    intro w hw
    simp only [peelStep, List.mem_append, List.mem_map, List.mem_range] at hw
    rcases hw with ⟨u, hu, rfl⟩ | ⟨t, ht, rfl⟩
    · exact .cons hkb (hc.inProd u (List.mem_of_mem_take hu))
    · rw [getD_eq_getElem (by omega : c.length - 1 - k < c.length)]
      exact .cons (by omega) (hc.inProd _ (List.getElem_mem _))
  · -- step
    intro i hi
    have hi' : i + 1 < (c.length - 1 - k + 1) + (b - k) := by omega
    by_cases h1 : i + 1 < c.length - 1 - k + 1
    · rw [peelStep_getElem_left hc_pos (by omega),
          peelStep_getElem_left hc_pos h1]
      have hst := hc.step i (by omega)
      exact ⟨.cons (Nat.le_refl k) hst.1, by simp only [List.sum_cons, hst.2]; omega⟩
    · by_cases h2 : i < c.length - 1 - k + 1
      · -- Boundary crossing from Part 1 to Part 2.
        have hi_eq : i = c.length - 1 - k := by omega
        rw [peelStep_getElem_left hc_pos h2,
            peelStep_getElem_right hc_pos (by omega) hi']
        have hsub : i + 1 - (c.length - 1 - k + 1) = 0 := by omega
        simp only [hsub, Nat.add_zero]
        have hce : c[i]'(by omega) = c[c.length - 1 - k]'(by omega) := by congr 1
        rw [hce]
        exact ⟨.cons (by omega) (Forward.refl _), by simp only [List.sum_cons]; omega⟩
      · -- Within Part 2.
        rw [peelStep_getElem_right hc_pos (by omega) (by omega),
            peelStep_getElem_right hc_pos (by omega) hi']
        have hinc : k + 1 + (i + 1 - (c.length - 1 - k + 1)) =
            (k + 1 + (i - (c.length - 1 - k + 1))) + 1 := by omega
        rw [hinc]
        exact ⟨.cons (by omega) (Forward.refl _), by simp only [List.sum_cons]; omega⟩
  · -- symm
    have h0 : (peelStep b c k)[0]'hne = k :: c[0]'hc_pos :=
      peelStep_getElem_left hc_pos (by omega)
    rw [h0]
    have hlast_idx : (peelStep b c k).length - 1 = (c.length - 1 - k) + (b - k) := by omega
    by_cases hkb_eq : k = b
    · -- No Part 2 elements; last element is at end of Part 1.
      have hlast : (peelStep b c k)[(peelStep b c k).length - 1]'(Nat.sub_lt hne (by decide)) =
          k :: c[c.length - 1 - k]'(by omega) := by
        have hstep := peelStep_getElem_left hc_pos (b := b) (k := k) (idx := (peelStep b c k).length - 1) (by omega)
        have hidx_eq : (peelStep b c k).length - 1 = c.length - 1 - k := by omega
        rw [hstep]
        congr 1
        congr 1
      rw [hlast]
      simp only [List.sum_cons]
      rw [hc.sum_getElem (c.length - 1 - k) (by omega)]
      have hsym := hc.symm_arith
      omega
    · -- Last element is at end of Part 2.
      have hlast : (peelStep b c k)[(peelStep b c k).length - 1]'(Nat.sub_lt hne (by decide)) =
          b :: c[c.length - 1 - k]'(by omega) := by
        have := peelStep_getElem_right hc_pos (b := b) (k := k) (idx := (peelStep b c k).length - 1) (by omega) (by omega)
        have hval : k + 1 + ((peelStep b c k).length - 1 - (c.length - 1 - k + 1)) = b := by omega
        simpa [hval] using this
      rw [hlast]
      simp only [List.sum_cons]
      rw [hc.sum_getElem (c.length - 1 - k) (by omega)]
      have hsym := hc.symm_arith
      omega

/-- Key rectangle-peeling uniqueness lemma: within `peelChain b c`, the word `x :: c[i]`
can belong ONLY to chain index `k = min x (c.length - 1 - i)`. -/
theorem mem_peelStep_eq_min {cs : List Nat} {c : List (List Nat)} {b k x i : Nat}
    (hc : SatSymChain cs c) (hk : k ≤ min (c.length - 1) b) (hi : i < c.length)
    (hmem : x :: c[i]'hi ∈ peelStep b c k) :
    k = min x (c.length - 1 - i) := by
  have hka : k ≤ c.length - 1 := Nat.le_trans hk (Nat.min_le_left _ _)
  simp only [peelStep, List.mem_append, List.mem_map, List.mem_range] at hmem
  rcases hmem with ⟨u, hu, heq⟩ | ⟨t, ht, heq⟩
  · have ⟨hxk, huc⟩ := List.cons.inj heq
    subst hxk
    rcases List.getElem_of_mem hu with ⟨j, hj, hju⟩
    have hj_len : j < c.length - 1 - k + 1 := by
      simp only [List.length_take] at hj; omega
    have hj_c : j < c.length := by omega
    simp only [List.getElem_take] at hju
    have hij : j = i := hc.getElem_inj hj_c hi (hju.trans huc)
    omega
  · have ⟨hxt, huc⟩ := List.cons.inj heq
    rw [getD_eq_getElem (by omega : c.length - 1 - k < c.length)] at huc
    have hij : c.length - 1 - k = i := hc.getElem_inj (by omega) hi huc
    omega

/-- For a single valid chain `c`, `peelChain b c` partitions `{0..b} × c` with no duplicates. -/
theorem peelChain_partition {cs : List Nat} {c : List (List Nat)} {b : Nat}
    (hc : SatSymChain cs c) :
    (peelChain b c).flatten.Nodup ∧
    (∀ w, w ∈ (peelChain b c).flatten ↔ ∃ x ≤ b, ∃ u ∈ c, w = x :: u) := by
  refine ⟨?_, ?_⟩
  · apply (nodup_flatten_iff _).mpr
    refine ⟨?_, ?_⟩
    · intro ch hch
      simp only [peelChain, List.mem_map, List.mem_range] at hch
      rcases hch with ⟨k, hk, rfl⟩
      exact (peelStep_satSym hc (by omega)).nodup
    · intro k1 k2 hk1 hk2 hne w hw1 hw2
      simp only [peelChain, List.length_map, List.length_range] at hk1 hk2
      simp only [peelChain, List.getElem_map, List.getElem_range] at hw1 hw2
      -- Write `w = x :: c[i]`.
      have hc_pos : 0 < c.length := hc.nonempty
      have hdecomp : ∃ (x : Nat) (i : Nat) (hi : i < c.length), w = x :: c[i]'hi := by
        simp only [peelStep, List.mem_append, List.mem_map, List.mem_range] at hw1
        rcases hw1 with ⟨u, hu, rfl⟩ | ⟨t, _, rfl⟩
        · rcases List.getElem_of_mem (List.mem_of_mem_take hu) with ⟨i, hi, rfl⟩
          exact ⟨k1, i, hi, rfl⟩
        · rw [getD_eq_getElem (by omega : c.length - 1 - k1 < c.length)]
          exact ⟨k1 + 1 + t, c.length - 1 - k1, by omega, rfl⟩
      rcases hdecomp with ⟨x, i, hi, rfl⟩
      have e1 := mem_peelStep_eq_min hc (by omega) hi hw1
      have e2 := mem_peelStep_eq_min hc (by omega) hi hw2
      omega
  · intro w
    have hc_pos : 0 < c.length := hc.nonempty
    simp only [List.mem_flatten, peelChain, List.mem_map, List.mem_range]
    constructor
    · rintro ⟨_, ⟨k, hk, rfl⟩, hw⟩
      simp only [peelStep, List.mem_append, List.mem_map, List.mem_range] at hw
      rcases hw with ⟨u, hu, rfl⟩ | ⟨t, ht, rfl⟩
      · exact ⟨k, by omega, u, List.mem_of_mem_take hu, rfl⟩
      · rw [getD_eq_getElem (by omega : c.length - 1 - k < c.length)]
        exact ⟨k + 1 + t, by omega, c[c.length - 1 - k]'(by omega), List.getElem_mem _, rfl⟩
    · rintro ⟨x, hxb, u, hu, rfl⟩
      rcases List.getElem_of_mem hu with ⟨i, hi, rfl⟩
      let k := min x (c.length - 1 - i)
      have hk : k < min (c.length - 1) b + 1 := by omega
      refine ⟨peelStep b c k, ⟨k, hk, rfl⟩, ?_⟩
      simp only [peelStep, List.mem_append, List.mem_map, List.mem_range]
      by_cases hxi : x ≤ c.length - 1 - i
      · left
        have hkx : k = x := by omega
        refine ⟨c[i]'hi, ?_, by rw [hkx]⟩
        have htake : (c.take (c.length - 1 - k + 1))[i]'(by simp [List.length_take]; omega) = c[i]'hi := by
          simp [List.getElem_take]
        rw [← htake]
        exact List.getElem_mem _
      · right
        have hka : k = c.length - 1 - i := by omega
        refine ⟨x - (k + 1), by omega, ?_⟩
        rw [getD_eq_getElem (by omega : c.length - 1 - k < c.length)]
        have h1 : k + 1 + (x - (k + 1)) = x := by omega
        have h2 : c.length - 1 - k = i := by omega
        simp only [h1, h2]

theorem flatten_flatMap {α : Type} (f : α → List (List β)) :
    ∀ (l : List α), (l.flatMap f).flatten = (l.map (fun a => (f a).flatten)).flatten
  | [] => rfl
  | a :: as => by
    simp only [List.flatMap_cons, List.flatten_append, List.map_cons, List.flatten_cons,
               flatten_flatMap f as]

/-- Master SCD theorem: for arbitrary `caps : List Nat`, `scd caps` consists exclusively of
saturated symmetric chains that partition `InProd caps` with no duplicates. -/
theorem scd_properties : ∀ (caps : List Nat),
    (∀ c ∈ scd caps, SatSymChain caps c) ∧
    (scd caps).flatten.Nodup ∧
    (∀ w, w ∈ (scd caps).flatten ↔ InProd caps w)
  | [] => by
    refine ⟨?_, ?_, ?_⟩
    · intro c hc
      simp only [scd, List.mem_singleton] at hc
      subst hc
      refine ⟨by decide, ?_, ?_, ?_⟩
      · intro w hw
        simp only [List.mem_singleton] at hw
        subst hw
        exact .nil
      · intro i hi; simp at hi
      · rfl
    · simp [scd]
    · intro w
      simp only [scd, List.flatten_cons, List.flatten_nil, List.append_nil, List.mem_singleton]
      constructor
      · rintro rfl; exact .nil
      · intro hw; cases hw; rfl
  | b :: cs => by
    have ⟨hSat, hNodup, hMem⟩ := scd_properties cs
    refine ⟨?_, ?_, ?_⟩
    · -- Every chain in `scd (b :: cs)` is a `SatSymChain (b :: cs)`.
      intro ch hch
      simp only [scd, List.mem_flatMap] at hch
      rcases hch with ⟨c, hc, hch'⟩
      simp only [peelChain, List.mem_map, List.mem_range] at hch'
      rcases hch' with ⟨k, hk, rfl⟩
      exact peelStep_satSym (hSat c hc) (by omega)
    · -- Flatten is `Nodup`.
      simp only [scd]
      rw [flatten_flatMap]
      apply (nodup_flatten_iff _).mpr
      have ⟨_, hdisj⟩ := (nodup_flatten_iff (scd cs)).mp hNodup
      refine ⟨?_, ?_⟩
      · intro blk hblk
        rcases List.mem_map.mp hblk with ⟨c, hc, rfl⟩
        exact (peelChain_partition (hSat c hc)).1
      · intro i j hi hj hne w hwi hwj
        simp only [List.length_map] at hi hj
        simp only [List.getElem_map] at hwi hwj
        rcases (peelChain_partition (hSat _ (List.getElem_mem hi))).2 w |>.mp hwi with ⟨x1, _, u1, hu1, rfl⟩
        rcases (peelChain_partition (hSat _ (List.getElem_mem hj))).2 (x1 :: u1) |>.mp hwj with ⟨x2, _, u2, hu2, heq⟩
        have hu_eq : u1 = u2 := (List.cons.inj heq).2
        subst hu_eq
        exact hdisj i j hi hj hne u1 hu1 hu2
    · -- Exact membership in `InProd (b :: cs)`.
      intro w
      simp only [scd]
      rw [flatten_flatMap, List.mem_flatten]
      constructor
      · rintro ⟨_, hm, hw⟩
        rcases List.mem_map.mp hm with ⟨c, hc, rfl⟩
        rcases (peelChain_partition (hSat c hc)).2 w |>.mp hw with ⟨x, hxb, u, hu, rfl⟩
        have huIn : InProd cs u := (hMem u).mp (List.mem_flatten.mpr ⟨c, hc, hu⟩)
        exact .cons hxb huIn
      · intro hw
        cases hw with
        | @cons _ x _ u hxb huIn =>
          rcases List.mem_flatten.mp ((hMem u).mpr huIn) with ⟨c, hc, hu⟩
          refine ⟨(peelChain b c).flatten, List.mem_map.mpr ⟨c, hc, rfl⟩, ?_⟩
          exact (peelChain_partition (hSat c hc)).2 (x :: u) |>.mpr ⟨x, hxb, u, hu, rfl⟩

/-- Partition uniqueness: every word `w` with `InProd caps w` belongs to a unique chain
in `scd caps` (both by list index and by chain equality). -/
theorem scd_unique_chain (caps : List Nat) :
    ∀ {w : List Nat}, InProd caps w →
      ∃ c ∈ scd caps, w ∈ c ∧ ∀ c' ∈ scd caps, w ∈ c' → c' = c := by
  have ⟨_, hNodup, hMem⟩ := scd_properties caps
  have ⟨_, hdisj⟩ := (nodup_flatten_iff (scd caps)).mp hNodup
  intro w hw
  rcases List.mem_flatten.mp ((hMem w).mpr hw) with ⟨c, hc, hwc⟩
  refine ⟨c, hc, hwc, ?_⟩
  intro c' hc' hwc'
  rcases List.getElem_of_mem hc with ⟨i, hi, rfl⟩
  rcases List.getElem_of_mem hc' with ⟨j, hj, rfl⟩
  by_cases hij : i = j
  · subst hij; rfl
  · exact absurd hwc (hdisj j i hj hi (Ne.symm hij) w hwc')

/-- Index-level pairwise disjointness of chains in `scd caps`. -/
theorem scd_disjoint_indices (caps : List Nat) {i j : Nat}
    (hi : i < (scd caps).length) (hj : j < (scd caps).length)
    {w : List Nat} (hwi : w ∈ (scd caps)[i]'hi) (hwj : w ∈ (scd caps)[j]'hj) :
    i = j := by
  have ⟨_, hNodup, _⟩ := scd_properties caps
  have ⟨_, hdisj⟩ := (nodup_flatten_iff (scd caps)).mp hNodup
  by_cases hij : i = j
  · exact hij
  · exact absurd hwj (hdisj i j hi hj hij w hwi)

/-- The list of chains `scd caps` itself has no duplicate chains. -/
theorem scd_nodup (caps : List Nat) : (scd caps).Nodup := by
  have ⟨hSat, _, _⟩ := scd_properties caps
  apply nodup_of_getElem_inj
  intro i j hi hj heq
  have hne : 0 < ((scd caps)[i]'hi).length := (hSat _ (List.getElem_mem hi)).nonempty
  have hw_i : ((scd caps)[i]'hi)[0]'hne ∈ (scd caps)[i]'hi := List.getElem_mem hne
  have hw_j : ((scd caps)[i]'hi)[0]'hne ∈ (scd caps)[j]'hj := by rw [← heq]; exact hw_i
  exact scd_disjoint_indices caps hi hj hw_i hw_j

/-- Rank crossing: when `2 * m ≤ caps.sum`, every chain in `scd caps` containing a word of
rank `≤ m` contains a unique word of exact rank `m`. -/
theorem scd_rank_crossing {caps : List Nat} {c : List (List Nat)} {m : Nat}
    (hc : SatSymChain caps c) (hm : 2 * m ≤ caps.sum)
    (hlo : ∃ x ∈ c, x.sum ≤ m) :
    ∃ y ∈ c, y.sum = m ∧ ∀ y' ∈ c, y'.sum = m → y' = y := by
  rcases hlo with ⟨x, hx, hxm⟩
  rcases List.getElem_of_mem hx with ⟨idx, hidx, rfl⟩
  have hxsum := hc.sum_getElem idx hidx
  have hsym := hc.symm_arith
  let lo := (c[0]'hc.nonempty).sum
  have hlo_le : lo ≤ m := by omega
  have hm_lt : m - lo < c.length := by omega
  refine ⟨c[m - lo]'hm_lt, List.getElem_mem hm_lt, ?_, ?_⟩
  · rw [hc.sum_getElem (m - lo) hm_lt]
    omega
  · intro y' hy' hysum
    rcases List.getElem_of_mem hy' with ⟨j, hj, rfl⟩
    have hj_sum := hc.sum_getElem j hj
    have hjeq : j = m - lo := by omega
    subst hjeq
    rfl

/-- Pigeonhole principle for duplicate-free lists. -/
theorem nodup_length_le_of_subset {α : Type} :
    ∀ {l1 l2 : List α}, l1.Nodup → (∀ x ∈ l1, x ∈ l2) → l1.length ≤ l2.length
  | [], _, _, _ => Nat.zero_le _
  | a :: as, l2, hnd, hsub => by
    rw [List.nodup_cons] at hnd
    have ha : a ∈ l2 := hsub a (by simp)
    obtain ⟨l2', hp⟩ := exists_perm_cons_of_mem ha
    have hsub' : ∀ x ∈ as, x ∈ l2' := by
      intro x hx
      have hx2 : x ∈ a :: l2' := hp.subset (hsub x (List.mem_cons_of_mem a hx))
      rcases List.mem_cons.mp hx2 with rfl | hx'
      · exact absurd hx hnd.1
      · exact hx'
    have ih := nodup_length_le_of_subset hnd.2 hsub'
    have hlen : l2.length = l2'.length + 1 := by simpa using hp.length_eq
    simp only [List.length_cons]
    omega

/-- Computable projection of a word `x` onto the rank-`m` word of its unique SCD chain. -/
def scdProject (caps : List Nat) (m : Nat) (x : List Nat) : List Nat :=
  match (scd caps).find? (fun c => decide (x ∈ c)) with
  | some c => c.getD (m - (c.getD 0 []).sum) []
  | none => []

theorem scdProject_spec {caps : List Nat} {m : Nat} {x : List Nat}
    (hx : InProd caps x) (hxm : x.sum ≤ m) (hm : 2 * m ≤ caps.sum) :
    ∃ c ∈ scd caps, x ∈ c ∧ scdProject caps m x ∈ c ∧
      InProd caps (scdProject caps m x) ∧ (scdProject caps m x).sum = m := by
  have ⟨hSat, _, _⟩ := scd_properties caps
  obtain ⟨c0, hc0, hxc0, _⟩ := scd_unique_chain caps hx
  have hfind_ne : (scd caps).find? (fun c => decide (x ∈ c)) ≠ none := by
    intro hnone
    have hall := List.find?_eq_none.mp hnone c0 hc0
    simp [hxc0] at hall
  cases hfind : (scd caps).find? (fun c => decide (x ∈ c)) with
  | none => exact absurd hfind hfind_ne
  | some c =>
    have hc_mem : c ∈ scd caps := List.mem_of_find?_eq_some hfind
    have hdec := List.find?_some hfind
    have hxc : x ∈ c := of_decide_eq_true hdec
    have hcSat := hSat c hc_mem
    rcases List.getElem_of_mem hxc with ⟨idx, hidx, hxe⟩
    have hxsum := hcSat.sum_getElem idx hidx
    rw [hxe] at hxsum
    have hsym := hcSat.symm_arith
    have h0 : c.getD 0 [] = c[0]'hcSat.nonempty := getD_eq_getElem hcSat.nonempty []
    have hlo_le : (c[0]'hcSat.nonempty).sum ≤ m := by omega
    have hm_lt : m - (c[0]'hcSat.nonempty).sum < c.length := by omega
    have hproj : scdProject caps m x = c[m - (c[0]'hcSat.nonempty).sum]'hm_lt := by
      simp only [scdProject, hfind, h0]
      exact getD_eq_getElem hm_lt []
    refine ⟨c, hc_mem, hxc, ?_, ?_, ?_⟩
    · rw [hproj]; exact List.getElem_mem hm_lt
    · rw [hproj]; exact hcSat.inProd _ (List.getElem_mem hm_lt)
    · rw [hproj, hcSat.sum_getElem _ hm_lt]; omega

/-- SCD upper bound: any antichain in `InProd caps` with ranks `≤ m` (where `2 * m ≤ caps.sum`)
has size at most `coeff caps m`. -/
theorem scd_antichain_bound {caps : List Nat} {m : Nat} {A : List (List Nat)}
    (hA : Antichain A) (hIn : ∀ x ∈ A, InProd caps x ∧ x.sum ≤ m)
    (hm : 2 * m ≤ caps.sum) :
    A.length ≤ coeff caps m := by
  have ⟨hSat, _, _⟩ := scd_properties caps
  have hinj : ∀ x ∈ A, ∀ y ∈ A, scdProject caps m x = scdProject caps m y → x = y := by
    intro x hx y hy heq
    obtain ⟨cx, hcx_mem, hxcx, hpx_cx, hpx_in, _⟩ := scdProject_spec (hIn x hx).1 (hIn x hx).2 hm
    obtain ⟨cy, hcy_mem, hycy, hpy_cy, _, _⟩ := scdProject_spec (hIn y hy).1 (hIn y hy).2 hm
    rw [← heq] at hpy_cy
    obtain ⟨c0, _, _, huniq⟩ := scd_unique_chain caps hpx_in
    have hcx_eq : cx = c0 := huniq cx hcx_mem hpx_cx
    have hcy_eq : cy = c0 := huniq cy hcy_mem hpy_cy
    subst hcx_eq
    rw [hcy_eq] at hycy
    have hcomp := (hSat cx hcx_mem).comparable hxcx hycy
    rcases hcomp with hxy | hyx
    · exact hA.2 x hx y hy hxy
    · exact (hA.2 y hy x hx hyx).symm
  have hnodup : (A.map (scdProject caps m)).Nodup := nodup_map_on hA.1 hinj
  have hsub : ∀ w ∈ A.map (scdProject caps m), w ∈ rankWords caps m := by
    intro w hw
    rcases List.mem_map.mp hw with ⟨x, hx, rfl⟩
    obtain ⟨_, _, _, _, hp_in, hp_sum⟩ := scdProject_spec (hIn x hx).1 (hIn x hx).2 hm
    exact (rankWords_mem caps m _).mpr ⟨hp_in, hp_sum⟩
  have hle := nodup_length_le_of_subset hnodup hsub
  rw [List.length_map, rankWords_length] at hle
  exact hle

/-! ## Section 6: Main General Exact Joint Capacity Theorems -/

/-- Main upper bound: for ANY `n ≥ 1`, ANY `caps` of length `n`, and ANY feasible antichain `A`,
`A.length ≤ capacity n S V`. -/
theorem joint_capacity_upper (n S V : Nat) (hn : 1 ≤ n)
    (caps : List Nat) (hlen : caps.length = n)
    (A : List (List Nat)) (hF : Feasible caps S V A) :
    A.length ≤ capacity n S V := by
  by_cases hA : A = []
  · subst hA; exact Nat.zero_le _
  · have ⟨_, caps', A', hlen', hsum', _, hAnti', hAlen', hIn'⟩ :=
      feasible_orient_and_extend (by omega) hF hA
    have hhalf : 2 * min S V ≤ caps'.sum := by omega
    have h1 : A'.length ≤ coeff caps' (min S V) :=
      scd_antichain_bound hAnti' hIn' hhalf
    have h2 : coeff caps' (min S V) ≤ coeff (balanced caps'.length caps'.sum) (min S V) :=
      coeff_le_balanced caps' (min S V)
    rw [hlen', hlen, hsum'] at h2
    rw [hAlen'] at h1
    exact Nat.le_trans h1 h2

/-- Main attainability theorem: for ANY `n ≥ 1` and budgets `S, V`, there exist `caps` of
length `n` and a feasible antichain `A` of exact size `capacity n S V`. -/
theorem joint_capacity_attained (n S V : Nat) (hn : 1 ≤ n) :
    ∃ caps A, caps.length = n ∧ Feasible caps S V A ∧ A.length = capacity n S V := by
  refine ⟨balanced n (S + V), rankWords (balanced n (S + V)) V,
    balanced_length hn, rankWords_feasible_balanced hn, ?_⟩
  rw [rankWords_length, capacity_eq_verify n S V hn]

/-- Combined exact joint capacity theorem (upper bound + attainability). -/
theorem joint_capacity_exact (n S V : Nat) (hn : 1 ≤ n) :
    (∀ caps A, caps.length = n → Feasible caps S V A → A.length ≤ capacity n S V) ∧
    (∃ caps A, caps.length = n ∧ Feasible caps S V A ∧ A.length = capacity n S V) :=
  ⟨fun caps A hlen hF => joint_capacity_upper n S V hn caps hlen A hF,
   joint_capacity_attained n S V hn⟩

/-- Monotonicity of `capacity` in the signing budget `S`. -/
theorem capacity_mono_S {n S1 S2 V : Nat} (hn : 1 ≤ n) (hS : S1 ≤ S2) :
    capacity n S1 V ≤ capacity n S2 V := by
  obtain ⟨caps, A, hlen, hF, hAlen⟩ := joint_capacity_attained n S1 V hn
  have hF2 : Feasible caps S2 V A :=
    ⟨hF.1, fun x hx =>
      let ⟨hIn, hV, hS1⟩ := hF.2 x hx
      ⟨hIn, hV, Nat.le_trans hS1 hS⟩⟩
  rw [← hAlen]
  exact joint_capacity_upper n S2 V hn caps hlen A hF2

/-- Monotonicity of `capacity` in the verification budget `V`. -/
theorem capacity_mono_V {n S V1 V2 : Nat} (hn : 1 ≤ n) (hV : V1 ≤ V2) :
    capacity n S V1 ≤ capacity n S V2 := by
  obtain ⟨caps, A, hlen, hF, hAlen⟩ := joint_capacity_attained n S V1 hn
  have hF2 : Feasible caps S V2 A :=
    ⟨hF.1, fun x hx =>
      let ⟨hIn, hV1, hS⟩ := hF.2 x hx
      ⟨hIn, Nat.le_trans hV1 hV, hS⟩⟩
  rw [← hAlen]
  exact joint_capacity_upper n S V2 hn caps hlen A hF2

/-- Embedding a feasible antichain into a product extended with one zero-cap chain. -/
theorem feasible_zero_embed {caps : List Nat} {S V : Nat} {A : List (List Nat)}
    (hF : Feasible caps S V A) :
    Feasible (0 :: caps) S V (A.map (0 :: ·)) := by
  refine ⟨⟨nodup_map_on hF.1.1 (fun _ _ _ _ h => (List.cons.inj h).2), ?_⟩, ?_⟩
  · intro u hu v hv huv
    rcases List.mem_map.mp hu with ⟨x, hx, rfl⟩
    rcases List.mem_map.mp hv with ⟨y, hy, rfl⟩
    cases huv with
    | cons _ hxy => rw [hF.1.2 x hx y hy hxy]
  · intro u hu
    rcases List.mem_map.mp hu with ⟨x, hx, rfl⟩
    have ⟨hIn, hV, hS⟩ := hF.2 x hx
    refine ⟨.cons (Nat.le_refl 0) hIn, ?_, ?_⟩
    · simp only [List.sum_cons]; omega
    · simp only [List.sum_cons]; omega

/-- Dimension monotonicity via zero-cap embedding: `capacity n S V ≤ capacity (n + 1) S V`. -/
theorem capacity_mono_dim (n S V : Nat) (hn : 1 ≤ n) :
    capacity n S V ≤ capacity (n + 1) S V := by
  obtain ⟨caps, A, hlen, hF, hAlen⟩ := joint_capacity_attained n S V hn
  have hF' := feasible_zero_embed hF
  have hle := joint_capacity_upper (n + 1) S V (by omega) (0 :: caps) (by simp [hlen]) _ hF'
  rw [List.length_map, hAlen] at hle
  exact hle

/-- Dimension monotonicity for any `1 ≤ m ≤ n`. -/
theorem capacity_mono_dim_le {m n S V : Nat} (hm : 1 ≤ m) (hmn : m ≤ n) :
    capacity m S V ≤ capacity n S V := by
  induction hmn with
  | refl => exact Nat.le_refl _
  | @step k hmk ih => exact Nat.le_trans ih (capacity_mono_dim k S V (Nat.le_trans hm hmk))

/-- General upper bound over all dimensions `1 ≤ caps.length ≤ n`. -/
theorem joint_capacity_upper_le_dim (n S V : Nat)
    (caps : List Nat) (h1 : 1 ≤ caps.length) (h2 : caps.length ≤ n)
    (A : List (List Nat)) (hF : Feasible caps S V A) :
    A.length ≤ capacity n S V := by
  exact Nat.le_trans
    (joint_capacity_upper caps.length S V h1 caps rfl A hF)
    (capacity_mono_dim_le h1 h2)

/-! ## Section 7: Binomial Coefficients, Certified GIE Evaluator, and Stars-and-Bars Bound -/

/-- Binomial coefficient `choose n k` defined by Pascal's recurrence. -/
def choose : Nat → Nat → Nat
  | _, 0 => 1
  | 0, _ + 1 => 0
  | n + 1, k + 1 => choose n k + choose n (k + 1)

theorem choose_zero_right (n : Nat) : choose n 0 = 1 := by cases n <;> rfl

theorem choose_eq_zero_of_lt : ∀ {n k : Nat}, n < k → choose n k = 0
  | 0, 0, h => by omega
  | 0, _ + 1, _ => rfl
  | n + 1, 0, h => by omega
  | n + 1, k + 1, h => by
    simp only [choose, choose_eq_zero_of_lt (n := n) (k := k) (by omega),
               choose_eq_zero_of_lt (n := n) (k := k + 1) (by omega)]

theorem choose_self : ∀ n : Nat, choose n n = 1
  | 0 => rfl
  | n + 1 => by
    rw [choose, choose_self n, choose_eq_zero_of_lt (Nat.lt_succ_self n)]

theorem choose_one_right : ∀ n : Nat, choose n 1 = n
  | 0 => rfl
  | n + 1 => by simp [choose, choose_zero_right, choose_one_right n]; omega

/-- Absorption identity 1: `(k + 1) * choose (n + 1) (k + 1) = (n + 1) * choose n k`. -/
theorem choose_succ_mul : ∀ (n k : Nat),
    (k + 1) * choose (n + 1) (k + 1) = (n + 1) * choose n k
  | 0, 0 => rfl
  | 0, k + 1 => by simp [choose]
  | n + 1, 0 => by simp [choose_one_right, choose_zero_right]
  | n + 1, k + 1 => by
    have h1 := choose_succ_mul n k
    have h2 := choose_succ_mul n (k + 1)
    have hpas1 : choose (n + 2) (k + 2) = choose (n + 1) (k + 1) + choose (n + 1) (k + 2) := rfl
    have hpas2 : choose (n + 1) (k + 1) = choose n k + choose n (k + 1) := rfl
    rw [hpas1, Nat.mul_add]
    have hsplit : (k + 2) * choose (n + 1) (k + 1) =
        choose (n + 1) (k + 1) + (k + 1) * choose (n + 1) (k + 1) := by
      rw [Nat.succ_mul (k + 1)]; omega
    have hsplit2 : (n + 2) * choose (n + 1) (k + 1) =
        choose (n + 1) (k + 1) + (n + 1) * choose (n + 1) (k + 1) := by
      rw [Nat.succ_mul (n + 1)]; omega
    rw [hsplit, h1, h2, hsplit2, hpas2, Nat.mul_add]
    omega

/-- Absorption identity 2: `(k + 1) * choose n (k + 1) = choose n k * (n - k)`. -/
theorem choose_mul_sub : ∀ (n k : Nat),
    (k + 1) * choose n (k + 1) = choose n k * (n - k)
  | 0, _ => by simp [choose]
  | n + 1, 0 => by simp [choose_one_right, choose_zero_right]
  | n + 1, k + 1 => by
    by_cases hkn : k + 1 ≤ n + 1
    · rw [choose_succ_mul n (k + 1)]
      have hpas : choose (n + 1) (k + 1) = choose n k + choose n (k + 1) := rfl
      have h1 := choose_mul_sub n k
      have hsub : n + 1 - (k + 1) = n - k := by omega
      rw [hsub]
      conv => rhs; rw [hpas, Nat.add_mul, ← h1]
      have h2 : (k + 1) * choose n (k + 1) + choose n (k + 1) * (n - k) =
          (n + 1) * choose n (k + 1) := by
        rw [Nat.mul_comm (choose n (k + 1)) (n - k), ← Nat.add_mul]
        have : k + 1 + (n - k) = n + 1 := by omega
        rw [this]
      omega
    · have hsub : n + 1 - (k + 1) = 0 := by omega
      rw [hsub, Nat.mul_zero, choose_eq_zero_of_lt (by omega), Nat.mul_zero]

/-- Fast kernel-reducible binomial evaluator using GMP `Nat.mul` and `Nat.div`. -/
def chooseFast (n : Nat) : Nat → Nat
  | 0 => 1
  | k + 1 => (chooseFast n k * (n - k)) / (k + 1)

/-- Soundness of `chooseFast`: exact equality with Pascal's `choose`. -/
theorem chooseFast_eq_choose (n : Nat) : ∀ k : Nat, chooseFast n k = choose n k
  | 0 => (choose_zero_right n).symm
  | k + 1 => by
    simp only [chooseFast, chooseFast_eq_choose n k, ← choose_mul_sub n k]
    exact Nat.mul_div_right (choose n (k + 1)) (Nat.succ_pos k)

/-- Inclusive finite sum over `Int`. -/
def sumUpToInt (f : Nat → Int) : Nat → Int
  | 0 => f 0
  | k + 1 => sumUpToInt f k + f (k + 1)

theorem sumUpToInt_congr {f g : Nat → Int} {n : Nat} (h : ∀ i ≤ n, f i = g i) :
    sumUpToInt f n = sumUpToInt g n := by
  induction n with
  | zero => exact h 0 (Nat.le_refl 0)
  | succ k ih =>
    simp only [sumUpToInt, ih (fun i hi => h i (Nat.le_succ_of_le hi)), h (k + 1) (Nat.le_refl _)]

theorem sumUpToInt_ofNat (f : Nat → Nat) (n : Nat) :
    (sumUpTo f n : Int) = sumUpToInt (fun i => (f i : Int)) n := by
  induction n with
  | zero => rfl
  | succ k ih => simp [sumUpTo, sumUpToInt, ih]

theorem sumUpToInt_add (f g : Nat → Int) (n : Nat) :
    sumUpToInt (fun i => f i + g i) n = sumUpToInt f n + sumUpToInt g n := by
  induction n with
  | zero => rfl
  | succ k ih => simp only [sumUpToInt, ih]; omega

theorem sumUpToInt_sub (f g : Nat → Int) (n : Nat) :
    sumUpToInt (fun i => f i - g i) n = sumUpToInt f n - sumUpToInt g n := by
  induction n with
  | zero => rfl
  | succ k ih => simp only [sumUpToInt, ih]; omega

theorem sumUpToInt_mul_left (c : Int) (f : Nat → Int) (n : Nat) :
    sumUpToInt (fun i => c * f i) n = c * sumUpToInt f n := by
  induction n with
  | zero => rfl
  | succ k ih => simp only [sumUpToInt, ih, Int.mul_add]

theorem sumUpToInt_shift (f : Nat → Int) (n : Nat) :
    sumUpToInt f (n + 1) = f 0 + sumUpToInt (fun i => f (i + 1)) n := by
  induction n with
  | zero => rfl
  | succ k ih =>
    change sumUpToInt f (k + 1) + f (k + 2) = f 0 + (sumUpToInt (fun i => f (i + 1)) k + f (k + 2))
    rw [ih]; omega

theorem sumUpToInt_extend {f : Nat → Int} {m n : Nat} (hmn : m ≤ n)
    (hz : ∀ i, m < i → i ≤ n → f i = 0) :
    sumUpToInt f m = sumUpToInt f n := by
  induction n with
  | zero =>
    have hm : m = 0 := by omega
    subst hm; rfl
  | succ k ih =>
    by_cases hmk : m ≤ k
    · simp only [sumUpToInt]
      rw [← ih hmk (fun i h1 h2 => hz i h1 (Nat.le_succ_of_le h2)),
          hz (k + 1) (by omega) (Nat.le_refl _), Int.add_zero]
    · have hm : m = k + 1 := by omega
      subst hm; rfl

/-- Prefix-sum operator `(psum f) r = ∑_{j=0}^{r} f j`. -/
def psum (f : Nat → Int) : Nat → Int
  | 0 => f 0
  | r + 1 => psum f r + f (r + 1)

/-- Backward difference operator of step `w`. -/
def diff (w : Nat) (f : Nat → Int) (r : Nat) : Int :=
  f r - if w ≤ r then f (r - w) else 0

/-- Single-cap convolution step over `Int`. -/
def convStep (a : Nat) (f : Nat → Int) (r : Nat) : Int :=
  sumUpToInt (fun d => if d ≤ r then f (r - d) else 0) a

/-- Telescoping identity: single-cap convolution equals backward difference of prefix sum. -/
theorem convStep_eq_diff_psum (a : Nat) (f : Nat → Int) :
    ∀ r : Nat, convStep a f r = diff (a + 1) (psum f) r
  | 0 => by
    simp only [convStep, diff, psum]
    have hneq : ¬ (a + 1 ≤ 0) := by omega
    simp only [hneq, ↓reduceIte, Int.sub_zero]
    have hz : ∀ k, sumUpToInt (fun d => if d ≤ 0 then f (0 - d) else 0) k = f 0 := by
      intro k
      induction k with
      | zero => simp [sumUpToInt]
      | succ j ih =>
        have hnj : ¬ (j + 1 ≤ 0) := by omega
        simp only [sumUpToInt, ih, hnj, ↓reduceIte, Int.add_zero]
    exact hz a
  | r + 1 => by
    have ih := convStep_eq_diff_psum a f r
    -- Compare `convStep a f (r + 1)` with `convStep a f r`.
    have hrec : convStep a f (r + 1) =
        f (r + 1) + convStep a f r - if a + 1 ≤ r + 1 then f (r + 1 - (a + 1)) else 0 := by
      unfold convStep
      cases a with
      | zero =>
        have hsub0 : r + 1 - (0 + 1) = r := by omega
        simp only [sumUpToInt, Nat.zero_le, ↓reduceIte, Nat.sub_zero, Nat.zero_add,
                   Nat.succ_le_succ_iff, hsub0]
        omega
      | succ k =>
        rw [sumUpToInt_shift]
        simp only [Nat.zero_le, ↓reduceIte, Nat.sub_zero]
        have h1 : sumUpToInt (fun i => if i + 1 ≤ r + 1 then f (r + 1 - (i + 1)) else 0) k =
            sumUpToInt (fun i => if i ≤ r then f (r - i) else 0) k := by
          apply sumUpToInt_congr
          intro i _
          have hiff : i + 1 ≤ r + 1 ↔ i ≤ r := by omega
          have hsub : r + 1 - (i + 1) = r - i := by omega
          by_cases hi : i ≤ r
          · have hi' : i + 1 ≤ r + 1 := by omega
            simp [hi, hi', hsub]
          · have hi' : ¬ (i + 1 ≤ r + 1) := by omega
            simp [hi, hi']
        rw [h1]
        have hsplit : sumUpToInt (fun d => if d ≤ r then f (r - d) else 0) (k + 1) =
            sumUpToInt (fun d => if d ≤ r then f (r - d) else 0) k +
            (if k + 1 ≤ r then f (r - (k + 1)) else 0) := rfl
        rw [hsplit]
        by_cases hkr : k + 1 ≤ r
        · have hkr' : k + 2 ≤ r + 1 := by omega
          have hsub : r + 1 - (k + 2) = r - (k + 1) := by omega
          simp only [hkr, hkr', ↓reduceIte, hsub]
          omega
        · have hkr' : ¬ (k + 2 ≤ r + 1) := by omega
          simp only [hkr, hkr', ↓reduceIte]
          omega
    rw [hrec, ih]
    unfold diff
    simp only [psum]
    by_cases h1 : a + 1 ≤ r
    · have h2 : a + 1 ≤ r + 1 := by omega
      have hsub : r + 1 - (a + 1) = (r - (a + 1)) + 1 := by omega
      simp only [h1, h2, ↓reduceIte, hsub, psum]
      omega
    · by_cases h2 : a + 1 ≤ r + 1
      · have hsub : r + 1 - (a + 1) = 0 := by omega
        simp only [h1, h2, ↓reduceIte, hsub, psum]
        omega
      · simp only [h1, h2, ↓reduceIte]
        omega

/-- Prefix sum commutes with backward difference of any step `w`. -/
theorem psum_diff_comm (w : Nat) (f : Nat → Int) :
    ∀ r : Nat, psum (diff w f) r = diff w (psum f) r
  | 0 => by
    simp only [psum, diff]
    by_cases hw : w ≤ 0
    · have hw0 : w = 0 := by omega
      subst hw0; simp [psum]
    · simp [hw]
  | r + 1 => by
    simp only [psum, psum_diff_comm w f r, diff]
    by_cases h1 : w ≤ r
    · have h2 : w ≤ r + 1 := by omega
      have hsub : r + 1 - w = (r - w) + 1 := by omega
      simp only [h1, h2, ↓reduceIte, hsub, psum]
      omega
    · by_cases h2 : w ≤ r + 1
      · have hsub : r + 1 - w = 0 := by omega
        simp only [h1, h2, ↓reduceIte, hsub, psum]
        omega
      · simp only [h1, h2, ↓reduceIte]
        omega

/-- Iterated prefix sum. -/
def psumIter : Nat → (Nat → Int) → (Nat → Int)
  | 0, f => f
  | n + 1, f => psum (psumIter n f)

/-- Unit impulse `δ₀`. -/
def delta0 (r : Nat) : Int := if r = 0 then 1 else 0

/-- Hockey-stick identity via iterated prefix sum: `(psumIter (k + 1) delta0) r = choose (r + k) k`. -/
theorem psumIter_delta0 : ∀ (k r : Nat), psumIter (k + 1) delta0 r = (choose (r + k) k : Int)
  | 0, r => by
    induction r with
    | zero => rfl
    | succ m ih =>
      change psum (psumIter 0 delta0) m + delta0 (m + 1) = (choose (m + 1 + 0) 0 : Int)
      change psum (psumIter 0 delta0) m = (choose (m + 0) 0 : Int) at ih
      rw [ih]
      simp [delta0, choose_zero_right]
  | k + 1, r => by
    induction r with
    | zero =>
      change psum (psumIter (k + 1) delta0) 0 = (choose (0 + (k + 1)) (k + 1) : Int)
      rw [psum, psumIter_delta0 k 0]
      simp [choose_self]
    | succ m ih =>
      change psum (psumIter (k + 1) delta0) m + psumIter (k + 1) delta0 (m + 1) =
        (choose (m + 1 + (k + 1)) (k + 1) : Int)
      change psum (psumIter (k + 1) delta0) m = (choose (m + (k + 1)) (k + 1) : Int) at ih
      rw [ih, psumIter_delta0 k (m + 1)]
      have hadd : m + 1 + (k + 1) = (m + (k + 1)) + 1 := by omega
      have hadd2 : m + 1 + k = m + (k + 1) := by omega
      rw [hadd, hadd2]
      have hpas : choose ((m + (k + 1)) + 1) (k + 1) =
          choose (m + (k + 1)) k + choose (m + (k + 1)) (k + 1) := rfl
      rw [hpas]
      omega

/-- Iterated backward difference of step `w`. -/
def diffIter (w : Nat) : Nat → (Nat → Int) → (Nat → Int)
  | 0, f => f
  | m + 1, f => diff w (diffIter w m f)

/-- Apply a list of cap differences `a ↦ diff (a + 1)`. -/
def diffList : List Nat → (Nat → Int) → (Nat → Int)
  | [], f => f
  | a :: cs, f => diff (a + 1) (diffList cs f)

theorem psum_diffList_comm : ∀ (caps : List Nat) (f : Nat → Int) (r : Nat),
    psum (diffList caps f) r = diffList caps (psum f) r
  | [], _, _ => rfl
  | a :: cs, f, r => by
    simp only [diffList]
    rw [psum_diff_comm]
    unfold diff
    rw [psum_diffList_comm cs f r]
    split
    · rw [psum_diffList_comm cs f (r - (a + 1))]
    · rfl

theorem psum_congr {f g : Nat → Int} (h : ∀ r, f r = g r) : ∀ r, psum f r = psum g r
  | 0 => h 0
  | r + 1 => by simp only [psum, psum_congr h r, h (r + 1)]

theorem diff_congr {w : Nat} {f g : Nat → Int} (h : ∀ r, f r = g r) (r : Nat) :
    diff w f r = diff w g r := by
  unfold diff
  rw [h r]
  split
  · rw [h (r - w)]
  · rfl

theorem diffList_congr {caps : List Nat} {f g : Nat → Int} (h : ∀ r, f r = g r) :
    ∀ r, diffList caps f r = diffList caps g r := by
  induction caps with
  | nil => exact h
  | cons a cs ih => intro r; exact diff_congr ih r

theorem diffIter_congr {w m : Nat} {f g : Nat → Int} (h : ∀ r, f r = g r) :
    ∀ r, diffIter w m f r = diffIter w m g r := by
  induction m with
  | zero => exact h
  | succ k ih => intro r; exact diff_congr ih r

theorem diffList_append (c1 c2 : List Nat) (f : Nat → Int) (r : Nat) :
    diffList (c1 ++ c2) f r = diffList c1 (diffList c2 f) r := by
  induction c1 generalizing r with
  | nil => rfl
  | cons a cs ih =>
    simp only [List.cons_append, diffList]
    exact diff_congr ih r

theorem diffList_replicate (m q : Nat) (f : Nat → Int) (r : Nat) :
    diffList (List.replicate m q) f r = diffIter (q + 1) m f r := by
  induction m generalizing r with
  | zero => rfl
  | succ k ih =>
    simp only [List.replicate_succ, diffList, diffIter]
    exact diff_congr ih r

/-- Exact inclusion-exclusion bridge: `(coeff caps r : Int) = diffList caps (psumIter caps.length delta0) r`. -/
theorem coeff_eq_diffList_psumIter : ∀ (caps : List Nat) (r : Nat),
    (coeff caps r : Int) = diffList caps (psumIter caps.length delta0) r
  | [], r => by
    simp only [coeff, List.length_nil, diffList, psumIter, delta0]
    split <;> rfl
  | a :: cs, r => by
    have hstep : (coeff (a :: cs) r : Int) = convStep a (fun j => (coeff cs j : Int)) r := by
      simp only [coeff, convStep, sumUpToInt_ofNat]
      apply sumUpToInt_congr
      intro d _
      split <;> rfl
    rw [hstep, convStep_eq_diff_psum]
    have hcongr : ∀ j, (coeff cs j : Int) = diffList cs (psumIter cs.length delta0) j :=
      coeff_eq_diffList_psumIter cs
    rw [diff_congr (psum_congr hcongr)]
    rw [diff_congr (psum_diffList_comm cs (psumIter cs.length delta0))]
    rfl

/-- Binomial expansion of iterated backward difference `diffIter w m f r`. -/
theorem diffIter_eq_sum (w : Nat) : ∀ (m : Nat) (f : Nat → Int) (r : Nat),
    diffIter w m f r =
    sumUpToInt (fun i => (-1 : Int) ^ i * (choose m i : Int) *
      (if i * w ≤ r then f (r - i * w) else 0)) m
  | 0, f, r => by
    simp [diffIter, sumUpToInt, choose_zero_right]
  | m + 1, f, r => by
    simp only [diffIter, diff]
    rw [diffIter_eq_sum w m f r]
    let g : Nat → Int := fun i => if i * w ≤ r then f (r - i * w) else 0
    have hshift_term : (if w ≤ r then diffIter w m f (r - w) else 0) =
        sumUpToInt (fun i => (-1 : Int) ^ i * (choose m i : Int) * g (i + 1)) m := by
      by_cases hwr : w ≤ r
      · simp only [hwr, ↓reduceIte]
        rw [diffIter_eq_sum w m f (r - w)]
        apply sumUpToInt_congr
        intro i _
        have hcond : i * w ≤ r - w ↔ (i + 1) * w ≤ r := by
          rw [Nat.add_mul, Nat.one_mul]; omega
        have hsub : r - w - i * w = r - (i + 1) * w := by
          rw [Nat.add_mul, Nat.one_mul]; omega
        by_cases hi : (i + 1) * w ≤ r
        · have hi' : i * w ≤ r - w := hcond.mpr hi
          simp only [g, hi, hi', ↓reduceIte, hsub]
        · have hi' : ¬ (i * w ≤ r - w) := fun h => hi (hcond.mp h)
          simp only [g, hi, hi', ↓reduceIte]
      · simp only [hwr, ↓reduceIte]
        symm
        have hsum_zero : ∀ (h : Nat → Int) (n : Nat), (∀ i ≤ n, h i = 0) → sumUpToInt h n = 0 := by
          intro h n hz
          induction n with
          | zero => exact hz 0 (Nat.le_refl 0)
          | succ k ih =>
            simp only [sumUpToInt, ih (fun i hi => hz i (Nat.le_succ_of_le hi)),
                       hz (k + 1) (Nat.le_refl _), Int.add_zero]
        apply hsum_zero
        intro i _
        have hgt : ¬ ((i + 1) * w ≤ r) := by
          rw [Nat.add_mul, Nat.one_mul]; omega
        simp [g, hgt]
    rw [hshift_term]
    change sumUpToInt (fun i => (-1 : Int) ^ i * (choose m i : Int) * g i) m -
      sumUpToInt (fun i => (-1 : Int) ^ i * (choose m i : Int) * g (i + 1)) m =
      sumUpToInt (fun i => (-1 : Int) ^ i * (choose (m + 1) i : Int) * g i) (m + 1)
    cases m with
    | zero =>
      simp only [sumUpToInt, choose_zero_right, choose_self]
      have hpow0 : (-1 : Int) ^ 0 = 1 := rfl
      have hpow1 : (-1 : Int) ^ 1 = -1 := rfl
      rw [hpow0, hpow1]
      omega
    | succ k =>
      -- Peel `i = 0` from LHS1 and `i = k + 1` from LHS2, then combine middle terms via Pascal.
      rw [sumUpToInt_shift (fun i => (-1 : Int) ^ i * (choose (k + 1) i : Int) * g i) k]
      have h2 : sumUpToInt (fun i => (-1 : Int) ^ i * (choose (k + 1) i : Int) * g (i + 1)) (k + 1) =
          sumUpToInt (fun i => (-1 : Int) ^ i * (choose (k + 1) i : Int) * g (i + 1)) k +
          (-1 : Int) ^ (k + 1) * (choose (k + 1) (k + 1) : Int) * g (k + 2) := rfl
      rw [h2]
      rw [sumUpToInt_shift (fun i => (-1 : Int) ^ i * (choose (k + 2) i : Int) * g i) (k + 1)]
      have h3 : sumUpToInt (fun i => (-1 : Int) ^ (i + 1) * (choose (k + 2) (i + 1) : Int) * g (i + 1)) (k + 1) =
          sumUpToInt (fun i => (-1 : Int) ^ (i + 1) * (choose (k + 2) (i + 1) : Int) * g (i + 1)) k +
          (-1 : Int) ^ (k + 2) * (choose (k + 2) (k + 2) : Int) * g (k + 2) := rfl
      rw [h3]
      have hmid :
          sumUpToInt (fun i => (-1 : Int) ^ (i + 1) * (choose (k + 1) (i + 1) : Int) * g (i + 1)) k -
          sumUpToInt (fun i => (-1 : Int) ^ i * (choose (k + 1) i : Int) * g (i + 1)) k =
          sumUpToInt (fun i => (-1 : Int) ^ (i + 1) * (choose (k + 2) (i + 1) : Int) * g (i + 1)) k := by
        rw [← sumUpToInt_sub]
        apply sumUpToInt_congr
        intro i _
        have hpow : (-1 : Int) ^ (i + 1) = - ((-1 : Int) ^ i) := by
          rw [Int.pow_succ]; omega
        have hpas : (choose (k + 2) (i + 1) : Int) = (choose (k + 1) i : Int) + (choose (k + 1) (i + 1) : Int) := by
          simp only [choose]; omega
        rw [hpas, hpow]
        have heq1 : -(-1 : Int) ^ i * ((choose (k + 1) i : Int) + (choose (k + 1) (i + 1) : Int)) * g (i + 1) =
            -(-1 : Int) ^ i * (choose (k + 1) (i + 1) : Int) * g (i + 1) -
            (-1 : Int) ^ i * (choose (k + 1) i : Int) * g (i + 1) := by
          rw [Int.mul_add, Int.add_mul, Int.neg_mul, Int.neg_mul, Int.neg_mul, Int.neg_mul]
          omega
        exact heq1.symm
      have h0 : (-1 : Int) ^ 0 * (choose (k + 1) 0 : Int) * g 0 =
          (-1 : Int) ^ 0 * (choose (k + 2) 0 : Int) * g 0 := by
        simp [choose_zero_right]
      have hlast : -((-1 : Int) ^ (k + 1) * (choose (k + 1) (k + 1) : Int) * g (k + 2)) =
          (-1 : Int) ^ (k + 2) * (choose (k + 2) (k + 2) : Int) * g (k + 2) := by
        simp only [choose_self, Int.mul_one]
        have hpow : (-1 : Int) ^ (k + 2) = - ((-1 : Int) ^ (k + 1)) := by
          rw [Int.pow_succ]; omega
        rw [hpow, Int.neg_mul, Int.neg_mul]
      omega

/-! ### Stars-and-Bars Sign-Unbounded Projection Bound -/

/-- When every cap is at least `r`, the rank-`r` coefficient is the stars-and-bars
binomial coefficient `choose (r + n - 1) (n - 1)`. -/
theorem coeff_replicate_ge (n B r : Nat) (hn : 1 ≤ n) (hr : r ≤ B) :
    coeff (List.replicate n B) r = choose (r + n - 1) (n - 1) := by
  have h1 : (coeff (List.replicate n B) r : Int) =
      diffList (List.replicate n B) (psumIter n delta0) r := by
    have := coeff_eq_diffList_psumIter (List.replicate n B) r
    simpa [List.length_replicate] using this
  have hnoop : ∀ m f, diffList (List.replicate m B) f r = f r := by
    intro m f
    induction m with
    | zero => rfl
    | succ k ih =>
      simp only [List.replicate_succ, diffList, diff]
      have hgt : ¬ (B + 1 ≤ r) := by omega
      simp only [hgt, ↓reduceIte, Int.sub_zero]
      exact ih
  rw [hnoop n (psumIter n delta0)] at h1
  obtain ⟨k, rfl⟩ : ∃ k, n = k + 1 := ⟨n - 1, by omega⟩
  rw [psumIter_delta0 k r] at h1
  have hsub : r + (k + 1) - 1 = r + k := by omega
  have hsub2 : k + 1 - 1 = k := by omega
  rw [hsub, hsub2]
  exact Int.ofNat.inj h1

theorem list_sum_dropLast_le : ∀ (x : List Nat), x.dropLast.sum ≤ x.sum
  | [] => Nat.le_refl 0
  | [_] => Nat.zero_le _
  | a :: b :: xs => by
    have ih := list_sum_dropLast_le (b :: xs)
    simp only [List.dropLast_cons_of_ne_nil (by simp : b :: xs ≠ []), List.sum_cons] at ih ⊢
    omega

theorem list_dropLast_append_last : ∀ {x : List Nat}, x ≠ [] →
    ∃ a, x = x.dropLast ++ [a]
  | [], h => absurd rfl h
  | [a], _ => ⟨a, by simp⟩
  | a :: b :: xs, _ => by
    obtain ⟨c, hc⟩ := list_dropLast_append_last (x := b :: xs) (by simp)
    refine ⟨c, ?_⟩
    simp only [List.dropLast_cons_of_ne_nil (by simp : b :: xs ≠ []), List.cons_append]
    exact congrArg (a :: ·) hc

theorem mem_le_sum : ∀ {l : List Nat} {x : Nat}, x ∈ l → x ≤ l.sum
  | [], _, h => by cases h
  | a :: as, x, h => by
    rcases List.mem_cons.mp h with rfl | h'
    · simp only [List.sum_cons]; omega
    · have ih := mem_le_sum h'
      simp only [List.sum_cons]; omega

/-- Sign-unbounded stars-and-bars projection bound (dropping the last coordinate):
any antichain of length-`n` words (`1 ≤ n`) with coordinate sum `≤ V` has size at most
`choose (V + n - 1) (n - 1)`, independent of signing budget `S`. -/
theorem stars_and_bars_projection_bound (n V : Nat) (hn : 1 ≤ n)
    (A : List (List Nat)) (hA : Antichain A)
    (hV : ∀ x ∈ A, x.length = n ∧ x.sum ≤ V) :
    A.length ≤ choose (V + n - 1) (n - 1) := by
  let proj : List Nat → List Nat := fun x => x.dropLast ++ [V - x.dropLast.sum]
  have hinj : ∀ x ∈ A, ∀ y ∈ A, proj x = proj y → x = y := by
    intro x hx y hy hpeq
    have hxn : x ≠ [] := by intro h; have := (hV x hx).1; simp [h] at this; omega
    have hyn : y ≠ [] := by intro h; have := (hV y hy).1; simp [h] at this; omega
    have hdl : x.dropLast = y.dropLast := by
      have := congrArg List.dropLast hpeq
      simpa [proj] using this
    obtain ⟨a, hxa⟩ := list_dropLast_append_last hxn
    obtain ⟨b, hyb⟩ := list_dropLast_append_last hyn
    by_cases hab : a ≤ b
    · have hfwd : Forward x y := by
        rw [hxa, hyb, hdl]
        exact Forward.append (Forward.refl _) (.cons hab .nil)
      exact hA.2 x hx y hy hfwd
    · have hfwd : Forward y x := by
        rw [hxa, hyb, hdl]
        exact Forward.append (Forward.refl _) (.cons (by omega) .nil)
      exact (hA.2 y hy x hx hfwd).symm
  have hnodup : (A.map proj).Nodup := nodup_map_on hA.1 hinj
  have hsub : ∀ w ∈ A.map proj, w ∈ rankWords (List.replicate n V) V := by
    intro w hw
    rcases List.mem_map.mp hw with ⟨x, hx, rfl⟩
    have ⟨hxlen, hxsum⟩ := hV x hx
    have hdl_le : x.dropLast.sum ≤ V := Nat.le_trans (list_sum_dropLast_le x) hxsum
    have hlen : (proj x).length = n := by
      simp only [proj, List.length_append, List.length_dropLast, List.length_singleton, hxlen]
      omega
    have hsum : (proj x).sum = V := by
      simp only [proj, list_sum_append, List.sum_cons, List.sum_nil]
      omega
    have hIn : InProd (List.replicate n V) (proj x) :=
      InProd.replicate_of_le hlen (fun c hc => by have := mem_le_sum hc; omega)
    exact (rankWords_mem _ _ _).mpr ⟨hIn, hsum⟩
  have hle := nodup_length_le_of_subset hnodup hsub
  rw [List.length_map, rankWords_length, coeff_replicate_ge n V V hn (Nat.le_refl V)] at hle
  exact hle

/-- Corollary: any feasible antichain in a product of `n ≥ 1` chains satisfies the
sign-unbounded stars-and-bars bound `A.length ≤ choose (V + n - 1) (n - 1)`. -/
theorem feasible_stars_and_bars_bound (n S V : Nat) (hn : 1 ≤ n)
    (caps : List Nat) (hlen : caps.length = n)
    (A : List (List Nat)) (hF : Feasible caps S V A) :
    A.length ≤ choose (V + n - 1) (n - 1) :=
  stars_and_bars_projection_bound n V hn A hF.1 (fun x hx =>
    let ⟨hIn, hxV, _⟩ := hF.2 x hx
    ⟨hIn.length_eq.trans hlen, hxV⟩)

/-- Corollary: `capacity n S V ≤ choose (V + n - 1) (n - 1)` for all `1 ≤ n`. -/
theorem capacity_le_stars_and_bars (n S V : Nat) (hn : 1 ≤ n) :
    capacity n S V ≤ choose (V + n - 1) (n - 1) := by
  obtain ⟨caps, A, hlen, hF, hAlen⟩ := joint_capacity_attained n S V hn
  rw [← hAlen]
  exact feasible_stars_and_bars_bound n S V hn caps hlen A hF

/-! ### Certified Fast Grouped Inclusion-Exclusion (GIE) Evaluator -/

/-- Inner parity-filtered GIE sum for a fixed `i` (pure `Nat`, kernel GMP-accelerated). -/
def gieInner (n c1 k w1 w2 m i parity : Nat) : Nat :=
  let rem := m - i * w1
  let jMax := min k (rem / w2)
  chooseFast c1 i *
    sumUpTo (fun j =>
      if (i + j) % 2 = parity then
        chooseFast k j * chooseFast (rem - j * w2 + (n - 1)) (n - 1)
      else 0) jMax

/-- Parity-filtered GIE sum over `i` (pure `Nat`). -/
def gieSum (n T m parity : Nat) : Nat :=
  let q := T / n
  let k := T % n
  let c1 := n - k
  let w1 := q + 1
  let w2 := q + 2
  let iMax := min c1 (m / w1)
  sumUpTo (fun i => gieInner n c1 k w1 w2 m i parity) iMax

/-- Fast certified evaluator for `capacity n S V` via grouped inclusion-exclusion. -/
def gieFast (n S V : Nat) : Nat :=
  let T := S + V
  let m := min S V
  gieSum n T m 0 - gieSum n T m 1

theorem neg_one_pow_parity (a : Nat) :
    (-1 : Int) ^ a = if a % 2 = 0 then 1 else -1 := by
  induction a with
  | zero => rfl
  | succ k ih =>
    rw [Int.pow_succ, ih]
    by_cases h : k % 2 = 0
    · have h1 : (k + 1) % 2 ≠ 0 := by omega
      simp [h, h1]
    · have h1 : (k + 1) % 2 = 0 := by omega
      simp [h, h1]

theorem int_pow_add (x : Int) (a : Nat) : ∀ b : Nat, x ^ (a + b) = x ^ a * x ^ b
  | 0 => by simp
  | b + 1 => by
    rw [← Nat.add_assoc, Int.pow_succ, int_pow_add x a b, Int.pow_succ, Int.mul_assoc]

theorem sumUpToInt_signed_split (i : Nat) (g : Nat → Nat) (M : Nat) :
    sumUpToInt (fun j => (-1 : Int) ^ (i + j) * (g j : Int)) M =
    (sumUpTo (fun j => if (i + j) % 2 = 0 then g j else 0) M : Int) -
    (sumUpTo (fun j => if (i + j) % 2 = 1 then g j else 0) M : Int) := by
  induction M with
  | zero =>
    simp only [sumUpToInt, sumUpTo, Nat.add_zero, neg_one_pow_parity]
    by_cases h : i % 2 = 0
    · have h1 : i % 2 ≠ 1 := by omega
      simp [h, h1]
    · have h1 : i % 2 = 1 := by omega
      simp [h, h1]
  | succ k ih =>
    rw [sumUpToInt, sumUpTo, sumUpTo, ih, neg_one_pow_parity]
    by_cases h : (i + (k + 1)) % 2 = 0
    · have h1 : (i + (k + 1)) % 2 ≠ 1 := by omega
      simp [h, h1]
      omega
    · have h1 : (i + (k + 1)) % 2 = 1 := by omega
      simp [h, h1]
      omega

theorem nat_mul_le_of_le_div {a b c : Nat} (h : a ≤ c / b) : a * b ≤ c := by
  have h1 : a * b ≤ (c / b) * b := Nat.mul_le_mul_right b h
  have h2 : (c / b) * b ≤ c := by
    have := Nat.div_add_mod c b
    rw [Nat.mul_comm] at this
    omega
  exact Nat.le_trans h1 h2

theorem nat_lt_mul_of_div_lt {a b c : Nat} (hb : 0 < b) (h : c / b < a) : c < a * b := by
  have h1 : (c / b + 1) * b ≤ a * b := Nat.mul_le_mul_right b h
  have h2 : c < (c / b + 1) * b := by
    have hdiv := Nat.div_add_mod c b
    have hmod := Nat.mod_lt c hb
    rw [Nat.add_mul, Nat.one_mul, Nat.mul_comm (c / b) b]
    omega
  exact Nat.lt_of_lt_of_le h2 h1

/-- Master soundness theorem for the fast evaluator: for all `1 ≤ n`, `S`, `V`,
`capacity n S V = gieFast n S V`. -/
theorem capacity_eq_gieFast (n S V : Nat) (hn : 1 ≤ n) :
    capacity n S V = gieFast n S V := by
  unfold capacity gieFast
  let T := S + V
  let m := min S V
  let q := T / n
  let k := T % n
  let c1 := n - k
  let w1 := q + 1
  let w2 := q + 2
  have hw1_pos : 0 < w1 := Nat.succ_pos q
  have hw2_pos : 0 < w2 := Nat.succ_pos (q + 1)
  have hn0 : n ≠ 0 := by omega
  have hbal : balanced n T = List.replicate c1 q ++ List.replicate k (q + 1) := by
    simp [balanced, hn0, c1, q, k]
  have hlen : (balanced n T).length = n := balanced_length hn
  have hstep1 : (coeff (balanced n T) m : Int) =
      diffIter w1 c1 (diffIter w2 k (psumIter n delta0)) m := by
    rw [coeff_eq_diffList_psumIter, hlen, hbal, diffList_append, diffList_replicate]
    exact diffIter_congr (fun r => diffList_replicate k (q + 1) (psumIter n delta0) r) m
  -- Expand both iterated differences via `diffIter_eq_sum`.
  rw [diffIter_eq_sum] at hstep1
  have hstep2 :
      sumUpToInt (fun i => (-1 : Int) ^ i * (choose c1 i : Int) *
        (if i * w1 ≤ m then diffIter w2 k (psumIter n delta0) (m - i * w1) else 0)) c1 =
      (gieSum n T m 0 : Int) - (gieSum n T m 1 : Int) := by
    let iMax := min c1 (m / w1)
    have hiMax_le : iMax ≤ c1 := Nat.min_le_left _ _
    rw [← sumUpToInt_extend hiMax_le]
    · -- Evaluate each `i ≤ iMax`.
      have hterm : ∀ i ≤ iMax,
          (-1 : Int) ^ i * (choose c1 i : Int) *
            (if i * w1 ≤ m then diffIter w2 k (psumIter n delta0) (m - i * w1) else 0) =
          (gieInner n c1 k w1 w2 m i 0 : Int) - (gieInner n c1 k w1 w2 m i 1 : Int) := by
        intro i hi
        have hiw1 : i * w1 ≤ m :=
          nat_mul_le_of_le_div (Nat.le_trans hi (Nat.min_le_right _ _))
        simp only [hiw1, ↓reduceIte]
        rw [diffIter_eq_sum]
        let rem := m - i * w1
        let jMax := min k (rem / w2)
        have hjMax_le : jMax ≤ k := Nat.min_le_left _ _
        rw [← sumUpToInt_extend hjMax_le]
        · rw [← sumUpToInt_mul_left]
          have hinner_congr :
              sumUpToInt (fun j => (-1 : Int) ^ i * (choose c1 i : Int) *
                ((-1 : Int) ^ j * (choose k j : Int) *
                  (if j * w2 ≤ rem then psumIter n delta0 (rem - j * w2) else 0))) jMax =
              (chooseFast c1 i : Int) *
                sumUpToInt (fun j => (-1 : Int) ^ (i + j) *
                  ((chooseFast k j * chooseFast (rem - j * w2 + (n - 1)) (n - 1) : Nat) : Int)) jMax := by
            rw [← sumUpToInt_mul_left]
            apply sumUpToInt_congr
            intro j hj
            have hjw2 : j * w2 ≤ rem :=
              nat_mul_le_of_le_div (Nat.le_trans hj (Nat.min_le_right _ _))
            simp only [hjw2, ↓reduceIte]
            obtain ⟨n', hn'⟩ : ∃ n', n = n' + 1 := ⟨n - 1, by omega⟩
            have hpsum : psumIter n delta0 (rem - j * w2) =
                (choose (rem - j * w2 + (n - 1)) (n - 1) : Int) := by
              rw [hn', psumIter_delta0]
              simp
            rw [hpsum, chooseFast_eq_choose, chooseFast_eq_choose, chooseFast_eq_choose]
            rw [int_pow_add]
            push_cast
            have hcomm :
                (-1 : Int) ^ i * (choose c1 i : Int) *
                  ((-1 : Int) ^ j * (choose k j : Int) * (choose (rem - j * w2 + (n - 1)) (n - 1) : Int)) =
                (choose c1 i : Int) *
                  ((-1 : Int) ^ i * (-1 : Int) ^ j *
                    ((choose k j : Int) * (choose (rem - j * w2 + (n - 1)) (n - 1) : Int))) := by
              simp only [Int.mul_assoc]
              rw [Int.mul_left_comm ((-1 : Int) ^ i) (choose c1 i : Int)]
            exact hcomm
          rw [hinner_congr, sumUpToInt_signed_split]
          simp only [gieInner, rem, jMax]
          rw [Int.mul_sub]
          push_cast
          rfl
        · -- Tail `jMax < j ≤ k` vanishes.
          intro j hj1 hj2
          have hj_gt : rem / w2 < j := by omega
          have hgt : rem < j * w2 := nat_lt_mul_of_div_lt hw2_pos hj_gt
          have hnot : ¬ (j * w2 ≤ rem) := by omega
          show (-1 : Int) ^ j * (choose k j : Int) * (if j * w2 ≤ rem then psumIter n delta0 (rem - j * w2) else 0) = 0
          simp [hnot]
      rw [sumUpToInt_congr hterm, sumUpToInt_sub]
      simp only [gieSum, q, k, c1, w1, w2, iMax, sumUpToInt_ofNat]
    · -- Tail `iMax < i ≤ c1` vanishes.
      intro i hi1 hi2
      have hi_gt : m / w1 < i := by omega
      have hgt : m < i * w1 := nat_lt_mul_of_div_lt hw1_pos hi_gt
      have hnot : ¬ (i * w1 ≤ m) := by omega
      show (-1 : Int) ^ i * (choose c1 i : Int) * (if i * w1 ≤ m then diffIter w2 k (psumIter n delta0) (m - i * w1) else 0) = 0
      simp [hnot]
  rw [hstep2] at hstep1
  change coeff (balanced n T) m = gieSum n T m 0 - gieSum n T m 1
  omega

/-! ## Section 8: Kernel-Checked Concrete Certifications (NO `native_decide`) -/

/-- Reference 4-bit 32-chain baseline cardinality `M`. -/
def baseline : Nat := 5181241160064611531897369560287267312

/-- Full 128-bit direct-encoding target `2^128`. -/
def target128 : Nat := 340282366920938463463374607431768211456

theorem target128_eq_pow : target128 = 2 ^ 128 := by rfl

/-- Baseline equals `coeff (List.replicate 32 15) 240` and `capacity 32 240 240`. -/
theorem baseline_eq_capacity : capacity 32 240 240 = baseline := by
  rw [capacity_eq_gieFast 32 240 240 (by decide)]
  rfl

theorem baseline_eq_coeff : coeff (List.replicate 32 15) 240 = baseline := by
  have h : balanced 32 (240 + 240) = List.replicate 32 15 := rfl
  have hc : capacity 32 240 240 = coeff (List.replicate 32 15) 240 := by
    unfold capacity
    rw [h]
    rfl
  rw [← hc]
  exact baseline_eq_capacity

/-- 32-chain necessity at `S = V = 240`: exact capacity for 31 chains. -/
theorem cap_31_240_240 : capacity 31 240 240 = 792281269671342175969537518050107040 := by
  rw [capacity_eq_gieFast 31 240 240 (by decide)]
  rfl

theorem cap_31_240_240_lt_baseline : capacity 31 240 240 < baseline := by
  rw [cap_31_240_240]
  decide

/-- General 32-chain necessity theorem: NO product of `1 ≤ k ≤ 31` chains with ANY caps
can support a feasible antichain of size `≥ baseline` at budgets `S = V = 240`. -/
theorem necessity_32_chains (caps : List Nat) (h1 : 1 ≤ caps.length) (h31 : caps.length ≤ 31)
    (A : List (List Nat)) (hF : Feasible caps 240 240 A) :
    A.length < baseline :=
  Nat.lt_of_le_of_lt (joint_capacity_upper_le_dim 31 240 240 caps h1 h31 A hF)
    cap_31_240_240_lt_baseline

/-- 32-chain sufficiency at `S = V = 240`: attained by 32 equal caps of 15. -/
theorem sufficiency_32_chains :
    ∃ caps A, caps.length = 32 ∧ Feasible caps 240 240 A ∧ A.length = baseline := by
  obtain ⟨caps, A, hlen, hF, hAlen⟩ := joint_capacity_attained 32 240 240 (by decide)
  exact ⟨caps, A, hlen, hF, hAlen.trans baseline_eq_capacity⟩

/-- Full specification of an exact minimum signing budget `minS` for `(n, V, target)`:
attained at `minS`, and impossible for EVERY `S' < minS` and EVERY chain product of
length `1 ≤ k ≤ n`. -/
def ExactMinSign (n V target minS : Nat) : Prop :=
  1 ≤ n ∧
  target ≤ capacity n minS V ∧
  (∀ S' < minS, ∀ caps A, 1 ≤ caps.length → caps.length ≤ n →
    Feasible caps S' V A → A.length < target) ∧
  (∃ caps A, caps.length = n ∧ Feasible caps minS V A ∧ target ≤ A.length)

/-- Constructor proving `ExactMinSign` from the two boundary evaluations at `minS` and `minS - 1`. -/
theorem mk_exactMinSign {n V target minS : Nat} (hn : 1 ≤ n) (hpos : 1 ≤ minS)
    (hge : target ≤ capacity n minS V)
    (hlt : capacity n (minS - 1) V < target) :
    ExactMinSign n V target minS := by
  refine ⟨hn, hge, ?_, ?_⟩
  · intro S' hS' caps A h1 hle hF
    have h1' : A.length ≤ capacity n S' V := joint_capacity_upper_le_dim n S' V caps h1 hle A hF
    have h2' : capacity n S' V ≤ capacity n (minS - 1) V := capacity_mono_S hn (by omega)
    exact Nat.lt_of_le_of_lt (Nat.le_trans h1' h2') hlt
  · obtain ⟨caps, A, hlen, hF, hAlen⟩ := joint_capacity_attained n minS V hn
    exact ⟨caps, A, hlen, hF, by omega⟩

-- Case 1: (n=31, V=240, target=baseline) -> min_sign = 277
theorem cap_31_277_240 : capacity 31 277 240 = 5252941492560233465370525654984269577 := by
  rw [capacity_eq_gieFast 31 277 240 (by decide)]; rfl

theorem cap_31_276_240 : capacity 31 276 240 = 5022189794818786253005213467532393617 := by
  rw [capacity_eq_gieFast 31 276 240 (by decide)]; rfl

theorem min_sign_case1 : ExactMinSign 31 240 baseline 277 :=
  mk_exactMinSign (by decide) (by decide)
    (by rw [cap_31_277_240]; decide)
    (by rw [cap_31_276_240]; decide)

-- Case 2: (n=20, V=835, target=baseline) -> min_sign = 985
theorem cap_20_985_835 : capacity 20 985 835 = 5182193840560693000439807710448615436 := by
  rw [capacity_eq_gieFast 20 985 835 (by decide)]; rfl

theorem cap_20_984_835 : capacity 20 984 835 = 5140825547383502102877824989743984670 := by
  rw [capacity_eq_gieFast 20 984 835 (by decide)]; rfl

theorem min_sign_case2 : ExactMinSign 20 835 baseline 985 :=
  mk_exactMinSign (by decide) (by decide)
    (by rw [cap_20_985_835]; decide)
    (by rw [cap_20_984_835]; decide)

-- Case 3: (n=16, V=2040, target=baseline) -> min_sign = 3079
theorem cap_16_3079_2040 : capacity 16 3079 2040 = 5185656903598308835380233715582208280 := by
  rw [capacity_eq_gieFast 16 3079 2040 (by decide)]; rfl

theorem cap_16_3078_2040 : capacity 16 3078 2040 = 5178208585243836480903304040921606336 := by
  rw [capacity_eq_gieFast 16 3078 2040 (by decide)]; rfl

theorem min_sign_case3 : ExactMinSign 16 2040 baseline 3079 :=
  mk_exactMinSign (by decide) (by decide)
    (by rw [cap_16_3079_2040]; decide)
    (by rw [cap_16_3078_2040]; decide)

-- Case 4: (n=32, V=300, target=2^128) -> min_sign = 259
theorem cap_32_259_300 : capacity 32 259 300 = 348370781182947612498204107031868650773 := by
  rw [capacity_eq_gieFast 32 259 300 (by decide)]; rfl

theorem cap_32_258_300 : capacity 32 258 300 = 326633023653676761846611690596005987311 := by
  rw [capacity_eq_gieFast 32 258 300 (by decide)]; rfl

theorem min_sign_case4 : ExactMinSign 32 300 (2 ^ 128) 259 :=
  mk_exactMinSign (by decide) (by decide)
    (by rw [cap_32_259_300, ← target128_eq_pow]; decide)
    (by rw [cap_32_258_300, ← target128_eq_pow]; decide)

-- Case 5: (n=31, V=300, target=2^128) -> min_sign = 295
theorem cap_31_295_300 : capacity 31 295 300 = 351342982080965444027247943453634027096 := by
  rw [capacity_eq_gieFast 31 295 300 (by decide)]; rfl

theorem cap_31_294_300 : capacity 31 294 300 = 334723554645473371442205886680518959112 := by
  rw [capacity_eq_gieFast 31 294 300 (by decide)]; rfl

theorem min_sign_case5 : ExactMinSign 31 300 (2 ^ 128) 295 :=
  mk_exactMinSign (by decide) (by decide)
    (by rw [cap_31_295_300, ← target128_eq_pow]; decide)
    (by rw [cap_31_294_300, ← target128_eq_pow]; decide)

-- Case 6: (n=20, V=1200, target=2^128) -> min_sign = 1063
theorem cap_20_1063_1200 : capacity 20 1063 1200 = 341306924093215745910409056036014841986 := by
  rw [capacity_eq_gieFast 20 1063 1200 (by decide)]; rfl

theorem cap_20_1062_1200 : capacity 20 1062 1200 = 337935561221661412030389645846826396041 := by
  rw [capacity_eq_gieFast 20 1062 1200 (by decide)]; rfl

theorem min_sign_case6 : ExactMinSign 20 1200 (2 ^ 128) 1063 :=
  mk_exactMinSign (by decide) (by decide)
    (by rw [cap_20_1063_1200, ← target128_eq_pow]; decide)
    (by rw [cap_20_1062_1200, ← target128_eq_pow]; decide)

-- Case 7: (n=16, V=3200, target=2^128) -> min_sign = 3152
theorem cap_16_3152_3200 : capacity 16 3152 3200 = 340414645318999661536974338398391710235 := by
  rw [capacity_eq_gieFast 16 3152 3200 (by decide)]; rfl

theorem cap_16_3151_3200 : capacity 16 3151 3200 = 339593675746414633711107143621096674700 := by
  rw [capacity_eq_gieFast 16 3151 3200 (by decide)]; rfl

theorem min_sign_case7 : ExactMinSign 16 3200 (2 ^ 128) 3152 :=
  mk_exactMinSign (by decide) (by decide)
    (by rw [cap_16_3152_3200, ← target128_eq_pow]; decide)
    (by rw [cap_16_3151_3200, ← target128_eq_pow]; decide)

/-! ### Full-Domain Direct Profiles (402 B and 338 B at 16 Leaves, Tree Depth 4) -/

/-- Direct-profile wire byte formula: `18` metadata + `16 * depth` Merkle path + `16 * n` chains. -/
def directWireBytes (n depth : Nat) : Nat := 18 + 16 * depth + 16 * n

/-- Certified 402-byte direct 20-chain profile at 16 leaves (`depth = 4`, `S = 1063`, `V = 1200`). -/
theorem direct_profile_402B :
    directWireBytes 20 4 = 402 ∧
    2 ^ 128 ≤ capacity 20 1063 1200 ∧
    ExactMinSign 20 1200 (2 ^ 128) 1063 :=
  ⟨by decide, min_sign_case6.2.1, min_sign_case6⟩

/-- Certified 338-byte direct 16-chain profile at 16 leaves (`depth = 4`, `S = 3152`, `V = 3200`). -/
theorem direct_profile_338B :
    directWireBytes 16 4 = 338 ∧
    2 ^ 128 ≤ capacity 16 3152 3200 ∧
    ExactMinSign 16 3200 (2 ^ 128) 3152 :=
  ⟨by decide, min_sign_case7.2.1, min_sign_case7⟩

/-! ## Section 9: Axiom Audits -/

#print axioms coeff_symm
#print axioms capacity_eq_verify
#print axioms coeff_perm
#print axioms coeff_two_balance
#print axioms coeff_le_balanced
#print axioms feasible_orient_and_extend
#print axioms rankWords_mem
#print axioms rankWords_nodup
#print axioms rankWords_length
#print axioms rankWords_antichain
#print axioms scd_properties
#print axioms scd_unique_chain
#print axioms scd_disjoint_indices
#print axioms scd_nodup
#print axioms scd_rank_crossing
#print axioms scd_antichain_bound
#print axioms joint_capacity_upper
#print axioms joint_capacity_attained
#print axioms joint_capacity_exact
#print axioms capacity_mono_S
#print axioms capacity_mono_V
#print axioms capacity_mono_dim
#print axioms joint_capacity_upper_le_dim
#print axioms stars_and_bars_projection_bound
#print axioms feasible_stars_and_bars_bound
#print axioms capacity_le_stars_and_bars
#print axioms chooseFast_eq_choose
#print axioms capacity_eq_gieFast
#print axioms baseline_eq_coeff
#print axioms baseline_eq_capacity
#print axioms cap_31_240_240
#print axioms cap_31_240_240_lt_baseline
#print axioms necessity_32_chains
#print axioms sufficiency_32_chains
#print axioms cap_31_277_240
#print axioms cap_31_276_240
#print axioms min_sign_case1
#print axioms cap_20_985_835
#print axioms cap_20_984_835
#print axioms min_sign_case2
#print axioms cap_16_3079_2040
#print axioms cap_16_3078_2040
#print axioms min_sign_case3
#print axioms cap_32_259_300
#print axioms cap_32_258_300
#print axioms min_sign_case4
#print axioms cap_31_295_300
#print axioms cap_31_294_300
#print axioms min_sign_case5
#print axioms cap_20_1063_1200
#print axioms cap_20_1062_1200
#print axioms min_sign_case6
#print axioms cap_16_3152_3200
#print axioms cap_16_3151_3200
#print axioms min_sign_case7
#print axioms direct_profile_402B
#print axioms direct_profile_338B

end HBS
