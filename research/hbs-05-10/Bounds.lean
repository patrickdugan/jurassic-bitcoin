import Std

namespace HBS

inductive Forward : List Nat → List Nat → Prop where
  | nil : Forward [] []
  | cons {a b : Nat} {xs ys : List Nat} :
      a ≤ b → Forward xs ys → Forward (a :: xs) (b :: ys)

-- Forward chain movement only. Equal-weight words form an antichain.
theorem antichain {x y : List Nat} (h : Forward x y)
    (e : x.sum = y.sum) : x = y := by
  induction h with
  | nil => rfl
  | @cons a b xs ys hab h ih =>
    have mono : ∀ (u v : List Nat), Forward u v → u.sum ≤ v.sum := by
      intro u v huv
      induction huv with
      | nil => exact Nat.le_refl _
      | cons h _ ih => simp only [List.sum_cons]; omega
    have := mono xs ys h
    simp only [List.sum_cons] at e
    have same : a = b := by omega
    rw [same, ih (by omega)]

-- Fixed-work antichain injection by dropping the last coordinate.
theorem projection {xs ys : List Nat} {a b : Nat}
    (h : xs = ys) (ha : xs.sum + a ≤ xs.sum + b → a = b)
    (hb : ys.sum + b ≤ ys.sum + a → b = a) :
    (xs, a) = (ys, b) := by
  subst ys
  have : a = b := by omega
  simp [this]

theorem quorum (n q f u : Nat) (safe : n + f < 2*q)
    (unionBound : 2*q ≤ n + u) : f < u := by omega

theorem budget (k allocated used lost idle : Nat)
    (balance : allocated = used + lost + idle) (bounded : allocated ≤ k) :
    used + lost ≤ k := by omega

theorem signature (n d : Nat) :
    1 + 16 + 1 + 3 + 16*n + 16*d = 21 + 16*(n+d) := by omega

theorem allowance : (2:Nat)^40 * 2^88 = 2^(256-128) := by decide

-- One outward-rounded squaring step in the fixed-point tail bound.
theorem rounding (a s : Nat) (hs : 0 < s) :
    a*a ≤ ((a*a+s-1)/s)*s := by
  have h := Nat.mod_lt (a*a+s-1) hs
  have e := Nat.mod_add_div (a*a+s-1) s
  rw [Nat.mul_comm ((a*a+s-1)/s)]
  omega

-- Number of integers x in [max(0,t-b), min(a,t)].
def pairs (a b t : Nat) : Nat := min a t + 1 - (t - b)

theorem balance (a b t : Nat) (gap : a+2 ≤ b) :
    pairs a b t ≤ pairs (a+1) (b-1) t := by
  unfold pairs
  omega

-- Symmetric chain [lo, T-lo] intersecting ranks ≤ m contains m when 2m ≤ T.
theorem crosses (lo t m x : Nat) (hit : lo ≤ x) (small : x ≤ m)
    (half : 2*m ≤ t) : lo ≤ m ∧ m ≤ t-lo := by omega

-- Equal caps on both sides are unnecessary for the rank argument.
theorem extend_budget (s v t x : Nat) (h : x ≤ v) (h' : t-x ≤ s) :
    t ≤ s+v := by omega

#print axioms balance
#print axioms crosses
#print axioms extend_budget
#print axioms antichain
#print axioms projection
#print axioms quorum
#print axioms budget
#print axioms signature
#print axioms allowance
#print axioms rounding
end HBS
