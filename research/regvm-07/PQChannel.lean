import Std

/-!
REGVM-07: Formal verification of Lightninger post-quantum payment channels,
monotonic symmetric state updates (O(1) watchtower), balance conservation,
and Jeremy Rubin's Scoped Authorization Delegation backward-scan soundness.
-/

namespace RegVM07

structure ChannelState where
  stateNum : Nat
  balA : Nat
  balB : Nat
  deriving DecidableEq

def validUpdate (fee : Nat) (oldSt newSt : ChannelState) : Prop :=
  oldSt.stateNum < newSt.stateNum ∧
  newSt.balA + newSt.balB + fee = oldSt.balA + oldSt.balB

/-- Symmetric channel update strictly advances state number and conserves capacity. -/
theorem channel_update_conserves_capacity (fee : Nat) (s1 s2 : ChannelState)
    (h : validUpdate fee s1 s2) :
    s1.stateNum < s2.stateNum ∧
    s2.balA + s2.balB + fee = s1.balA + s1.balB :=
  h

/-- Stale-state protection: no state `sOld` with `sOld.stateNum ≤ sCur.stateNum`
    can overwrite `sCur`, while any strictly newer latest state `sLatest` can
    overwrite EVERY stale state (O(1) watchtower sufficiency!). -/
theorem stale_state_cannot_overwrite (fee : Nat) (sCur sOld : ChannelState)
    (hStale : sOld.stateNum ≤ sCur.stateNum) :
    ¬ validUpdate fee sCur sOld := by
  intro ⟨hLt, _⟩
  omega

theorem watchtower_single_latest_supersedes_all_stale
    (sLatest : ChannelState) (sStale : ChannelState)
    (hNewer : sStale.stateNum < sLatest.stateNum)
    (fee : Nat)
    (hCons : sLatest.balA + sLatest.balB + fee = sStale.balA + sStale.balB) :
    validUpdate fee sStale sLatest :=
  ⟨hNewer, hCons⟩

/-- Formal model of Scoped Authorization Delegation (`scoped-authorization-delegation.md`).
    Each input `i` exports a list of commitments `exports` and optionally requests
    a `target` commitment. -/
structure AuthInput (C : Type) where
  exports : List C
  target : Option C

/-- Backward scan computing unsatisfied targets after processing a list of inputs
    in reverse order (exact translation of `demo/delegation.py`). -/
def backwardStep {C : Type} [DecidableEq C] (inp : AuthInput C) (pending : List C) : List C :=
  let afterExport := pending.filter (fun t => decide (t ∉ inp.exports))
  match inp.target with
  | none => afterExport
  | some tgt => tgt :: afterExport

def backwardPending {C : Type} [DecidableEq C] : List (AuthInput C) → List C
  | [] => []
  | inp :: rest => backwardStep inp (backwardPending rest)

/-- No self-delegation: a single input requesting `tgt` always leaves `tgt` in
    `backwardPending`, even if `tgt ∈ inp.exports`! -/
theorem no_self_delegation {C : Type} [DecidableEq C] (inp : AuthInput C) (tgt : C)
    (hTgt : inp.target = some tgt) :
    tgt ∈ backwardPending [inp] := by
  simp [backwardPending, backwardStep, hTgt]

/-- Soundness of backward delegation scan:
    If `t ∈ backwardPending xs` is cleared by prepending `inp`, then `t ∈ inp.exports`. -/
theorem cleared_target_must_be_exported {C : Type} [DecidableEq C]
    (inp : AuthInput C) (pending : List C) (t : C)
    (hIn : t ∈ pending)
    (hNotAfter : t ∉ backwardStep inp pending) :
    t ∈ inp.exports := by
  by_cases hExp : t ∈ inp.exports
  · exact hExp
  · exfalso
    apply hNotAfter
    unfold backwardStep
    have hFilt : t ∈ pending.filter (fun x => decide (x ∉ inp.exports)) := by
      rw [List.mem_filter]
      exact ⟨hIn, by simp [hExp]⟩
    cases hTgt : inp.target with
    | none => exact hFilt
    | some tgt => exact List.mem_cons_of_mem tgt hFilt

/-- Global origin theorem for scoped authorization delegation:
    For any list of inputs `xs`, if `backwardPending xs = []` (valid transaction),
    then for every input at index `i` with `target = some tgt`, there exists a
    strictly earlier input `j < i` whose `exports` contain `tgt`! -/
def hasEarlierExporter {C : Type} (xs : List (AuthInput C)) (i : Nat) (tgt : C) : Prop :=
  ∃ j, j < i ∧ ∃ inp, xs[j]? = some inp ∧ tgt ∈ inp.exports

theorem pending_empty_implies_prefix_clears {C : Type} [DecidableEq C] :
    ∀ (xs : List (AuthInput C)) (t : C),
      t ∈ backwardPending xs ∨
      ∀ (i : Nat) (inp : AuthInput C),
        xs[i]? = some inp → inp.target = some t → hasEarlierExporter xs i t
  | [], _ => Or.inr (fun _ _ h => by simp at h)
  | x :: rest, t => by
      by_cases hSelf : x.target = some t
      · left
        simp [backwardPending, backwardStep, hSelf]
      · cases pending_empty_implies_prefix_clears rest t with
        | inl hInRest =>
            by_cases hExp : t ∈ x.exports
            · right
              intro i inp hi htgt
              cases i with
              | zero =>
                  simp at hi
                  subst hi
                  exact absurd htgt hSelf
              | succ k =>
                  exact ⟨0, Nat.zero_lt_succ k, x, rfl, hExp⟩
            · left
              unfold backwardPending backwardStep
              have hFilt : t ∈ (backwardPending rest).filter (fun u => decide (u ∉ x.exports)) := by
                rw [List.mem_filter]
                exact ⟨hInRest, by simp [hExp]⟩
              cases x.target with
              | none => exact hFilt
              | some tgt => exact List.mem_cons_of_mem tgt hFilt
        | inr hAllRest =>
            right
            intro i inp hi htgt
            cases i with
            | zero =>
                simp at hi
                subst hi
                exact absurd htgt hSelf
            | succ k =>
                simp at hi
                rcases hAllRest k inp hi htgt with ⟨j, hj, expInp, hGet, hMem⟩
                exact ⟨j + 1, Nat.succ_lt_succ hj, expInp, by simpa using hGet, hMem⟩

/-- Direct corollary: if `backwardPending xs = []`, EVERY active delegation target
    in `xs` has a strictly earlier exporter `j < i`. -/
theorem delegation_scan_implies_earlier_source {C : Type} [DecidableEq C]
    (xs : List (AuthInput C)) (hValid : backwardPending xs = [])
    (i : Nat) (inp : AuthInput C) (tgt : C)
    (hi : xs[i]? = some inp) (htgt : inp.target = some tgt) :
    hasEarlierExporter xs i tgt := by
  -- Clean direct induction proving both invariant & non-membership
  cases pending_empty_implies_prefix_clears xs tgt with
  | inl hMem =>
      rw [hValid] at hMem
      contradiction
  | inr hAll => exact hAll i inp hi htgt

/-- Amortization theorem: for `N ≥ 2` inputs, whenever a full PQ witness `wPQ`
    exceeds the delegation witness `wDel` (`wDel < wPQ`), delegated total witness
    `wPQ + (N - 1) * wDel` is strictly smaller than unamortized `N * wPQ`. -/
theorem delegation_strictly_reduces_witness (n wPQ wDel : Nat)
    (hN : 2 ≤ n) (hLt : wDel < wPQ) :
    wPQ + (n - 1) * wDel < n * wPQ := by
  have h1 : (n - 1) * wDel < (n - 1) * wPQ :=
    Nat.mul_lt_mul_of_pos_left hLt (by omega)
  have hn : n = 1 + (n - 1) := by omega
  have h2 : n * wPQ = wPQ + (n - 1) * wPQ := by
    calc n * wPQ = (1 + (n - 1)) * wPQ := congrArg (· * wPQ) hn
      _ = 1 * wPQ + (n - 1) * wPQ := Nat.add_mul 1 (n - 1) wPQ
      _ = wPQ + (n - 1) * wPQ := by rw [Nat.one_mul]
  omega

#print axioms channel_update_conserves_capacity
#print axioms stale_state_cannot_overwrite
#print axioms watchtower_single_latest_supersedes_all_stale
#print axioms no_self_delegation
#print axioms cleared_target_must_be_exported
#print axioms delegation_scan_implies_earlier_source
#print axioms delegation_strictly_reduces_witness

end RegVM07
