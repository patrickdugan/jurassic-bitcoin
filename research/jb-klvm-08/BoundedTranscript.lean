import Lean

namespace JBKLVM08

-- Abstract deterministic local transducer. The whole request is a value of
-- Q. The response may be unavailable (none). The local state includes all
-- public proof inputs and witness data relevant to its transitions.
inductive Step (S Q A : Type) where
  | halt (accepted : Bool)
  | advance (next : S)
  | ask (q : Q) (resume : A → Option S)

-- Every rule consumes one unit of fuel, including the terminal rule.
-- Only an observation consumes the separate event-byte budget.
inductive Run {S Q A : Type}
    (step : S → Step S Q A) (weight : Q → A → Nat)
    (oracle : Q → Option A) : Nat → Nat → S → Prop where
  | halt {f b s} : step s = .halt true →
      Run step weight oracle (f+1) b s
  | advance {f b s t} : step s = .advance t →
      Run step weight oracle f b t →
      Run step weight oracle (f+1) b s
  | ask {f b s q k a t} : step s = .ask q k →
      oracle q = some a → weight q a ≤ b → k a = some t →
      Run step weight oracle f (b-weight q a) t →
      Run step weight oracle (f+1) b s

-- Replay sees the full query and response pair, and verifies the same
-- local resource rules. It never consults the output context.
inductive TraceRun {S Q A : Type}
    (step : S → Step S Q A) (weight : Q → A → Nat) :
    Nat → Nat → S → List (Q × A) → Prop where
  | halt {f b s} : step s = .halt true →
      TraceRun step weight (f+1) b s []
  | advance {f b s t tr} : step s = .advance t →
      TraceRun step weight f b t tr →
      TraceRun step weight (f+1) b s tr
  | ask {f b s q k a t tr} : step s = .ask q k →
      weight q a ≤ b → k a = some t →
      TraceRun step weight f (b-weight q a) t tr →
      TraceRun step weight (f+1) b s ((q,a)::tr)

def Consistent {Q A : Type} (oracle : Q → Option A) (tr : List (Q × A)) : Prop :=
  ∀ e, e ∈ tr → oracle e.1 = some e.2

theorem recordRun {S Q A : Type} {step : S → Step S Q A}
    {weight : Q → A → Nat} {oracle : Q → Option A}
    {f b : Nat} {s : S} (h : Run step weight oracle f b s) :
    ∃ tr, TraceRun step weight f b s tr ∧ Consistent oracle tr := by
  induction h with
  | halt hs =>
    exact ⟨[], .halt hs, by simp [Consistent]⟩
  | advance hs _ ih =>
    obtain ⟨tr,ht,hc⟩ := ih
    exact ⟨tr,.advance hs ht,hc⟩
  | ask hs ho hw hk _ ih =>
    obtain ⟨tr,ht,hc⟩ := ih
    refine ⟨_,.ask hs hw hk ht,?_⟩
    intro e he
    cases List.mem_cons.mp he with
    | inl eq => subst e; exact ho
    | inr hm => exact hc e hm

theorem replayRun {S Q A : Type} {step : S → Step S Q A}
    {weight : Q → A → Nat} {oracle : Q → Option A}
    {f b : Nat} {s : S} {tr : List (Q × A)}
    (h : TraceRun step weight f b s tr) :
    Consistent oracle tr → Run step weight oracle f b s := by
  induction h with
  | halt hs => intro _; exact .halt hs
  | advance hs _ ih =>
    intro hc
    exact .advance hs (ih hc)
  | @ask f b s q k a t tail hs hw hk hrun ih =>
    intro hc
    have hhead : oracle q = some a :=
      hc (q,a) (List.mem_cons.mpr (Or.inl rfl))
    have htail : Consistent oracle tail := by
      intro e he
      exact hc e (List.mem_cons.mpr (Or.inr he))
    exact .ask hs hhead hw hk (ih htail)

theorem traceCharacterization {S Q A : Type}
    (step : S → Step S Q A) (weight : Q → A → Nat)
    (oracle : Q → Option A) (f b : Nat) (s : S) :
    Run step weight oracle f b s ↔
      ∃ tr, TraceRun step weight f b s tr ∧ Consistent oracle tr := by
  constructor
  · exact recordRun
  · intro ⟨tr,ht,hc⟩
    exact replayRun ht hc

-- The left side can choose an entire consistent private witness. It
-- cannot select the right-side answers. All output dependence is
-- assumed to be mediated by the declared observation interface.
theorem existentialTraceFactorization {P O W S Q A : Type}
    (step : P → W → S → Step S Q A)
    (initial : P → W → S) (weight : Q → A → Nat)
    (oracle : O → Q → Option A) (f b : Nat) (p : P) (o : O) :
    (∃ w, Run (step p w) weight (oracle o) f b (initial p w)) ↔
      ∃ tr, (∃ w, TraceRun (step p w) weight f b (initial p w) tr) ∧
        Consistent (oracle o) tr := by
  constructor
  · intro ⟨w,h⟩
    obtain ⟨tr,ht,hc⟩ := recordRun h
    exact ⟨tr,⟨w,ht⟩,hc⟩
  · intro ⟨tr,⟨w,ht⟩,hc⟩
    exact ⟨w,replayRun ht hc⟩

def totalWeight {E : Type} (weight : E → Nat) : List E → Nat
  | [] => 0
  | e::rest => weight e + totalWeight weight rest

theorem traceResources {S Q A : Type}
    {step : S → Step S Q A} {weight : Q → A → Nat}
    {f b : Nat} {s : S} {tr : List (Q × A)}
    (h : TraceRun step weight f b s tr) :
    tr.length ≤ f ∧ totalWeight (fun e => weight e.1 e.2) tr ≤ b := by
  induction h with
  | halt hs => simp [totalWeight]
  | advance hs _ ih => exact ⟨Nat.le_trans ih.1 (Nat.le_succ _),ih.2⟩
  | ask hs hw hk _ ih =>
    simp only [List.length_cons,totalWeight]
    constructor
    · omega
    · have hcost := ih.2
      omega

-- Finite event alphabet enumeration. If the alphabet has duplicate
-- entries the count may overcount distinct transcripts, which is safe
-- for an upper bound. A canonical alphabet gives exact counting.
def boundedTraces {E : Type} (alphabet : List E) (weight : E → Nat) :
    Nat → Nat → List (List E)
  | 0, _ => [[]]
  | n+1, b => [] :: alphabet.flatMap (fun e =>
      if weight e ≤ b then
        (boundedTraces alphabet weight n (b-weight e)).map (List.cons e)
      else [])

theorem boundedTraceComplete {E : Type}
    (alphabet : List E) (weight : E → Nat) (n b : Nat) (xs : List E)
    (hlen : xs.length ≤ n) (hcost : totalWeight weight xs ≤ b)
    (ha : ∀ e, e ∈ xs → e ∈ alphabet) :
    xs ∈ boundedTraces alphabet weight n b := by
  induction n generalizing b xs with
  | zero =>
    cases xs with
    | nil => exact List.mem_cons.mpr (Or.inl rfl)
    | cons e tail =>
      exact False.elim (Nat.not_succ_le_zero _ hlen)
  | succ n ih =>
    cases xs with
    | nil => exact List.mem_cons.mpr (Or.inl rfl)
    | cons e tail =>
      have he : e ∈ alphabet := ha e (List.mem_cons.mpr (Or.inl rfl))
      have ht : tail.length ≤ n := Nat.le_of_succ_le_succ hlen
      have hsum : weight e + totalWeight weight tail ≤ b := hcost
      have hw : weight e ≤ b :=
        Nat.le_trans (Nat.le_add_right _ _) hsum
      have hb : totalWeight weight tail ≤ b-weight e :=
        Nat.le_sub_of_add_le (by rw [Nat.add_comm]; exact hsum)
      have hall : ∀ v, v ∈ tail → v ∈ alphabet := by
        intro v hv
        exact ha v (List.mem_cons.mpr (Or.inr hv))
      change e::tail ∈ [] :: alphabet.flatMap (fun a =>
        if weight a ≤ b then
          (boundedTraces alphabet weight n (b-weight a)).map (List.cons a)
        else [])
      apply List.mem_cons.mpr
      right
      apply List.mem_flatMap.mpr
      refine ⟨e,he,?_⟩
      rw [if_pos hw]
      exact List.mem_map.mpr ⟨tail,ih (b-weight e) tail ht hb hall,rfl⟩

theorem boundedTraceSound {E : Type}
    (alphabet : List E) (weight : E → Nat) (n b : Nat) (xs : List E)
    (hm : xs ∈ boundedTraces alphabet weight n b) :
    xs.length ≤ n ∧ totalWeight weight xs ≤ b ∧
      (∀ e, e ∈ xs → e ∈ alphabet) := by
  induction n generalizing b xs with
  | zero =>
    have eq : xs = [] := by simpa [boundedTraces] using hm
    subst xs
    simp [totalWeight]
  | succ n ih =>
    simp only [boundedTraces,List.mem_cons] at hm
    cases hm with
    | inl eq => subst xs; simp [totalWeight]
    | inr hm =>
      obtain ⟨e,he,hm⟩ := List.mem_flatMap.mp hm
      by_cases hw : weight e ≤ b
      · simp only [if_pos hw] at hm
        obtain ⟨tail,ht,rfl⟩ := List.mem_map.mp hm
        obtain ⟨hlen,hb,ha⟩ := ih (b-weight e) tail ht
        simp only [List.length_cons,totalWeight]
        refine ⟨by omega,by omega,?_⟩
        intro v hv
        cases List.mem_cons.mp hv with
        | inl eq => subst v; exact he
        | inr hv => exact ha v hv
      · simp [hw] at hm

def traceCount {E : Type} (alphabet : List E) (weight : E → Nat) :
    Nat → Nat → Nat
  | 0, _ => 1
  | n+1, b => 1 + (alphabet.map (fun e =>
      if weight e ≤ b then traceCount alphabet weight n (b-weight e) else 0)).sum

private theorem flatMapLength {E F : Type} (xs : List E) (g : E → List F) :
    (xs.flatMap g).length = (xs.map (fun e => (g e).length)).sum := by
  induction xs with
  | nil => rfl
  | cons e tail ih => simp [List.flatMap_cons,ih]

theorem boundedTraceCount {E : Type}
    (alphabet : List E) (weight : E → Nat) (n b : Nat) :
    (boundedTraces alphabet weight n b).length = traceCount alphabet weight n b := by
  induction n generalizing b with
  | zero => rfl
  | succ n ih =>
    have hf :
        (fun e : E => (if weight e ≤ b then
          (boundedTraces alphabet weight n (b-weight e)).map (List.cons e)
          else []).length) =
        (fun e : E => if weight e ≤ b then
          traceCount alphabet weight n (b-weight e) else 0) := by
      funext e
      by_cases h : weight e ≤ b <;> simp [h,ih]
    simp only [boundedTraces,traceCount,List.length_cons,flatMapLength,hf,Nat.add_comm]

theorem finiteCertificateContainsTrace {S Q A : Type}
    {step : S → Step S Q A} {weight : Q → A → Nat}
    {f b : Nat} {s : S} {tr : List (Q × A)}
    (alphabet : List (Q × A))
    (h : TraceRun step weight f b s tr)
    (ha : ∀ e, e ∈ tr → e ∈ alphabet) :
    tr ∈ boundedTraces alphabet (fun e => weight e.1 e.2) f b :=
  boundedTraceComplete alphabet _ f b tr (traceResources h).1
    (traceResources h).2 ha

end JBKLVM08

#print axioms JBKLVM08.recordRun
#print axioms JBKLVM08.replayRun
#print axioms JBKLVM08.traceCharacterization
#print axioms JBKLVM08.existentialTraceFactorization
#print axioms JBKLVM08.traceResources
#print axioms JBKLVM08.boundedTraceComplete
#print axioms JBKLVM08.boundedTraceSound
#print axioms JBKLVM08.boundedTraceCount
#print axioms JBKLVM08.finiteCertificateContainsTrace
