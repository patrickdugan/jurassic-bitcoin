import DependencySeparator

namespace JBKLVM07
open JBKLVM06

-- Deliberately restricted abstract language. A query is a fixed finite
-- table, not a model of ECDSA or any actual Bitcoin operation.
abbrev Table := Bool → Bool → Option Bool

inductive Program where
  | halt
  | abort
  | push (b : Bool) (next : Program)
  | read (v : Var) (next : Program)
  | dup (next : Program)
  | drop (next : Program)
  | swap (next : Program)
  | neg (next : Program)
  | both (next : Program)
  | guard (next : Program)
  | branch (yes no : Program)
  | observe (table : Table) (next : Program)

def run (w : Env) : Program → List Bool → Bool
  | .halt, a::_ => a
  | .halt, [] => false
  | .abort, _ => false
  | .push b n, st => run w n (b::st)
  | .read v n, st => run w n (w v::st)
  | .dup n, a::st => run w n (a::a::st)
  | .drop n, _::st => run w n st
  | .swap n, a::b::st => run w n (b::a::st)
  | .neg n, a::st => run w n ((!a)::st)
  | .both n, a::b::st => run w n ((a && b)::st)
  | .guard n, a::st => a && run w n st
  | .branch y n, a::st => if a then run w y st else run w n st
  | .observe t n, a::st =>
      match t (w Var.output) a with
      | none => false
      | some b => run w n (b::st)
  | _, _ => false

-- A lookup in a total Boolean table is expressible by two conditionals.
def lookup (f : Bool → Bool → Bool) (a : Expr) : Expr :=
  .branch (.read Var.output)
    (.branch a (.lit (f true true)) (.lit (f true false)))
    (.branch a (.lit (f false true)) (.lit (f false false)))

theorem lookupEval (w : Env) (f : Bool → Bool → Bool) (a : Expr) :
    eval w (lookup f a) = f (w Var.output) (eval w a) := by
  cases h : w Var.output <;> cases ha : eval w a <;> simp [lookup,eval,h,ha]

def lower : Program → List Expr → Expr
  | .halt, a::_ => a
  | .halt, [] => .lit false
  | .abort, _ => .lit false
  | .push b n, st => lower n (.lit b::st)
  | .read v n, st => lower n (.read v::st)
  | .dup n, a::st => lower n (a::a::st)
  | .drop n, _::st => lower n st
  | .swap n, a::b::st => lower n (b::a::st)
  | .neg n, a::st => lower n (.neg a::st)
  | .both n, a::b::st => lower n (.both a b::st)
  | .guard n, a::st => .both a (lower n st)
  | .branch y n, a::st => .branch a (lower y st) (lower n st)
  | .observe t n, a::st =>
      .both (lookup (fun o b => (t o b).isSome) a)
        (lower n (lookup (fun o b => (t o b).getD false) a::st))
  | _, _ => .lit false

theorem loweringSound (w : Env) (p : Program) (st : List Expr) :
    eval w (lower p st) = run w p (st.map (eval w)) := by
  induction p generalizing st with
  | halt => cases st <;> rfl
  | abort => rfl
  | push b n ih => simp [lower,run,ih,eval]
  | read v n ih => simp [lower,run,ih,eval]
  | dup n ih => cases st <;> simp [lower,run,ih,eval]
  | drop n ih => cases st <;> simp [lower,run,ih,eval]
  | swap n ih =>
    cases st with
    | nil => rfl
    | cons a rest => cases rest <;> simp [lower,run,ih,eval]
  | neg n ih => cases st <;> simp [lower,run,ih,eval]
  | both n ih =>
    cases st with
    | nil => rfl
    | cons a rest => cases rest <;> simp [lower,run,ih,eval]
  | guard n ih => cases st <;> simp [lower,run,ih,eval]
  | branch y n iy ine => cases st <;> simp [lower,run,iy,ine,eval]
  | observe t n ih =>
    cases st with
    | nil => rfl
    | cons a rest =>
      simp only [lower,run,List.map_cons,eval,lookupEval,ih]
      cases h : t (w Var.output) (eval w a) <;> simp [h]

-- Complete acceptance keeps external eligibility explicit.
def accepted (w : Env) (p : Program) (eligible : Expr) : Bool :=
  eval w eligible && run w p []

theorem eligibleLoweringSound (w : Env) (p : Program) (eligible : Expr) :
    eval w (.both eligible (lower p [])) = accepted w p eligible := by
  simp [eval,accepted,loweringSound]

-- DNF-like guarded path expansion in the same expression language.
-- A guard remains an atom, including a negated guard for a false branch.
def cross (a b : List (List Expr)) : List (List Expr) :=
  a.flatMap (fun l => b.map (fun r => l ++ r))

def paths : Expr → List (List Expr)
  | .both a b => cross (paths a) (paths b)
  | .branch g y n =>
    (paths y).map (fun es => g::es) ++
    (paths n).map (fun es => .neg g::es)
  | e => [[e]]

def SatPaths (w : Env) (ps : List (List Expr)) : Prop :=
  ∃ es, es ∈ ps ∧ Holds w es

private theorem holdsCons (w : Env) (e : Expr) (es : List Expr) :
    Holds w (e::es) ↔ eval w e = true ∧ Holds w es := by
  constructor
  · intro h
    exact ⟨h e (by simp),fun x hx => h x (by simp [hx])⟩
  · intro ⟨he,hs⟩ x hx
    cases List.mem_cons.mp hx with
    | inl eq => subst x; exact he
    | inr hm => exact hs x hm

private theorem holdsAppend (w : Env) (a b : List Expr) :
    Holds w (a++b) ↔ Holds w a ∧ Holds w b := by
  constructor
  · intro h
    exact ⟨fun x hx => h x (List.mem_append.mpr (Or.inl hx)),
           fun x hx => h x (List.mem_append.mpr (Or.inr hx))⟩
  · intro ⟨ha,hb⟩ x hx
    cases List.mem_append.mp hx with
    | inl h => exact ha x h
    | inr h => exact hb x h

private theorem satSingleton (w : Env) (e : Expr) :
    SatPaths w [[e]] ↔ eval w e = true := by
  constructor
  · intro ⟨es,he,hs⟩
    have eq : es = [e] := by simpa using he
    subst es
    exact hs e (by simp)
  · intro h
    refine ⟨[e],by simp,?_⟩
    intro x hx
    have eq : x = e := by simpa using hx
    subst x
    exact h

private theorem satAppend (w : Env) (a b : List (List Expr)) :
    SatPaths w (a++b) ↔ SatPaths w a ∨ SatPaths w b := by
  constructor
  · intro ⟨es,hm,hs⟩
    cases List.mem_append.mp hm with
    | inl ha => exact Or.inl ⟨es,ha,hs⟩
    | inr hb => exact Or.inr ⟨es,hb,hs⟩
  · intro h
    cases h with
    | inl h =>
      obtain ⟨es,hm,hs⟩ := h
      exact ⟨es,List.mem_append.mpr (Or.inl hm),hs⟩
    | inr h =>
      obtain ⟨es,hm,hs⟩ := h
      exact ⟨es,List.mem_append.mpr (Or.inr hm),hs⟩

private theorem satPrefix (w : Env) (g : Expr) (ps : List (List Expr)) :
    SatPaths w (ps.map (fun es => g::es)) ↔ eval w g = true ∧ SatPaths w ps := by
  constructor
  · intro ⟨es,hm,hs⟩
    obtain ⟨s,hmem,rfl⟩ := List.mem_map.mp hm
    have h := (holdsCons w g s).mp hs
    exact ⟨h.1,⟨s,hmem,h.2⟩⟩
  · intro ⟨hg,⟨s,hm,hs⟩⟩
    exact ⟨g::s,List.mem_map.mpr ⟨s,hm,rfl⟩,(holdsCons w g s).mpr ⟨hg,hs⟩⟩

private theorem satCross (w : Env) (a b : List (List Expr)) :
    SatPaths w (cross a b) ↔ SatPaths w a ∧ SatPaths w b := by
  constructor
  · intro ⟨es,hm,hs⟩
    obtain ⟨l,hl,hmap⟩ := List.mem_flatMap.mp hm
    obtain ⟨r,hr,rfl⟩ := List.mem_map.mp hmap
    have h := (holdsAppend w l r).mp hs
    exact ⟨⟨l,hl,h.1⟩,⟨r,hr,h.2⟩⟩
  · intro ⟨⟨l,hl,hs⟩,⟨r,hr,ht⟩⟩
    exact ⟨l++r,List.mem_flatMap.mpr ⟨l,hl,List.mem_map.mpr ⟨r,hr,rfl⟩⟩,
      (holdsAppend w l r).mpr ⟨hs,ht⟩⟩

theorem guardedPathsSound (w : Env) (e : Expr) :
    eval w e = true ↔ SatPaths w (paths e) := by
  induction e with
  | lit b => exact (satSingleton w (.lit b)).symm
  | read v => exact (satSingleton w (.read v)).symm
  | neg a _ => exact (satSingleton w (.neg a)).symm
  | both a b ia ib =>
    simp only [paths,satCross,← ia,← ib,eval]
    cases ha : eval w a <;> cases hb : eval w b <;> simp [ha,hb]
  | branch g y n _ iy ine =>
    simp only [paths,satAppend,satPrefix,← iy,← ine,eval]
    cases hg : eval w g <;> simp [hg]

theorem acceptanceHasGuardedPath (w : Env) (p : Program) (eligible : Expr) :
    accepted w p eligible = true ↔
      SatPaths w (paths (.both eligible (lower p []))) := by
  rw [← eligibleLoweringSound]
  exact guardedPathsSound w _

-- Transfer to KLVM-06 for a particular path only after a sound placement
-- into left and right factors has been supplied. Do not discard joint paths.
theorem separatedPathFactorization (path ls rs : List Expr) (p o : Bool)
    (partition : ∀ e, e ∈ path ↔ e ∈ ls ∨ e ∈ rs)
    (noOutput : Var.output ∉ pinsL ls) (noProof : Var.proof ∉ pinsR rs) :
    (∃ w : Env, w Var.proof = p ∧ w Var.output = o ∧ Holds w path) ↔
      ∃ s, LeftAccept ls rs p s ∧ RightAccept ls rs o s := by
  rw [← dependencySeparatorFactorization ls rs p o noOutput noProof]
  constructor
  · intro ⟨w,hp,ho,h⟩
    exact ⟨w,hp,ho,fun e he => h e ((partition e).mpr (Or.inl he)),
                 fun e he => h e ((partition e).mpr (Or.inr he))⟩
  · intro ⟨w,hp,ho,hl,hr⟩
    refine ⟨w,hp,ho,?_⟩
    intro e he
    cases (partition e).mp he with
    | inl hm => exact hl e hm
    | inr hm => exact hr e hm

end JBKLVM07

#print axioms JBKLVM07.lookupEval
#print axioms JBKLVM07.loweringSound
#print axioms JBKLVM07.eligibleLoweringSound
#print axioms JBKLVM07.guardedPathsSound
#print axioms JBKLVM07.acceptanceHasGuardedPath
#print axioms JBKLVM07.separatedPathFactorization
