import Lean

namespace JBKLVM06

inductive Var where
  | proof
  | output
  | slot (n : Nat)
  deriving DecidableEq

abbrev Env := Var → Bool

inductive Expr where
  | lit (b : Bool)
  | read (v : Var)
  | neg (e : Expr)
  | both (a b : Expr)
  | branch (guard yes no : Expr)

def eval (w : Env) : Expr → Bool
  | .lit b => b
  | .read v => w v
  | .neg e => !(eval w e)
  | .both a b => eval w a && eval w b
  | .branch g y n => if eval w g then eval w y else eval w n

def deps : Expr → List Var
  | .lit _ => []
  | .read v => [v]
  | .neg e => deps e
  | .both a b => deps a ++ deps b
  | .branch g y n => deps g ++ (deps y ++ deps n)

theorem expressionDependencySound (e : Expr) (a b : Env)
    (same : ∀ v, v ∈ deps e → a v = b v) :
    eval a e = eval b e := by
  induction e with
  | lit x => rfl
  | read v => exact same v (by simp [deps])
  | neg e ih =>
    have h := ih (fun v hv => same v hv)
    simp only [eval,h]
  | both l r il ir =>
    have hl := il (fun v hv => same v (List.mem_append.mpr (Or.inl hv)))
    have hr := ir (fun v hv => same v (List.mem_append.mpr (Or.inr hv)))
    simp only [eval,hl,hr]
  | branch g y n ig iy ine =>
    have hg := ig (fun v hv => same v (List.mem_append.mpr (Or.inl hv)))
    have hy := iy (fun v hv => same v (List.mem_append.mpr (Or.inr (List.mem_append.mpr (Or.inl hv)))))
    have hn := ine (fun v hv => same v (List.mem_append.mpr (Or.inr (List.mem_append.mpr (Or.inr hv)))))
    simp only [eval,hg,hy,hn]

-- Syntactic dependence can overapproximate semantic dependence.
theorem deadGuardSemanticallyIrrelevant (g x : Expr) (w : Env) :
    eval w (.branch g x x) = eval w x := by
  simp [eval]

def footprint (es : List Expr) : List Var := es.flatMap deps

def Holds (w : Env) (es : List Expr) : Prop :=
  ∀ e, e ∈ es → eval w e = true

theorem footprintPreservesConstraints (es : List Expr) (a b : Env)
    (same : ∀ v, v ∈ footprint es → a v = b v) (valid : Holds a es) :
    Holds b es := by
  intro e he
  have h : ∀ v, v ∈ deps e → a v = b v := by
    intro v hv
    apply same v
    exact List.mem_flatMap.mpr ⟨e,he,hv⟩
  exact (expressionDependencySound e a b h).symm.trans (valid e he)

def pinsL (es : List Expr) : List Var := Var.proof :: footprint es
def pinsR (es : List Expr) : List Var := Var.output :: footprint es

def glue (leftFoot : List Var) (a b : Env) : Env :=
  fun v => if v ∈ leftFoot then a v else b v

def JointAccept (ls rs : List Expr) (p o : Bool) : Prop :=
  ∃ w : Env, w Var.proof = p ∧ w Var.output = o ∧ Holds w ls ∧ Holds w rs

theorem glueSeparatedConstraints (ls rs : List Expr) (p o : Bool)
    (a b : Env)
    (pa : a Var.proof = p) (ob : b Var.output = o)
    (hl : Holds a ls) (hr : Holds b rs)
    (agree : ∀ v, v ∈ pinsL ls → v ∈ pinsR rs → a v = b v) :
    JointAccept ls rs p o := by
  let w := glue (pinsL ls) a b
  have al : ∀ v, v ∈ pinsL ls → a v = w v := by
    intro v hv
    simp [w,glue,hv]
  have br : ∀ v, v ∈ pinsR rs → b v = w v := by
    intro v hv
    by_cases h : v ∈ pinsL ls
    · have eq := agree v h hv
      simp [w,glue,h,eq]
    · simp [w,glue,h]
  have hp : w Var.proof = p := (al Var.proof (by simp [pinsL])).symm.trans pa
  have ho : w Var.output = o := (br Var.output (by simp [pinsR])).symm.trans ob
  have lh : Holds w ls := footprintPreservesConstraints ls a w
    (fun v hv => al v (by simp [pinsL,hv])) hl
  have rh : Holds w rs := footprintPreservesConstraints rs b w
    (fun v hv => br v (by simp [pinsR,hv])) hr
  exact ⟨w,hp,ho,lh,rh⟩

def Shared (ls rs : List Expr) (n : Nat) : Prop :=
  Var.slot n ∈ pinsL ls ∧ Var.slot n ∈ pinsR rs

def LeftAccept (ls rs : List Expr) (p : Bool) (s : Nat → Bool) : Prop :=
  ∃ w : Env, w Var.proof = p ∧ Holds w ls ∧
    ∀ n, Shared ls rs n → w (Var.slot n) = s n

def RightAccept (ls rs : List Expr) (o : Bool) (s : Nat → Bool) : Prop :=
  ∃ w : Env, w Var.output = o ∧ Holds w rs ∧
    ∀ n, Shared ls rs n → w (Var.slot n) = s n

theorem dependencySeparatorFactorization (ls rs : List Expr) (p o : Bool)
    (noOutput : Var.output ∉ pinsL ls) (noProof : Var.proof ∉ pinsR rs) :
    JointAccept ls rs p o ↔
      ∃ s, LeftAccept ls rs p s ∧ RightAccept ls rs o s := by
  constructor
  · intro ⟨w,hp,ho,hl,hr⟩
    exact ⟨fun n => w (Var.slot n),
      ⟨w,hp,hl,fun _ _ => rfl⟩,⟨w,ho,hr,fun _ _ => rfl⟩⟩
  · intro ⟨s,⟨a,pa,hl,sa⟩,⟨b,ob,hr,sb⟩⟩
    apply glueSeparatedConstraints ls rs p o a b pa ob hl hr
    intro v vl vr
    cases v with
    | proof => exact False.elim (noProof vr)
    | output => exact False.elim (noOutput vl)
    | slot n => exact (sa n ⟨vl,vr⟩).trans (sb n ⟨vl,vr⟩).symm

-- The shared advice may be represented by its restriction to the finite
-- overlap, rather than the full function Nat -> Bool.
theorem leftUsesOnlyShared (ls rs : List Expr) (p : Bool) (s t : Nat → Bool)
    (agree : ∀ n, Shared ls rs n → s n = t n) :
    LeftAccept ls rs p s ↔ LeftAccept ls rs p t := by
  constructor
  · intro ⟨w,hp,h,hs⟩
    exact ⟨w,hp,h,fun n hn => (hs n hn).trans (agree n hn)⟩
  · intro ⟨w,hp,h,ht⟩
    exact ⟨w,hp,h,fun n hn => (ht n hn).trans (agree n hn).symm⟩

theorem rightUsesOnlyShared (ls rs : List Expr) (o : Bool) (s t : Nat → Bool)
    (agree : ∀ n, Shared ls rs n → s n = t n) :
    RightAccept ls rs o s ↔ RightAccept ls rs o t := by
  constructor
  · intro ⟨w,ho,h,hs⟩
    exact ⟨w,ho,h,fun n hn => (hs n hn).trans (agree n hn)⟩
  · intro ⟨w,ho,h,ht⟩
    exact ⟨w,ho,h,fun n hn => (ht n hn).trans (agree n hn).symm⟩

end JBKLVM06

#print axioms JBKLVM06.expressionDependencySound
#print axioms JBKLVM06.deadGuardSemanticallyIrrelevant
#print axioms JBKLVM06.footprintPreservesConstraints
#print axioms JBKLVM06.glueSeparatedConstraints
#print axioms JBKLVM06.dependencySeparatorFactorization
#print axioms JBKLVM06.leftUsesOnlyShared
#print axioms JBKLVM06.rightUsesOnlyShared
