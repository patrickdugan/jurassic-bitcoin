/-
Differential test driver for HBS-11 (`CapacityTheorem.lean`) against `scd.py`.

Compiled against `CapacityTheorem.lean` (no duplicate definitions) and executed
via `elan run leanprover/lean4:v4.19.0 lean --run DifferentialCheck.lean`.
Emits deterministic JSON to stdout for `check_lean.py` to cross-verify against
the independent Python witness `../scd.py`.
-/

import CapacityTheorem

namespace HBS.DiffCheck

def listNatToJson (xs : List Nat) : String :=
  "[" ++ String.intercalate "," (xs.map toString) ++ "]"

def wordListToJson (ws : List (List Nat)) : String :=
  "[" ++ String.intercalate "," (ws.map listNatToJson) ++ "]"

def chainsToJson (cs : List (List (List Nat))) : String :=
  "[" ++ String.intercalate "," (cs.map wordListToJson) ++ "]"

/-- All tuples in `{0, ..., maxCap}^n`. -/
def allTuples (maxCap : Nat) : Nat → List (List Nat)
  | 0 => [[]]
  | n + 1 =>
    (List.range (maxCap + 1)).flatMap fun d =>
      (allTuples maxCap n).map (d :: ·)

def products340 : List (List Nat) :=
  [1, 2, 3, 4].flatMap (allTuples 3)

def zeroCapCases : List (List Nat) :=
  [[0], [0, 0], [0, 0, 0], [0, 3, 0], [2, 0, 1, 0], [0, 0, 5, 0], [4, 0, 0, 2]]

def smallBudgetGrid : List (Nat × Nat × Nat) :=
  let ns := [1, 2, 3, 4, 5]
  let bs := [0, 1, 2, 3, 5, 8]
  ns.flatMap fun n =>
    bs.flatMap fun s =>
      bs.map fun v => (n, s, v)

def largeBudgetCases : List (Nat × Nat × Nat) :=
  [ (32, 240, 240)
  , (31, 240, 240)
  , (31, 277, 240)
  , (31, 276, 240)
  , (20, 985, 835)
  , (20, 984, 835)
  , (16, 3079, 2040)
  , (16, 3078, 2040)
  , (32, 259, 300)
  , (32, 258, 300)
  , (31, 295, 300)
  , (31, 294, 300)
  , (20, 1063, 1200)
  , (20, 1062, 1200)
  , (16, 3152, 3200)
  , (16, 3151, 3200)
  , (20, 1200, 1063)
  , (16, 3200, 3152)
  , (31, 240, 277)
  , (16, 2040, 3079)
  ]

def evalProductJson (caps : List Nat) : String :=
  let cs := HBS.scd caps
  let tot := caps.sum
  let coeffs := (List.range (tot + 1)).map (HBS.coeff caps)
  let rwLens := (List.range (tot + 1)).map (fun r => (HBS.rankWords caps r).length)
  "{\"caps\":" ++ listNatToJson caps ++
  ",\"chains\":" ++ chainsToJson cs ++
  ",\"coeffs\":" ++ listNatToJson coeffs ++
  ",\"rank_word_lengths\":" ++ listNatToJson rwLens ++ "}"

def evalSmallBudgetJson (p : Nat × Nat × Nat) : String :=
  let (n, s, v) := p
  let bal := HBS.balanced n (s + v)
  let capDirect := HBS.capacity n s v
  let capFast := HBS.gieFast n s v
  "{\"n\":" ++ toString n ++
  ",\"s\":" ++ toString s ++
  ",\"v\":" ++ toString v ++
  ",\"balanced\":" ++ listNatToJson bal ++
  ",\"capacity_direct\":\"" ++ toString capDirect ++ "\"" ++
  ",\"capacity_fast\":\"" ++ toString capFast ++ "\"}"

def evalLargeBudgetJson (p : Nat × Nat × Nat) : String :=
  let (n, s, v) := p
  let bal := HBS.balanced n (s + v)
  let capFast := HBS.gieFast n s v
  "{\"n\":" ++ toString n ++
  ",\"s\":" ++ toString s ++
  ",\"v\":" ++ toString v ++
  ",\"balanced\":" ++ listNatToJson bal ++
  ",\"capacity_fast\":\"" ++ toString capFast ++ "\"}"

end HBS.DiffCheck

def main : IO Unit := do
  let p340 := HBS.DiffCheck.products340.map HBS.DiffCheck.evalProductJson
  let zc := HBS.DiffCheck.zeroCapCases.map HBS.DiffCheck.evalProductJson
  let sb := HBS.DiffCheck.smallBudgetGrid.map HBS.DiffCheck.evalSmallBudgetJson
  let lb := HBS.DiffCheck.largeBudgetCases.map HBS.DiffCheck.evalLargeBudgetJson
  IO.println ("{" ++
    "\"products_340\":[" ++ String.intercalate "," p340 ++ "]," ++
    "\"zero_cap_cases\":[" ++ String.intercalate "," zc ++ "]," ++
    "\"small_budgets\":[" ++ String.intercalate "," sb ++ "]," ++
    "\"large_budgets\":[" ++ String.intercalate "," lb ++ "]" ++
    "}")
