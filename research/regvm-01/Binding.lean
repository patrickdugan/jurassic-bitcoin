import Std

/-!
REGVM-01: conditional output binding for DEFAULT digest reconstruction.

This file models the structured fields committed by the draft RegScript
DEFAULT digest. It leaves Bitcoin byte encoders and SHA256 as parameters.
Every encoding/hash separation assumption concerns the particular pair
being checked. No globally injective finite hash is assumed.

The C interpreter, its host callbacks, the instruction sequence, integer
encodings, P2MR authentication, and oracle truth are outside this model.
-/

namespace RegVM01

abbrev Bytes := List UInt8

structure Input where
  outpoint : Bytes
  amount : Nat
  script : Bytes
  sequence : Nat
  deriving DecidableEq

structure Output where
  amount : Nat
  script : Bytes
  deriving DecidableEq

structure Transaction where
  version : Nat
  lockTime : Nat
  inputs : List Input
  outputs : List Output
  inputIndex : Nat
  annex : Option Bytes
  leafHash : Bytes
  signatureSite : Nat
  deriving DecidableEq

/-- The fields of a DEFAULT, ext_flag=1 commitment. Epoch, hash type and
    key version are the fixed zero bytes in the message encoder. -/
structure Message where
  version : Nat
  lockTime : Nat
  prevoutsHash : Bytes
  amountsHash : Bytes
  scriptsHash : Bytes
  sequencesHash : Bytes
  outputsHash : Bytes
  spendType : Nat
  inputIndex : Nat
  annexHash : Option Bytes
  leafHash : Bytes
  signatureSite : Nat
  deriving DecidableEq

structure Encodings where
  outpoints : List Bytes → Bytes
  amounts : List Nat → Bytes
  scripts : List Bytes → Bytes
  sequences : List Nat → Bytes
  outputs : List Output → Bytes
  annex : Bytes → Bytes
  /-- Includes the doubled TapSighash tag hash and the fixed zero bytes. -/
  message : Message → Bytes

def amountVector (tx : Transaction) : List Nat := tx.inputs.map Input.amount

def messageFor (enc : Encodings) (hash : Bytes → Bytes)
    (tx : Transaction) : Message := {
  version := tx.version
  lockTime := tx.lockTime
  prevoutsHash := hash (enc.outpoints (tx.inputs.map Input.outpoint))
  amountsHash := hash (enc.amounts (amountVector tx))
  scriptsHash := hash (enc.scripts (tx.inputs.map Input.script))
  sequencesHash := hash (enc.sequences (tx.inputs.map Input.sequence))
  outputsHash := hash (enc.outputs tx.outputs)
  spendType := if tx.annex.isSome then 3 else 2
  inputIndex := tx.inputIndex
  annexHash := tx.annex.map (fun a => hash (enc.annex a))
  leafHash := tx.leafHash
  signatureSite := tx.signatureSite
}

def digest (enc : Encodings) (hash : Bytes → Bytes) (tx : Transaction) : Bytes :=
  hash (enc.message (messageFor enc hash tx))

/-- Pair-specific separation; there is no universal quantification over
    messages and no claim that SHA256 is globally injective. -/
def Separates {A B : Type} (f : A → B) (x y : A) : Prop := f x = f y → x = y

def HashCollision (hash : Bytes → Bytes) (x y : Bytes) : Prop :=
  x ≠ y ∧ hash x = hash y

structure OuterBinding (enc : Encodings) (hash : Bytes → Bytes)
    (expected actual : Transaction) : Prop where
  encoding : Separates enc.message
    (messageFor enc hash expected) (messageFor enc hash actual)
  hashing : Separates hash
    (enc.message (messageFor enc hash expected))
    (enc.message (messageFor enc hash actual))

structure OutputBinding (enc : Encodings) (hash : Bytes → Bytes)
    (expected actual : Transaction) : Prop where
  encoding : Separates enc.outputs expected.outputs actual.outputs
  hashing : Separates hash (enc.outputs expected.outputs) (enc.outputs actual.outputs)

structure AmountBinding (enc : Encodings) (hash : Bytes → Bytes)
    (expected actual : Transaction) : Prop where
  encoding : Separates enc.amounts (amountVector expected) (amountVector actual)
  hashing : Separates hash
    (enc.amounts (amountVector expected)) (enc.amounts (amountVector actual))

theorem accepted_messages_equal
    (enc : Encodings) (hash : Bytes → Bytes) (expected actual : Transaction)
    (outer : OuterBinding enc hash expected actual)
    (accepted : digest enc hash expected = digest enc hash actual) :
    messageFor enc hash expected = messageFor enc hash actual :=
  outer.encoding (outer.hashing accepted)

theorem accepted_outputs_equal
    (enc : Encodings) (hash : Bytes → Bytes) (expected actual : Transaction)
    (outer : OuterBinding enc hash expected actual)
    (outputs : OutputBinding enc hash expected actual)
    (accepted : digest enc hash expected = digest enc hash actual) :
    expected.outputs = actual.outputs := by
  have eqMessages := accepted_messages_equal enc hash expected actual outer accepted
  have eqHashes := congrArg Message.outputsHash eqMessages
  exact outputs.encoding (outputs.hashing eqHashes)

theorem accepted_amounts_equal
    (enc : Encodings) (hash : Bytes → Bytes) (expected actual : Transaction)
    (outer : OuterBinding enc hash expected actual)
    (amounts : AmountBinding enc hash expected actual)
    (accepted : digest enc hash expected = digest enc hash actual) :
    amountVector expected = amountVector actual := by
  have eqMessages := accepted_messages_equal enc hash expected actual outer accepted
  have eqHashes := congrArg Message.amountsHash eqMessages
  exact amounts.encoding (amounts.hashing eqHashes)

/-- A changed output vector with the same final digest supplies a concrete
    collision at the outer hash or at sha_outputs, assuming only the two
    serializers distinguish the candidate structured values. -/
theorem output_change_yields_hash_collision
    (enc : Encodings) (hash : Bytes → Bytes) (expected actual : Transaction)
    (messageEncoding : Separates enc.message
      (messageFor enc hash expected) (messageFor enc hash actual))
    (outputEncoding : Separates enc.outputs expected.outputs actual.outputs)
    (accepted : digest enc hash expected = digest enc hash actual)
    (changed : expected.outputs ≠ actual.outputs) :
    HashCollision hash
      (enc.message (messageFor enc hash expected))
      (enc.message (messageFor enc hash actual)) ∨
    HashCollision hash (enc.outputs expected.outputs) (enc.outputs actual.outputs) := by
  by_cases same : messageFor enc hash expected = messageFor enc hash actual
  · right
    exact ⟨fun h => changed (outputEncoding h), congrArg Message.outputsHash same⟩
  · left
    exact ⟨fun h => same (messageEncoding h), accepted⟩

theorem accepted_single_input
    (enc : Encodings) (hash : Bytes → Bytes) (expected actual : Transaction)
    (outer : OuterBinding enc hash expected actual)
    (amounts : AmountBinding enc hash expected actual)
    (accepted : digest enc hash expected = digest enc hash actual)
    (input : Input) (single : expected.inputs = [input]) :
    actual.inputs.length = 1 := by
  have h := congrArg List.length
    (accepted_amounts_equal enc hash expected actual outer amounts accepted)
  simpa [amountVector, single] using h.symm

inductive Outcome where
  | alice
  | carol
  deriving DecidableEq

def decodeSelector (bytes : Bytes) : Option Outcome :=
  if bytes = [0] then some .alice else
  if bytes = [1] then some .carol else none

theorem decoded_selector_exact (bytes : Bytes) (outcome : Outcome)
    (decoded : decodeSelector bytes = some outcome) :
    (bytes = [0] ∧ outcome = .alice) ∨ (bytes = [1] ∧ outcome = .carol) := by
  unfold decodeSelector at decoded
  split at decoded
  · rename_i h
    exact Or.inl ⟨h, (Option.some.inj decoded).symm⟩
  · split at decoded
    · rename_i h
      exact Or.inr ⟨h, (Option.some.inj decoded).symm⟩
    · contradiction

structure Policy where
  aliceScript : Bytes
  carolScript : Bytes
  aliceCommitment : Bytes
  carolCommitment : Bytes

def recipient (policy : Policy) : Outcome → Bytes
  | .alice => policy.aliceScript
  | .carol => policy.carolScript

def oracleCommitment (policy : Policy) : Outcome → Bytes
  | .alice => policy.aliceCommitment
  | .carol => policy.carolCommitment

/-- Possession of the branch opening. Oracle truth and disclosure policy
    are external obligations. -/
def oracleAllows (hash : Bytes → Bytes) (policy : Policy)
    (outcome : Outcome) (opening : Bytes) : Prop :=
  hash opening = oracleCommitment policy outcome

def fee : Nat := 1000

def payout (policy : Policy) (outcome : Outcome) (inputAmount : Nat) : Output :=
  {amount := inputAmount - fee, script := recipient policy outcome}

/-- The actual transaction has exactly one input and the selected payout;
    its positive payout plus the fixed fee equals its total input amount. -/
theorem accepted_settlement
    (enc : Encodings) (hash : Bytes → Bytes) (expected actual : Transaction)
    (outer : OuterBinding enc hash expected actual)
    (outputs : OutputBinding enc hash expected actual)
    (amounts : AmountBinding enc hash expected actual)
    (accepted : digest enc hash expected = digest enc hash actual)
    (policy : Policy) (outcome : Outcome) (input : Input)
    (single : expected.inputs = [input])
    (constructed : expected.outputs = [payout policy outcome input.amount])
    (positive : fee < input.amount) :
    actual.inputs.length = 1 ∧
    actual.outputs = [payout policy outcome input.amount] ∧
    0 < (payout policy outcome input.amount).amount ∧
    (actual.outputs.map Output.amount).sum + fee = (amountVector actual).sum := by
  have outputEq := accepted_outputs_equal enc hash expected actual outer outputs accepted
  have amountEq := accepted_amounts_equal enc hash expected actual outer amounts accepted
  have one := accepted_single_input enc hash expected actual outer amounts accepted input single
  have actualOutputs : actual.outputs = [payout policy outcome input.amount] :=
    outputEq.symm.trans constructed
  have actualAmounts : amountVector actual = [input.amount] := by
    rw [← amountEq]
    simp [amountVector, single]
  refine ⟨one, actualOutputs, ?_, ?_⟩
  · simp only [payout]
    omega
  · rw [actualOutputs, actualAmounts]
    simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil,
      Nat.add_zero, payout]
    omega

theorem changed_outputs_rejected
    (enc : Encodings) (hash : Bytes → Bytes) (expected actual : Transaction)
    (outer : OuterBinding enc hash expected actual)
    (outputs : OutputBinding enc hash expected actual)
    (changed : expected.outputs ≠ actual.outputs) :
    digest enc hash expected ≠ digest enc hash actual := by
  intro accepted
  exact changed (accepted_outputs_equal enc hash expected actual outer outputs accepted)

/-- DEFAULT reconstruction of the single input also forbids two inputs
    from independently counting the same successor payout. -/
theorem multiple_inputs_rejected
    (enc : Encodings) (hash : Bytes → Bytes) (expected actual : Transaction)
    (outer : OuterBinding enc hash expected actual)
    (amounts : AmountBinding enc hash expected actual)
    (input : Input) (single : expected.inputs = [input])
    (multiple : actual.inputs.length ≠ 1) :
    digest enc hash expected ≠ digest enc hash actual := by
  intro accepted
  exact multiple
    (accepted_single_input enc hash expected actual outer amounts accepted input single)

theorem same_opening_cannot_select_distinct_commitments
    (hash : Bytes → Bytes) (policy : Policy) (opening : Bytes)
    (distinct : policy.aliceCommitment ≠ policy.carolCommitment)
    (alice : oracleAllows hash policy .alice opening) :
    ¬ oracleAllows hash policy .carol opening := by
  intro carol
  exact distinct (alice.symm.trans carol)

#print axioms accepted_messages_equal
#print axioms accepted_outputs_equal
#print axioms accepted_amounts_equal
#print axioms output_change_yields_hash_collision
#print axioms accepted_single_input
#print axioms decoded_selector_exact
#print axioms accepted_settlement
#print axioms changed_outputs_rejected
#print axioms multiple_inputs_rejected
#print axioms same_opening_cannot_select_distinct_commitments

end RegVM01
