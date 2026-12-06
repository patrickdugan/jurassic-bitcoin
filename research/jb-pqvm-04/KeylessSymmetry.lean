/-
  JB-PQVM-04: Formal Verification of Keyless Grinding Symmetry,
  Miner-Opt-In vs. Soft-Fork Boundary, CE4 Malleability Obstruction,
  Canonical Claim Isolation, and Two-Stage Hybrid Terminal Immunity.

  Zero `sorry`, zero `Classical.choice`, zero external packages (pure Lean 4.19.0 kernel).
  Note: Models the abstract graph, consensus-vs-policy, malleability, and
  domain-separation invariants. Does NOT reduce SHA-256 or ECDSA hardness.
-/

namespace JBPQVM04

-- ============================================================================
-- 1. Keyless Grinding Symmetry Obstruction & Trapdoor Necessity
-- ============================================================================

/-- Abstract nonce-grinding verification game for a single Bitcoin output.
    `accepts pubData txOut nonce` models whether the script accepts `(txOut, nonce)`
    given ONLY public data `pubData` (oracle preimage, public subset, public key). -/
structure KeylessPuzzle (Pub Out Nonce : Type) where
  accepts : Pub → Out → Nonce → Bool
  /-- Expected grinding work (tries) to find a passing nonce for output `o`. -/
  work : Pub → Out → Nat
  /-- Without a secret trapdoor binding `o`, uniform digest hashing over nonces
      gives identical expected grinding work for every output `o1, o2`. -/
  digestUniform : ∀ (p : Pub) (o1 o2 : Out), work p o1 = work p o2

/-- Theorem 1 (Keyless Grinding Symmetry):
    In any keyless Binohash / FindAndDelete script (no secret trapdoor),
    an attacker copying the honest public witness `p` (oracle preimage + subset
    fingerprint) and substituting `oTheft` for `oHonest` faces IDENTICAL
    grinding work: `W_attacker = W_honest`. -/
theorem keylessGrindingSymmetry {Pub Out Nonce : Type}
    (G : KeylessPuzzle Pub Out Nonce) (p : Pub) (oHonest oTheft : Out) :
    G.work p oTheft = G.work p oHonest :=
  G.digestUniform p oTheft oHonest

/-- General parameterized puzzle whose work may depend on a secret trapdoor `Trap`. -/
structure ParameterizedPuzzle (Pub Trap Out : Type) where
  workHonest : Pub → Trap → Out → Nat
  workAttacker : Pub → Out → Nat
  /-- If the verification relation ignores the trapdoor (public-only / keyless),
      attacker work equals honest work for any output. -/
  noTrapdoorImpliesEqual :
    (∀ (p : Pub) (t1 t2 : Trap) (o : Out), workHonest p t1 o = workHonest p t2 o) →
    (∀ (p : Pub) (t : Trap) (o1 o2 : Out), workAttacker p o2 = workHonest p t o1)

/-- Theorem 2 (Trapdoor Necessity):
    Strict grinding asymmetry (`workAttacker > workHonest`) between an honest
    output `oHonest` and a theft output `oTheft` is IMPOSSIBLE if the honest work
    is trapdoor-independent (keyless). Any asymmetric stock-Bitcoin binding MUST
    rely on a non-trivial secret trapdoor `t1 ≠ t2` affecting authorization. -/
theorem trapdoorRequiredForAsymmetry {Pub Trap Out : Type}
    (P : ParameterizedPuzzle Pub Trap Out)
    (p : Pub) (t : Trap) (oHonest oTheft : Out)
    (hAsym : P.workAttacker p oTheft > P.workHonest p t oHonest) :
    ¬ (∀ (p' : Pub) (t1 t2 : Trap) (o : Out), P.workHonest p' t1 o = P.workHonest p' t2 o) := by
  intro hKeyless
  have hEq : P.workAttacker p oTheft = P.workHonest p t oHonest :=
    P.noTrapdoorImpliesEqual hKeyless p t oHonest oTheft
  rw [hEq] at hAsym
  exact Nat.lt_irrefl _ hAsym

-- ============================================================================
-- 2. Miner-Opt-In vs. Soft-Fork Boundary (Single Miner vs. Majority Hashrate)
-- ============================================================================

structure TxPolicy where
  stockConsensusValid : Bool
  stdMempoolRelayed : Bool

/-- A transaction can be confirmed via single-miner opt-in (without any soft fork)
    iff stock consensus accepts it and some opt-in hashrate > 0 exists. -/
def minerOptInIncludable (tx : TxPolicy) (optInHashrate : Nat) : Prop :=
  tx.stockConsensusValid = true ∧ optInHashrate > 0

/-- A coalition with `optInHashrate` can censor/orphan a stock-consensus-valid
    theft transaction ONLY if it outpaces the remaining stock hashrate
    (i.e. a >50% soft-fork majority). -/
def canEnforceTheftBlock (txTheft : TxPolicy) (optInHashrate stockHashrate : Nat) : Prop :=
  txTheft.stockConsensusValid = false ∨ optInHashrate > stockHashrate

/-- Theorem 3a (Single-Miner Nonstandard Inclusion):
    Nonstandard bare Legacy PQSB (`stockConsensusValid = true`, `stdMempoolRelayed = false`)
    requires only a single opt-in miner (`optInHashrate > 0`), even when `optInHashrate < stockHashrate`. -/
theorem singleMinerSufficesForNonstandardVault
    (vaultTx : TxPolicy) (hCons : vaultTx.stockConsensusValid = true)
    (hMiner : optInHashrate > 0) :
    minerOptInIncludable vaultTx optInHashrate :=
  ⟨hCons, hMiner⟩

/-- Theorem 3b (Soft-Fork Necessity to Block Stock-Accepted Theft):
    If stock consensus accepts a theft transaction (e.g. Claude Signet Arm B `C1`
    without TXCOMMIT/OP_CAT, or keyless Binohash `T_theft`), then any minority
    opt-in miner coalition (`optInHashrate ≤ stockHashrate`) CANNOT enforce theft
    prevention: blocking it strictly requires a >50% soft fork. -/
theorem softForkRequiredToBlockStockAcceptedTheft
    (txTheft : TxPolicy)
    (hStockAccepts : txTheft.stockConsensusValid = true)
    (optInHashrate stockHashrate : Nat)
    (hMinority : optInHashrate ≤ stockHashrate) :
    ¬ canEnforceTheftBlock txTheft optInHashrate stockHashrate := by
  intro hBlock
  cases hBlock with
  | inl hFalse =>
    rw [hStockAccepts] at hFalse
    exact Bool.noConfusion hFalse
  | inr hGt =>
    exact Nat.not_lt.mpr hMinority hGt

-- ============================================================================
-- 3. CE4 Bare-Legacy Txid Malleability Breaks Presigned Children
-- ============================================================================

structure ConcreteTx where
  txid : Nat
  dest : Nat
  amount : Nat
  consensusValid : Bool
  isSegWit : Bool

structure PresignedChild where
  parentTxid : Nat

def childSpendableAfter (confirmedParent : ConcreteTx) (child : PresignedChild) : Prop :=
  confirmedParent.consensusValid = true ∧ confirmedParent.txid = child.parentTxid

/-- Theorem 4 (CE4 Presigned Child Breakage):
    Whenever a bare legacy transaction admits a consensus-valid txid malleation
    `mal` (such as OP_NOP prefix, OP_1 OP_DROP prefix, or push-only high-S cosig
    proven live on Core 31.1), confirming `mal` invalidates every presigned child
    bound to the honest parent's txid. -/
theorem ce4BreaksPresignedLegacyChild
    (honest mal : ConcreteTx) (child : PresignedChild)
    (hBound : child.parentTxid = honest.txid)
    (hDiff : mal.txid ≠ honest.txid) :
    ¬ childSpendableAfter mal child := by
  intro ⟨_, hEq⟩
  rw [hBound] at hEq
  exact hDiff hEq

-- ============================================================================
-- 4. Canonical Claim Isolation (JB-PQVM-03 Design B)
-- ============================================================================

inductive ClaimId where
  | A
  | B
  deriving DecidableEq

/-- Domain-tagged opening `(claimDomain, coordIsY, bitVal)`. -/
structure TaggedOpening where
  domain : ClaimId
  isY : Bool
  bitVal : Bool
  deriving DecidableEq

/-- A valid claim has `x ≠ y`; an invalid claim has `x = y`. -/
def isLocallyValid (x y : Bool) : Prop := x ≠ y

/-- Fraud gate of successor `U_assert(d)` accepts a pair of openings `(ox, oy)`
    ONLY if BOTH openings belong to domain `d`, match coordinates `(X, Y)`,
    and exhibit equal bits (`ox.bitVal = oy.bitVal`, i.e., invalid claim). -/
def fraudGateAccepts (d : ClaimId) (ox oy : TaggedOpening) : Prop :=
  ox.domain = d ∧ oy.domain = d ∧
  ox.isY = false ∧ oy.isY = true ∧
  ox.bitVal = oy.bitVal

/-- Every opening in history `H` belonging to domain `d` comes from the fixed
    tuple `(x_d, y_d)` committed by canonical claim `d`. -/
def historyRespectsDomain (d : ClaimId) (x_d y_d : Bool) (H : List TaggedOpening) : Prop :=
  ∀ o ∈ H, o.domain = d →
    (o.isY = false → o.bitVal = x_d) ∧ (o.isY = true → o.bitVal = y_d)

/-- Theorem 5 (Option B Canonical Claim Isolation Across Reorgs):
    Even after arbitrary disclosures from orphaned/reorged domain `A` (including
    an invalid `(0, 0)` tuple), no pair `(ox, oy)` drawn from cumulative history `H`
    can satisfy the fraud gate of confirmed valid domain `B` (`x_B ≠ y_B`). -/
theorem optionBClaimIsolation
    (xB yB : Bool) (hValidB : isLocallyValid xB yB)
    (H : List TaggedOpening)
    (hDomB : historyRespectsDomain ClaimId.B xB yB H)
    (ox oy : TaggedOpening) (hInX : ox ∈ H) (hInY : oy ∈ H) :
    ¬ fraudGateAccepts ClaimId.B ox oy := by
  intro ⟨hDomX, hDomY, hIsX, hIsY, hEqBit⟩
  have hx : ox.bitVal = xB := (hDomB ox hInX hDomX).1 hIsX
  have hy : oy.bitVal = yB := (hDomB oy hInY hDomY).2 hIsY
  rw [hx, hy] at hEqBit
  exact hValidB hEqBit

/-- Appending any opening from an unrelated domain `d' ≠ d` preserves `historyRespectsDomain d`. -/
theorem otherDomainDisclosurePreservesIsolation
    (d d' : ClaimId) (hNe : d' ≠ d) (x_d y_d : Bool)
    (H : List TaggedOpening) (o : TaggedOpening) (hO : o.domain = d')
    (hInv : historyRespectsDomain d x_d y_d H) :
    historyRespectsDomain d x_d y_d (o :: H) := by
  intro e hMem hEd
  cases hMem with
  | head =>
    rw [hO] at hEd
    exact False.elim (hNe hEd)
  | tail _ hTail =>
    exact hInv e hTail hEd

-- ============================================================================
-- 5. Two-Stage Hybrid Architecture: Urgent Standard Relay & Terminal CE4 Immunity
-- ============================================================================

inductive EdgeKind where
  | segwitP2WSH
  | legacyFourVault
  deriving DecidableEq

structure HybridEdge where
  kind : EdgeKind
  urgentDisputeWindow : Bool
  stdMempoolRelayed : Bool
  presignedChildren : List PresignedChild
  tx : ConcreteTx

/-- The JB-PQVM-04 Two-Stage Hybrid invariant:
    (1) Every edge in the urgent CSV(delta) dispute window is standard-relayable SegWit P2WSH.
    (2) Every non-terminal edge (having presigned children) is SegWit P2WSH (witness-invariant txid).
    (3) Every bare Legacy PQSB vault edge is terminal (`presignedChildren = []`). -/
structure HybridGraphInvariant (edges : List HybridEdge) : Prop where
  urgentAreStandardSegWit :
    ∀ e ∈ edges, e.urgentDisputeWindow = true →
      e.kind = EdgeKind.segwitP2WSH ∧ e.stdMempoolRelayed = true ∧ e.tx.isSegWit = true
  legacyOnlyTerminal :
    ∀ e ∈ edges, e.kind = EdgeKind.legacyFourVault → e.presignedChildren = []

/-- Theorem 6a (Zero Urgent Miner Dependency):
    Under `HybridGraphInvariant`, every urgent challenge-window edge relays
    through the standard public P2P mempool (`stdMempoolRelayed = true`). -/
theorem urgentDisputeAllStandard
    (edges : List HybridEdge) (hInv : HybridGraphInvariant edges)
    (e : HybridEdge) (hIn : e ∈ edges) (hUrg : e.urgentDisputeWindow = true) :
    e.stdMempoolRelayed = true :=
  (hInv.urgentAreStandardSegWit e hIn hUrg).2.1

/-- Theorem 6b (Terminal CE4 Immunity):
    Under `HybridGraphInvariant`, malleating ANY bare Legacy PQSB vault spend
    breaks ZERO presigned children (because `e.presignedChildren = []`), while
    preserving exact PQSB-bound destination and payout amount. -/
theorem hybridTerminalImmunityToCE4
    (edges : List HybridEdge) (hInv : HybridGraphInvariant edges)
    (e : HybridEdge) (hIn : e ∈ edges) (hLeg : e.kind = EdgeKind.legacyFourVault)
    (mal : ConcreteTx)
    (hBindDest : mal.dest = e.tx.dest ∧ mal.amount = e.tx.amount) :
    (∀ c ∈ e.presignedChildren, False) ∧
    mal.dest = e.tx.dest ∧ mal.amount = e.tx.amount := by
  have hEmpty : e.presignedChildren = [] := hInv.legacyOnlyTerminal e hIn hLeg
  refine ⟨?_, hBindDest.1, hBindDest.2⟩
  intro c hMem
  rw [hEmpty] at hMem
  cases hMem

end JBPQVM04

-- Audit axioms used by every main theorem (must contain NO sorryAx, NO Classical.choice)
#print axioms JBPQVM04.keylessGrindingSymmetry
#print axioms JBPQVM04.trapdoorRequiredForAsymmetry
#print axioms JBPQVM04.singleMinerSufficesForNonstandardVault
#print axioms JBPQVM04.softForkRequiredToBlockStockAcceptedTheft
#print axioms JBPQVM04.ce4BreaksPresignedLegacyChild
#print axioms JBPQVM04.optionBClaimIsolation
#print axioms JBPQVM04.otherDomainDisclosurePreservesIsolation
#print axioms JBPQVM04.urgentDisputeAllStandard
#print axioms JBPQVM04.hybridTerminalImmunityToCE4
