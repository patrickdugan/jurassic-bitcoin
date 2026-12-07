# JB-KLVM-12: decision gate for the original keyless BitVM objective

Parent: [KLVM-11 repaired bundle](https://github.com/patrickdugan/jurassic-bitcoin/tree/23b236204a30614e8f6d6f5ee4b12789e9c15ced/research/jb-klvm-11). Both [CI jobs](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47740448814) independently checked green. This is a pinned-source evidence and mathematical scope audit, with no new consensus execution or cryptographic search.

## Decision

**Park the abstract KLVM extension sequence.** The stock-consensus, miner-opt-in, proof-conditioned dynamic-output goal remains open. The existing source record establishes useful primitives and conditional patched-consensus references. It does not supply a verified stock-consensus keyless construction or a universal impossibility theorem. In particular, the actual full-view conditional distribution or computational simulator needed by KLVM-10/11 remains missing.

## 1. Original objective

The target is public proof-conditioned authorization of the actual successor state and payout after funding, without discretionary reserve-signing keys. Proof provenance, old-state authentication, output binding, value accounting, and state continuity belong to the application statement. Inclusion by an opt-in miner may admit a consensus-valid nonstandard transaction. It cannot supply an authorization rule absent from stock validation. Network convergence under a proposed consensus change is a separate question; a fixed hashrate threshold is not established by the previous abstract model (see KLVM-02 erratum 7).

This objective follows the original Jurassic Bitcoin and Spiral research, independent of presigned PQSB custody graphs and Lightninger integration. The four Jurassic proposal lanes in the pinned [ossification note](https://github.com/patrickdugan/jurassic-bitcoin/blob/1444bd4a73cf028c6d88f6a8a6dd58443e26ee68/docs/grants/four_ossification_proposals.md) concern transcript multiplicity, identifier bifurcation, carrier topology and policy-envelope mapping. Their documented relay and overlay results are not a proof of the full authorization objective.

## 2. Audit of existing evidence

| Source lane | Demonstrated scope | Remaining decisive gate |
|---|---|---|
| JB-FAD05 (stock Core) | Consensus-enforced subset attestation and restricted equivocation condition in finite native fixtures | Proof verification and full payout policy remain external; discretionary setup remains. The documented unauthorized-policy acceptance refutes full authorization for this fixture. |
| Spiral Keyless CHECKSIG | Proposed transaction-commitment equality interface | Requires proposed consensus rules and correct application verifier; a digest check alone is insufficient. |
| Spiral private Signet | Finite-policy dynamic settlement on research-patched consensus; stock and patched validation diverge on the documented control | Activation, application completeness, independent implementation and validation cost remain open. |
| Spiral state-linked verifier | 72-stage Fibonacci PLONK/Circle-STARK fixture, old/new state binding in patched interpreter | General application proof, production proof soundness, compiler correctness, block/relay execution, availability and recovery. |
| Native Nova | Off-chain compressed Nova verification of a header-chain statement | No integrated L1 proof-conditioned payout statement or state-linked Nova verifier. |

The exact source pins, Git blob identities, source anchors and gate classifications are in decision-ledger.json. The following findings are directly supported by the pinned documents.

* [JB-FAD05 enforcement classification](https://github.com/patrickdugan/jurassic-bitcoin/blob/1444bd4a73cf028c6d88f6a8a6dd58443e26ee68/docs/JB-FAD05.md#enforcement-classification) explicitly separates consensus-enforced subset attestation from referee-only application policy and trusted setup. No full BitVM challenge circuit for that application statement is implemented. The [native fixture CI](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/45012434031) independently shows both hosted jobs succeeded. This is a construction-specific boundary; it cannot classify every non-SSI Script.
* [Spiral's draft](https://github.com/patrickdugan/Spiral/blob/c22156ebe1401a40f8e3e1ac1801d1ff4dc6b861/BIPSpace/Keyless-CHECKSIG/bip-keyless-checksig.md) explicitly calls TXCOMMIT an unsubmitted consensus research proposal and requires the application proof result to be tied to the actual commitment. The draft's implementation-status section describes the earlier reference interpreter. The later [custom Signet report](https://github.com/patrickdugan/Spiral/blob/c22156ebe1401a40f8e3e1ac1801d1ff4dc6b861/Private%20Signet/RESULTS.md) records a patched Core experiment. These statements are chronological, not contradictory deployment claims. The custom network is not stock consensus, and the successful inclusion of the intended settlement on an unupgraded observer does not establish stock enforcement. The archived [Signet CI](https://github.com/patrickdugan/Spiral/actions/runs/45187341988) independently shows all three jobs succeeded.
* [The state-linked verifier](https://github.com/patrickdugan/Spiral/blob/c22156ebe1401a40f8e3e1ac1801d1ff4dc6b861/BIPSpace/Keyless-CHECKSIG/state-linked-verifier.md) specifies its conditional safety induction and identifies the actual workload as an eight-query-group 32-row Fibonacci PLONK example. Its terminal policy chooses between two precommitted recipient keys. The 72 linked transitions are checked in an opt-in interpreter harness, without daemon mining. Do not promote that to arbitrary application proof authorization, a mined verifier-chain result, or a production security estimate. The document explicitly leaves compiler correctness, proof soundness, availability, recovery, fees and block/relay tests open.
* [The Nova receipt](https://github.com/patrickdugan/Spiral/blob/c22156ebe1401a40f8e3e1ac1801d1ff4dc6b861/BIPSpace/Keyless-CHECKSIG/results/native-core-nova-2026-11-12.json) distinguishes an isolated Core interpreter vector suite from native compressed Nova header-chain verification. It sets complete_l1_validity_spend_implemented to false. Both underlying hosted jobs ([Core](https://github.com/patrickdugan/Spiral/actions/runs/43141261683), [Nova](https://github.com/patrickdugan/Spiral/actions/runs/43139772701)) independently show success. Neither is evidence of an integrated on-chain Nova payout verifier.

## 3. Applying KLVM-11: a blocked reduction

For a fixed authenticated application context and a precisely declared eligible output relation, a valid versus invalid experiment must specify which proof and witness are generated, what constitutes proof-specific authorization, the complete verifier-accessible history, and the bounded computation class. The bad-instance soundness condition must cover admissible evidence choices rather than one arbitrarily chosen distribution. Context chosen before or after public randomness must be identified. Resources and stopping rules must be counted.

KLVM-11's statistical sufficient condition uses C_0, the overlap of the initial full-context laws, and a justified bound on the actual next-observation conditional TV distance at every shared history. A computational version requires an actual simulator and a resource-preserving reduction for the declared verifier-accessible view. These conditions cannot be inferred from the archived finite test pass, an accepting support count, a successful subset-attestation fixture, or a stipulated independent trial law.

The original FAD05 source provides concrete negative evidence for its application-level authorization claim, so no new probabilistic obstruction is necessary to reject that claim for that fixture. It does not provide the conditional kernel laws for a general stock-consensus class. The Spiral reference intentionally separates valid and invalid commitments under new semantics; a small-TV premise cannot be assumed merely from the similarity of underlying observations. None of the reviewed lanes supplies a justified conditional-kernel bound or computational simulation result for the original stock-consensus class.

**Verdict:** the simulation framework is ready as a conditional proof method. Its proposed cryptographic application is blocked on missing concrete premises. Further abstract lemmas cannot remove that blocker.

## 4. Research allocation

Keep two lanes with distinct acceptance criteria.

- Stock-consensus lane: open research question. Reopen only on a precise, independently reviewable mathematical candidate or a class-specific theorem with actual cryptographic and interpreter correspondence premises. Continue to preserve the KLVM-02 SSI scope restrictions; the coarse resource bound of KLVM-09 is nondecisive. Do not treat local policy as a new consensus rule.
- Proposed-consensus reference lane: review the application statement and proof provenance, compiler/refinement correspondence, conditional cryptographic soundness, resource and availability obligations, and activation boundary of the existing reference. A state-linked proof verification result needs the real application relation and independently justified proof parameters. Keep production disabled and separate from the original stock-consensus claim.

The next milestone should be a reviewable claim with a genuinely new mathematical or independently validated source premise, rather than KLVM-13 as another abstract extension.

## 5. Verification

The source ledger pins eight exact documents/receipts and verifies their Git blob identities and literal source anchors. Five historical CI run statuses were independently inspected through GitHub; this does not rerun the underlying historical native tests. The new CI replays all 112 existing audited Lean declarations and 75 existing Python tests, plus seven new evidence-ledger tests. The source-byte check downloads only pinned public text documents, with no Bitcoin software build, keys, funds or network experiments. The seven tests validate ledger consistency and scope guards; they are not a formal proof that every narrative interpretation is correct. No new Lean theorem was added intentionally.

```sh
cd research/jb-klvm-12
python -m unittest test_decision_audit -v
python decision_audit.py
python decision_audit.py --verify-sources
```
