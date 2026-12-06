# JB-KLVM-02: independent review preparation

Base: [JB-KLVM-01 immutable bundle](https://github.com/patrickdugan/jurassic-bitcoin/tree/3929dbf1b936c5cb2fa53fc58c92c0c5c12c8bcb/research/jb-klvm-01). The prior [CI run 47668571243](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47668571243) was independently checked: both finite-model and Lean jobs succeeded. Its archived axiom report lists 18 axiom-free theorems and three using propext. This is a scope review, separate from Lightninger, PQSB graph optimization, and live transaction engineering.

## Source-grounded findings

1. **SODT representation and realization are distinct obligations.** The baseline Lean ScriptTree contains concrete signature values at individual nodes. retargetTree rewrites those independently. sodtPublicResignPreservesEval proves evaluation equality for the rewritten abstract tree, not existence of one witness for the same locking script. The source has no concrete Script-to-tree compiler, witness-sharing semantics, or inverse realization theorem. An abstraction may still be valid for fixed script/witness/context, provided its queries and halts preserve actual semantics. A coverage theorem for all existing Script is a separate result. The finite Boolean shared-slot example in this bundle demonstrates why local satisfiability alone does not imply joint realization. It is not a concrete Bitcoin counterexample.

2. **Synthetic reference checker omits a binding.** In baseline finite_models.py, run_sodt_obstruction_audit's nested txcommit_verify separately checks proof_ok over claimed_out/claimed_val and equality of a supplied digest with the actual digest. The regression suite checks the honest case and mutations of the claimed output or the digest, but does not establish that the digest was derived from the proof's claimed output. A corrected synthetic reference should derive the expected commitment from authenticated proof scope and compare it with the actual commitment, or directly equate claimed and actual labels in a toy model. The Lean theorem txCommitPlusProofSoundnessDerivesAuthSoundness already states an explicit binding premise. The existing patched Signet result is independent evidence; this finding concerns only the synthetic checker.

3. **The fixed-point result is conditional.** preFundingFixedDigestImpossible assumes hNoFixedPoint. Dependency of a digest on a funded constant does not prove nonexistence of a fixed point, nor does it establish a quantitative search lower bound. Distinguish exact impossibility, computational infeasibility, and a model of random functions. The finite Boolean audit demonstrates the elementary distinction without modeling SHA256.

4. **Work and resource claims require a separate model.** The two-round inequalities are arithmetic consequences of stipulated work expressions. They do not establish the distributions, independent trial costs, permissible choices, proof conditioning, or soundness of an actual Bitcoin predicate. The resource corollaries apply to concrete supplied layouts. A claim that these bounds exclude all inline verifiers or all remaining Script mechanisms requires a lower bound over a stated class. The large existing Circle-STARK example is a measured workload, not a minimality theorem.

5. **Contract scope needs refinement.** SpecSoundness asks for existence of some authorized proof; SpecCompleteness allows a witness unrelated to the particular proof supplied. Those may express output-set safety but do not by themselves express proof provenance, public constructibility, computational soundness or absence of discretionary secret authorization. SpecPostFundingSelection only demands two distinct permitted outputs, which can also be a prefixed finite menu. Value conservation is modeled for one input. A richer contract should identify which claim a witness certifies, capabilities and time horizon, old-state authentication, funding-time versus later choices, and total input/output accounting.

6. **Enforcement is not activation.** The majority result follows from its model's definition. Local filtering cannot change stock validity. Whether a consensus restriction is activated and enforced by a network is a deployment question with economic-node and chain-selection assumptions; do not infer a universal threshold from the model.

The complete 21-entry theorem ledger records categories and scope limits. These findings neither refute the valid conditional lemmas nor establish a new consensus construction.

## Prepared checks

- Five Python regression tests over abstract Boolean/label models and the baseline theorem inventory.
- Four small Lean lemmas about shared-slot realizability, proof scope, fixed points, and realization of an accepted abstract tree.
- CPU-only CI that replays the previous finite models and axiom audit before executing the new preflight.

This package is review preparation. It contains no real transaction builder, signer, or new consensus proof. Native consensus coverage, a computational cryptographic model, and any candidate realization are still open. See HANDOFF.md for the actual review task.
