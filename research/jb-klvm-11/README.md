# JB-KLVM-11: sequential simulation and full-view overlap bounds

Parent: [JB-KLVM-10](https://github.com/patrickdugan/jurassic-bitcoin/tree/2e0fcbd65d5fcf961f21ffcde34553c1ecf3d3d9/research/jb-klvm-10). Both jobs of [CI 47735309546](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47735309546) independently confirmed successful. This work is abstract finite probability and proof verification; it is independent of custody, signing, transaction construction, cryptographic search or deployment.

## 1. A precise sequential simulation condition

Let G and B be two declared experiments, and let h denote the entire observable history at a given stage, including public context, auxiliary inputs, framing, and observable resource/terminal outcomes. Write mu_i(h), nu_i(h) for the normalized prefix probabilities. The conditional next-observation kernels P_h and Q_h may depend on the full history, so latent state and adaptive decisions are allowed to affect the conditional law. They must be the true conditional kernels of the declared experiments, not unconditional marginals or unjustified memoryless approximations.

For shared prefixes with positive mass in both experiments define delta_h = TV(P_h,Q_h). The overlap of the current prefix laws is

    C_i = sum_h min(mu_i(h),nu_i(h)) = 1-TV(mu_i,nu_i).

The next full-view distribution consists of the prefix and one new observation. For every common prefix and next label x,

    min(mu_i(h) P_h(x), nu_i(h) Q_h(x))
       >= min(mu_i(h),nu_i(h)) min(P_h(x),Q_h(x)).

Summing proves the history-weighted overlap inequality

    C_(i+1) >= C_i - sum_h min(mu_i(h),nu_i(h)) delta_h.

Zero-mass shared prefixes contribute zero; their undefined conditional kernels can be assigned arbitrary normalized laws for bookkeeping. This derivation assumes a common discrete transcript alphabet, normalization, distinct full-prefix labels and unique next-label representations. For public context distributed differently between experiments, initialize C_0 using the overlap of the actual context laws.

If every shared prefix at stage i satisfies delta_h <= eps_i, then C_(i+1) >= (1-eps_i) C_i. Therefore

    TV(mu_d,nu_d) <= 1 - C_0 product_{i=0..d-1}(1-eps_i).

For equal initial context laws C_0=1. The result handles history dependence and adaptive observations without independence. A full-view acceptance predicate inherits the bound on its acceptance-probability difference by KLVM-10. Randomized verifiers can be included using common independent randomness in the view, with an explicit distribution. If terminal outcomes are observed, pad to a fixed finite horizon with distinct absorbing terminal labels, preserving abort versus normal termination; discarding that distinction can erase TV.

The weighted inequality can be sharper than the worst-case product bound. The product is sharp in general: one abstract law always emits 0, while another emits 1 with probability eps independently at each stage. At horizon d their overlap is (1-eps)^d. With eps=1/4 and d=4, TV is exactly 175/256.

## 2. Formalization and scope

SequentialSimulation.lean imports the actual pinned KLVM-10 ObservationRisk module. It proves the row overlap/positive-gap identity, scaling inequality, exact list expansion bound with local retained-overlap hypotheses, history-weighted bound and connection to the previous test-gap theorem. The uniform numerator iteration is proved for common-scaled nonnegative integer masses.

To interpret the integer theorem probabilistically, at a given stage put both normalized conditional kernels over a common positive denominator D. Their integer overlap is at least r if local TV is at most 1-r/D. Multiplying prefix numerators by kernel numerators scales the parent total by D. Thus the normalized overlap lower bound follows by division and iteration, with a separate denominator at each stage if needed. The normalized probability calculation and distinct-label interpretation are mathematical corollaries, not a mechanization of probability measures or cryptography. The mass-row list may overcount if the same label is represented by inconsistent duplicates; the exact TV identity on labels uses a canonical catalog.

If two full-view experiments admit simulations through the same ideal experiment, and their verifier-test acceptance errors are at most eps_G and eps_B respectively, their acceptance gap is at most eps_G+eps_B by the triangle inequality. The new Lean commonSimulatorGap theorem verifies the one-sided arithmetic needed by that argument. The reverse inequality follows by swapping the experiments. A computational version needs the simulator and test-class reductions to preserve the resource class, public input distribution, auxiliary information and access to randomness. A statistical theorem on a reduced view cannot be substituted for that premise.

## 3. Independent finite verification

The CPU fixture enumerates 27 adaptive binary history laws (a separate conditional probability from {0,1/2,1} at each of three possible prefixes). It compares all 729 pairs at two stages, computes exact rational overlap and both the weighted and product bounds, and checks every deterministic terminal test on the four history labels. It also evaluates a sharp four-step example, validates normalized probabilities, and checks 125 triples of simple laws for the common-ideal triangle bound.

Three controls expose gaps in simulation claims:

* Equal per-step marginals can coexist with different full history laws (correlated versus independent fair observations: full TV 1/2).
* Two distributions can have equal projected observation marginals but disjoint joint public-context/observation supports (projected TV 0, full TV 1).
* Merging normal terminal and abort labels can erase a complete distinction.

These are small abstract probability controls, not a model of any real cryptographic operation or authorized Bitcoin spend.

## 4. Implication for the keyless authorization question

KLVM-09's cardinality envelope is nondecisive. KLVM-10 established the necessary completeness/soundness versus distinguishing-advantage inequality. This package supplies one sufficient *proof obligation* for a small full-view statistical advantage: prove a uniform conditional kernel bound at every shared history, or use the weighted bound with justified history probabilities. A computational simulation proof would instead establish indistinguishability of the full accessible experiments within a specified resource class, including the verifier. Both require concrete distributional and correspondence assumptions.

For stock consensus or the original Binohash-style research objective, no such actual conditional kernel bound, simulator, or full-context correspondence is established here. It would be invalid to use the toy laws as evidence of ECDSA/SHA behavior, or to equate a mathematical trace with an efficiently realizable authorization witness. The next decision gate is whether a proposed security claim can supply those premises for a precisely restricted class. If not, retain the open status rather than extending the abstract framework indefinitely. The proposed Spiral TXCOMMIT semantics remain a functional reference, with a separate activation and computational soundness lane.

## Reproduce

```sh
cd research/jb-klvm-11
python -m unittest test_sequential_simulation -v
python sequential_simulation.py
mkdir -p /tmp/klvm11-olean
(cd ../jb-klvm-10 && lean -o /tmp/klvm11-olean/ObservationRisk.olean ObservationRisk.lean)
LEAN_PATH=/tmp/klvm11-olean lean SequentialSimulation.lean
```

Nine new Lean declarations and seven new Python tests. Hosted CI replays the 103 preceding Lean declarations and 68 preceding Python tests and verifies the pinned KLVM-09 public source anchors. No actual stock-consensus construction, universal impossibility theorem or cryptographic security guarantee is claimed.
