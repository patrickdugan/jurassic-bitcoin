# JB-KLVM-10: observation distributions and conditional authorization risk

Parent: [JB-KLVM-09](https://github.com/patrickdugan/jurassic-bitcoin/tree/6bd5da9ad786258fc6305b8e4434e2a771d06070/research/jb-klvm-09), whose two [CI jobs](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47730734379) were independently confirmed green. This package is abstract probability, test-class reasoning and proof auditing, separate from Lightninger and presigned custody. It does not create a Bitcoin transaction, signing primitive, cryptographic search procedure or deployment candidate.

## 1. From existential acceptance to experimental distinguishability

KLVM-03–09 bound the number of observable profiles or rectangles needed for exact perfect soundness. These are bounds on relations. Computational authorization claims also need a probability experiment and an admissible computation class.

Fix a security parameter, authenticated context, a declared public sampling procedure, and two experiments G and B. G supplies a valid authorization instance and its publicly constructible evidence; B samples an invalid instance and its admissible evidence according to a stated distribution. Let the full view available to a verifier be X. Include all public inputs and any randomness accessible to the tested verifier. Let D_G and D_B be the resulting distributions, and let C be the declared class of decision procedures on X. A deterministic verifier's acceptance predicate must belong to C. Randomized verification is handled by including independent coins in X or averaging deterministic tests.

Define the restricted distinguishing advantage as

    Δ_C(D_G,D_B) = sup_{f in C} |Pr_G[f(X)=1] - Pr_B[f(X)=1]|.

If the verifier accepts G with probability at least 1-α and accepts B with probability at most β, then

    1-α-β <= Δ_C(D_G,D_B).

This is a necessary condition, not a proof of security: it follows simply by choosing the verifier as the test. If a justified indistinguishability theorem gives Δ_C <= δ, then α+β >= 1-δ. Any such theorem must apply to the complete accessible view and the actual class including the verifier. If the view omits an input used by the verifier, the argument is invalid. Likewise, a low bad-acceptance rate for one chosen evidence distribution is not computational soundness against all admissible evidence generators.

For a finite catalog with normalized masses μ and ν, the unrestricted bound is total variation:

    TV(μ,ν) = (1/2) sum_x |μ(x)-ν(x)|
             = sum_x max(μ(x)-ν(x),0).

For any test, the absolute acceptance gap is at most TV, and the unrestricted maximum is attained by the positive-difference region. The Lean proof works with integer mass rows and avoids assumptions about cryptographic hardness. Equal total mass yields equality of the positive and negative parts; a supplied maximizing predicate attains the gap. If a catalog repeats labels inconsistently, the row-based positive mass is only an upper bound, not necessarily attainable by a single label test; the exact TV statement uses distinct labels.

A deterministic projection of X cannot increase TV. More generally a coupling with mismatch probability δ gives every test an acceptance gap at most δ, since matched observations have the same verdict. For two equal finite masses, an optimal coupling places min(μ(x),ν(x)) on each diagonal and distributes residual mass across the disjoint positive/negative supports. The minimum mismatch mass equals the positive difference mass. The Python model checks this independently over all 1,225 pairs of mass-four distributions on four labels.

This supplies a defensible way to state an observational obstruction *if* the relevant experiments can be proved indistinguishable. It supplies no such result for actual Bitcoin cryptography.

## 2. Conditional risk across repeated attempts

A one-shot probability does not by itself determine risk over several observations or retries. Let S_i be the probability mass of histories with no event through step i. If for every i (or via a uniform bound on each surviving history)

    b S_(i+1) >= a S_i,  with 0 <= a <= b and b > 0,

then S_n >= (a/b)^n S_0. With S_0=1 and a/b=1-ε, the event probability through n is at most 1-(1-ε)^n. Independence is unnecessary; the conditional hazard premise is essential. If S_i=0, the conditional ratio is undefined, but the mass inequality remains well-defined. The Lean survivalProduct theorem proves the cross-multiplied result without division.

An alternative bound uses cumulative first-event mass H_i. If H_0=0 and H_(i+1)-H_i <= c for each step, then H_n <= n c; clip normalized probabilities at one. The Lean theorem cumulativeFirstEvent proves the additive bound. Union bounds need no independence, but converting an assumed per-query density to a history-conditional hazard requires proof.

The finite audit enumerates every integer probability distribution of total mass four over the eight three-step Boolean histories, checking the conditional and additive bounds whenever their premises hold. Three laws with identical per-stage marginals of 1/2 yield different probabilities of at least one event: perfect correlation 1/2, independence 7/8, complementary events 1. Equal marginals do not determine a joint law.

## 3. Public context and quantifier order

For a public context s, let e_j(s) denote the risk of a fixed test or evidence class j in that context. The maximum of average risks over fixed j is bounded by the average of contextwise maximum risks, but may be strictly smaller:

    max_j E_s[e_j(s)] <= E_s[max_j e_j(s)].

The finite control uses four abstract contexts and four labels. Each fixed label has average risk 1/4, while the average of the contextwise maxima is one. This is a quantifier warning, not a procedure for manipulating any protocol. A meaningful computational guarantee must specify whether admissible computation may depend on a public seed, what is fixed before that seed, and whether the bound is uniform over histories. The exact rectangle and average-error bounds from KLVM-03 also distinguish a fixed input distribution from context-conditioned selection.

## 4. Research verdict

The earlier 80,202 / 80,403 logarithmic catalog bounds are nondecisive. The new probability framework identifies an additional possible route to a restricted lower bound: prove a small distinguishing advantage for a precisely specified full-view experiment under a computational model that includes the verifier. This is separate from proving a small observable support count. A direct application to non-SSI Script would need a source-grounded observation correspondence, a proof-specific authorization relation, admissible witness distributions or bounded generators, concrete cryptographic assumptions, and uniform conditional-risk reasoning. Neither the distributions nor those cryptographic reductions are supplied here.

In particular, a large support of mathematical accepting witnesses cannot be converted into an efficient-prover success rate without a sampling or computational model. A small uniform average error cannot establish adversarial soundness. The experiment classes here contain no real Bitcoin operations or secret material. No stock-consensus construction, impossibility theorem, or cryptographic security guarantee follows from these abstract checks.

## Reproduce

```sh
cd research/jb-klvm-10
python -m unittest test_observation_risk -v
python observation_risk.py
lean ObservationRisk.lean
```

Eight new Lean declarations and six Python regression tests. The new workflow replays the 95 preserved Lean declarations and 62 Python tests. The abstract mass lemmas are kernel-checked; the computational-test-class inequality and exact projection/coupling characterization are mathematical arguments and finite checks, not cryptographic formalizations.
