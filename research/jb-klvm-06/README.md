# JB-KLVM-06: dependency analysis and minimum structural separators

Parent: [JB-KLVM-05](https://github.com/patrickdugan/jurassic-bitcoin/tree/4ac83154e571294e5ea11f1142aca0ed906c00be/research/jb-klvm-05), whose [CI run 47675495382](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47675495382) has two independently confirmed successful jobs.

This package formalizes a finite Boolean constraint language, independent of Bitcoin transaction construction and custody. The objective is to test the exact premises of the information bounds in JB-KLVM-03–05. No stock-consensus correspondence, computational security theorem, or new keyless implementation is claimed.

## 1. A verified dependency analysis

Expressions contain constants, indexed variable reads, negation, conjunction and conditionals. Variables are proof label P, output label O, or an indexed common/private Boolean slot. The syntactic dependency set of a conditional includes its guard and both branches. For any two environments agreeing on every variable in that footprint, the evaluations agree. Lean checks this by structural induction. A list of conjunctive constraints has a footprint given by the union of their expression dependencies.

This is deliberately conservative. For example, if g then x else x depends syntactically on g and x, while its result depends semantically only on x. A syntactically joint predicate can therefore be semantically separable. A failure to certify the restricted language is not a universal impossibility theorem. The exact semantic footprint can be computed in the tiny finite test fixture by single-variable changes; no efficiency claim is made for general programs.

## 2. Automatic placement of conjunctive factors

Given explicit conjunctive factors, form their primal graph: a factor connects every pair of variables in its dependency footprint. Pin the proof and output variables to opposite sides. A factor mentioning both public variables is outside the structural partition class. A factor mentioning only one public variable belongs on that side. Factors mentioning neither may be placed on either side. A witness variable used by factors on both sides must be included in the common assignment.

For any placement with no joint public factors, the accepted relation factors exactly through the shared slot assignment. The proof constructs a global environment by gluing the local environments that agree on every shared slot. The no-cross-public hypotheses ensure that a shared variable is a witness slot rather than the opposing public input. The two local predicates use only the restriction of advice to the overlap. These facts are proved in Lean (dependencySeparatorFactorization and left/rightUsesOnlyShared).

Under the stated Boolean-slot model, a shared footprint of k distinct slots gives at most 2^k advice assignments, before the observable-profile compression in JB-KLVM-05. If the declared finite alphabets have sizes D_i, the raw capacity is at most product D_i. For fixed-width encodings, integer slot weights may instead be declared bit widths; this is a cost model, not an estimate of actual consensus resources.

## 3. Exact minimum weighted structural cut

For a fixed set of factors, nonnegative slot costs, and no permission to remove P or O, the minimum cost of common slots over valid factor placements equals the minimum cost of a slot vertex cut separating P and O in the primal graph.

Proof, direction one: remove all variables used on both sides of a valid placement. Each remaining factor is confined to its assigned side, so there is no path from P to O. The shared-slot set is a cut.

Proof, direction two: remove a separating slot set C. A factor's remaining vertices form a clique, and hence, if nonempty, belong to a single remaining connected component. Place every factor in the P component on the left and every factor in the O component on the right; place unpinned components on either side, consistently. Factors containing only removed variables may be assigned arbitrarily. Any variable not in C then belongs to at most one side, so the resulting shared set is contained in C. Nonnegative costs establish the reverse inequality. This is an exact mathematical statement for structural footprints. Lean formalizes the dependency and gluing premises; the graph minimum equivalence is proved here and independently tested, not kernel-formalized in this release.

The finite implementation compares exhaustive neutral-factor placements with independent graph reachability after removing slot subsets. It enumerates all 32,768 families of nonempty supports on two public and two private Boolean variables, including 30,720 families that contain a joint public factor. The 2,048 structurally separable families are also checked under two unequal slot-cost vectors. In an independent evaluation audit, all 4,096 triples of two-variable Boolean constraint tables on the chain P–X–Y–O are evaluated both jointly and by the selected separator. This validates the finite factorization without deriving concrete cryptographic predicates.

## 4. Scope against the original interpreter

The preserved JB-KLVM-02 MiniScript reads an indexed witness, maintains a stack and code-separator position, branches on stack values, and calls a context-dependent abstract signature-check oracle. Its natural-number values, arbitrary size/hash functions, abort semantics and context-dependent oracle are not the Boolean language above. The new structural checker cannot be applied to that interpreter without a separate faithful lowering of acceptance into finite expressions, including branches, aborts, eligibility, shared contexts, and joint predicates. In particular the signature-check result cannot be classified as local simply from its name; a dependency proof must justify that placement.

The structural cost is the minimum over placements of the supplied factorization, not over all semantically equivalent factorizations. Introducing auxiliary variables, eliminating constraints, or changing encodings changes the graph. A lower bound on that structural cost alone is not a lower bound on the number of Bitcoin opcodes. The old-state/transaction binding, computational soundness and public constructibility issues from JB-KLVM-02 remain independent.

## 5. Verification

```sh
cd research/jb-klvm-06
python -m unittest test_dependency_separator -v
python dependency_separator.py
lean DependencySeparator.lean
```

Seven new Python tests and seven new Lean declarations. CI replays the prior 35 Python tests and 67 Lean declarations before checking the successor. No native spending tests, solver runs, GPU use, or changes to existing baselines.
