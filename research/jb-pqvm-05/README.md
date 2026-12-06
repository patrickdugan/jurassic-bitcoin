# JB-PQVM-05: authorization assumptions and contributor coverage

Parent: [JB-PQVM-04](https://github.com/patrickdugan/jurassic-bitcoin/tree/a63ec2836182142522e5ea1b12ff392534a9e69a/research/jb-pqvm-04). Its 77 native checks and nine conditional Lean lemmas remain evidence for the specific construction.

## D: strengthen the mathematical statement

The JB-PQVM-04 symmetry lemma assumes digestUniform. The new finite model identifies its sufficient premise: equal accepting counts in equally sized uniform sampling spaces. If c of M candidates pass, the independent sampling success probability is c/M. The expected number of trials is M/c for c>0; c=0 gives no success. For a budget B the expected truncated trial count is the sum of (1-c/M)^i for i=0,...,B-1. Equal counts imply equal laws under independent sampling. This is elementary conditional mathematics, not a proof that the actual legacy digest distributions have equal counts or that all public predicates share them.

A public deterministic gate can distinguish allowed and disallowed outputs by construction. This is a countermodel to the inference from publicness alone to uniform work. It is not an existing Bitcoin Script implementation. A new stock-consensus candidate must supply an independently enforced binding between the verified successor and actual transaction. The broad impossibility claim in JB-PQVM-04 is therefore beyond the established result.

## B: distributed setup coverage prerequisite

For total pool size N, contributor i supplies n_i items and a spend selects h distinct items. The smallest possible count from contributor i, absent additional restrictions, is max(0,h-(N-n_i)). Every contributor is mandatory only if h>N-min_i n_i. This is exact for the abstract unconstrained selection family.

A split of 54 items into 3 groups of 18 with 8 selections does not force contribution from each group. Explicit positive quotas could enforce coverage, but quotas have to be checked by the actual verifier and included in the concrete resource/security analysis. Coverage alone supplies no one-of-N cryptographic security reduction, secrecy guarantee, or deletion ceremony. The code does not create PQSB pools, modify a signer, or generate spends.

## C: independent search for an ossified authorization relation

A candidate is admissible for further research only if it states the actual consensus predicate, the application relation, exact output binding, completeness for post-funding choices, and the assumptions about secrets and miners. Compare the native JB-FAD05 and patched Spiral Signet evidence without conflating their validation semantics. The construction-specific negative result does not exhaust all Script programs.

## A: custody integration

The companion SatsHedgeZero branch adds a read-only UTXORef hybrid custody observation adapter. It keeps urgent recovery and terminal custody separate, and retains the reduced CPU fixture label. It does not authorize funds or replace the native graph compiler.

## Verification

```sh
cd research/jb-pqvm-05
python -m unittest test_assumption_audit -v
python assumption_audit.py
lean AssumptionAudit.lean
```

Six abstract Lean lemmas and six Python tests, including exhaustive small finite coverage and equal-count checks. The workflow verifies this package independently. Actual distributed setup, native multi-stage checkpoint integration and full-strength level-124 native benchmark remain open in this branch.
