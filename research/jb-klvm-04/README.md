# JB-KLVM-04: partial-domain authorization and bounded local-tree capacity

Parent: [JB-KLVM-03](https://github.com/patrickdugan/jurassic-bitcoin/tree/584907bbf55360429d457541dde947cd0794b3e9/research/jb-klvm-03). Its two [CI jobs](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47674181967) succeeded. This work is abstract mathematics; it does not implement a stock-consensus authorization mechanism, cryptographic search, or Bitcoin transaction builder.

## 1. Partial eligibility changes the lower bound

Fix proof labels P, output labels O, required pairs R and forbidden pairs N, with R and N disjoint. Cells outside R∪N are irrelevant. A rectangle cover must include R and avoid N; its behavior elsewhere is unspecified.

Define a graph on R by connecting two required pairs when either crossed pair belongs to N. Exactly as for the full-grid case, the minimum number of sound rectangles equals this graph's chromatic number. The proof in both directions is unchanged except that the color-class projections need only avoid N. The new Lean lemmas formalize both directions.

This is essential when a transaction-wide eligibility rule restricts the domain. For a diagonal with two authorized labels, if neither crossed pair is eligible, one rectangle suffices. A full-grid diagonal lower bound would incorrectly require two. For the complete diagonal on a partial domain, perfect soundness therefore requires the chromatic number of the graph of eligible mismatches, not necessarily K.

For a complete diagonal and at most L transcripts, choose one accepting transcript per diagonal label. Every pair of distinct labels assigned the same transcript forces acceptance of their crossed cells. Count only eligible ordered mismatches. This gives the exact minimum: minimize the total number (or nonnegative weight) of eligible ordered mismatches whose endpoints have the same color, over all assignments to L colors. It is attained by using one rectangle per color class. Overlapping rectangles cannot improve this minimum because any chosen transcript for each diagonal produces a partition with a subset of its accepted cross pairs.

The CPU audit enumerates all 19,767 ternary partial relations for square sizes 1–3 (required, forbidden, unspecified). It compares conflict-graph coloring against minimum rectangle-cover counts over all complete Boolean matrices extending each partial relation. For the 3-label diagonal, it also checks every directed eligibility pattern and each budget 1–3, comparing all partitions against all acceptance matrices.

## 2. Global cardinality and sharp bucket inequality

For a full diagonal on K labels and L transcript values, chosen successful transcripts are distinct under perfect soundness. The new finiteInjectionCapacity theorem proves the injection inequality K≤L directly on initial segments of Nat, by removing one domain value and its image. boundedDiagonalCapacity instantiates it for a factorized verifier. The finite choice of successful transcripts is explicit.

For approximate acceptance, the cost of a bucket with n covered diagonal labels is n(n−1) ordered cross pairs. For any integer q, the exact affine lower bound is

    n(n−1) ≥ 2qn − q(q+1).

The difference is (n−q)(n−q−1), nonnegative for every integer n. Sum across L buckets of total population C:

    E ≥ 2qC − Lq(q+1).

Choose q=floor(C/L) with C=qL+r to recover Lq(q−1)+2rq. Equality holds for buckets of size q or q+1, and a balanced allocation of C into L buckets always exists when L>0. This gives the previous sharp global bound without a termination argument for repeated balancing. The Lean formalization checks the affine inequality, its sum over a list, and equality for balanced lists. The algebraic substitution and existence of the balanced list are stated in the mathematical proof.

## 3. A verified restricted execution-to-rectangle compiler

Define a fixed finite local decision tree with terminal verdicts and two sorts of Boolean query: predicates of P alone and predicates of O alone. At each branch the next query is fixed by previous outcomes. Each accepting leaf describes a rectangle: collect all left-side branch constraints and all right-side branch constraints along that path. Union over accepting leaves exactly equals the acceptance relation.

The Lean localTreeRepresentation theorem proves this compiler correct for the defined language. If the maximum depth is d, there are at most 2^d accepting leaves. localTreeLeafCapacity and capacityPow establish this bound. Since each accepting leaf contributes at most one rectangle, the partial-domain conflict graph must be colorable with at most 2^d colors for any sound complete representation.

If a protocol also has H possible common advice values, each selecting a fixed tree of depth ≤d, the union has at most H·2^d rectangles. Any side conditions for an advice value must themselves factor into local predicates. If d bounds messages in bits, this is a leaf-capacity bound; for a general shared variable-length bit string of length ≤d, the number of strings is 2^(d+1)−1 unless a prefix-free or fixed-width encoding is enforced. Do not confuse these conventions.

This model is substantially narrower than non-SSI Script. An actual correspondence would have to count every shared witness slot, query description, context-dependent intermediate, branch outcome, and proof claim on which either local predicate depends. Arbitrary joint constraints cannot be inserted into a local query. Existential advice may be very large; the number of Boolean signature outcomes does not bound its cardinality. No proof that a Bitcoin Script with a given opcode count yields such a tree with a small advice space is supplied.

## 4. Relation to the proposed TXCOMMIT

The previously documented Spiral extension directly tests a commitment to transaction state under its proposed semantics. Its information role can be represented abstractly by a shared commitment, with proof provenance, canonical serialization, and computational collision resistance supplied separately. The cardinality and average-error bounds here are exact for their abstract relation and distribution. They do not quantify computational cryptographic security or justify a new consensus rule.

A bound on existing consensus must establish the actual language-to-local-tree correspondence and the total shared advice budget. The 201-opcode limit alone provides neither. This package deliberately stops at the verified abstract boundary. The next step is a source-grounded semantic accounting theorem for a restricted language, with the shared advice included explicitly.

## Reproduce

```sh
cd research/jb-klvm-04
python -m unittest test_partial_capacity -v
python partial_capacity.py
lean PartialCapacity.lean
```

CI preserves the JB-KLVM-01/02/03 Python and Lean baselines, then checks six new Python tests and eleven new Lean lemmas. The new finite audits are exact and deterministic; no real funds or production use.
