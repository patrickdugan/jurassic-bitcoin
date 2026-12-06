# JB-KLVM-05: shared separator and observable-profile capacity

Parent: [JB-KLVM-04](https://github.com/patrickdugan/jurassic-bitcoin/tree/9fef22dd657501ae1217c2d5afbc47fddbafaac7/research/jb-klvm-04). The repaired [CI run 47675020689](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47675020689) has two successful jobs. This package advances the mathematical information-bound framework, independent of Lightninger, real transactions, and custody implementation.

## 1. Separate witness consistency from local computation

Let a fixed authenticated state and eligibility domain be given. Model a witness as an assignment to disjoint slot sets S (shared), L (left-private), and R (right-private). Assume the acceptance condition splits into a left constraint on (proof, S, L) and a right constraint on (successor, S, R), using the same S assignment. Then the relation is exactly

    A(p,o) iff exists s:
       (exists l: F(p,s,l)) and (exists r: G(o,s,r)).

This is a separator theorem for existential Boolean constraints. The two private assignments can be eliminated independently because they have no cross-constraints after fixing the shared assignment. The global witness can be reconstructed by gluing the two views that agree on the separator. The Lean lemmas prove both implications, shared-view agreement, and gluing. If an additional condition depends jointly on both private sides, it has to be included in the shared interface or the factorization does not follow.

The finite audit exhausts 65,536 pairs of local constraint tables over two public labels, a binary shared slot and a binary private slot per side. It independently compares explicit joins and existential projection.

## 2. Shared slots are counted by identity

Suppose the common assignment is restricted to a fixed footprint of distinct slots I. If slot i has a finite alphabet A_i, its total assignment capacity is at most

    H = product_{i in I} |A_i|.

Equality holds in the unrestricted Cartesian product; admissibility constraints can reduce this count. Repeated reads of the same slot do not multiply capacity. The ReadTrace lemma proves that equality of assignments on the footprint suffices for equality of the entire ordered sequence of reads. The Cartesian enumeration lemma establishes the two-factor counting law.

This does not justify treating dynamic addresses, branch-dependent query contexts, or other shared data as free. They must be included if the local predicates depend on them. For a varying footprint, use a fixed union of possible shared slots or a justified count of distinct admissible traces. For the local-tree class of JB-KLVM-04, advice constraints that factor can be combined with at most 2^d accepting leaves per common assignment. Thus H times 2^d is a conditional bound; it may greatly overcount the distinguishable behaviors.

## 3. Observable support compression

For any factorized relation A(p,o)=exists s: V(p,s) and B(o,s), define the right support R_s={o:B(o,s)}. If s and s' have the same right support, their rectangles can be replaced by one with the union of their left supports and that common right support. Equivalently, if a profile map q(s) suffices to determine the right predicate, then there is an exact factorization through q(s). The new left predicate is existential projection of V onto that profile class. The Lean quotientByRightProfile and quotientByLeftProfile lemmas formalize this equality of accepted pairs.

Only profiles associated with nonempty rectangles need to be counted. Consequently, the minimum cover is bounded by the smaller of the two numbers of distinct nonempty observable supports. A subset rectangle can also be removed if another retained rectangle contains it. These operations preserve the accepted relation; they need not find its minimum cover.

For a complete diagonal on K labels, the JB-KLVM-04 injection theorem now implies that K cannot exceed the number of available profile classes on either side. On a partial eligibility domain replace K with the conflict-graph chromatic number. The profile capacity can be strictly less than raw witness capacity. It is an exact condition on a supplied factorization, not a guarantee that the quotient can be computed efficiently or realized by a particular execution.

The finite suite exhausts 4,096 three-advice configurations of two-by-two support rectangles, verifies single-side merges, repeated merges, subsumption, and exact comparison with the independent minimum-cover dynamic program from JB-KLVM-03. A separate projection audit checks all 364 read traces of length 0–5 on three binary slots.

## 4. What transfers from JB-KLVM-02's MiniScript?

Inspection of the preserved AuditCorrespondence.lean shows that MiniOp.readWitness addresses a single indexed assignment; duplication and byte-inspection operate on stack values; MiniEnv.checkSig is an abstract context-dependent oracle; TxCtx includes prev, meta, out and txWideValid. Therefore the shared assignment consistency issue identified in JB-KLVM-02 is directly relevant to the separator model. A count of signature-check outcomes alone omits the common witness data on which the checks depend.

The existing MiniScript is an abstract operational model, not a verified translation of the full Bitcoin interpreter. Its readWitness values are unbounded Nat, its size/hash functions are arbitrary, and the full proof-to-execution relation is not an explicit separate constraint language. The present package proves no separator-width or observable-profile upper bound for all MiniScript programs, much less stock Script. A valid application would require a verified decomposition of the actual execution, finite encodings, all cross-context checks, transaction eligibility, and proof provenance.

Spiral's proposed TXCOMMIT remains the functional reference. The observable-profile framework describes what a binding interface must distinguish under perfect proof-specific soundness. A cryptographic commitment gives computational binding, which is a separate game. It would be incorrect to equate the abstract profile count to a security-bit estimate or to infer an opcode lower bound from slot capacity.

## 5. Reproduce

```sh
cd research/jb-klvm-05
python -m unittest test_separator_profiles -v
python separator_profiles.py
lean SeparatorProfiles.lean
```

Eight new Lean lemmas and six Python tests. CI preserves the JB-KLVM-01–04 finite suites and all 59 prior audited Lean declarations. The shared separator theorem and profile equivalence are new formal results for the stated abstract language. The actual Script correspondence, nontrivial concrete capacity bound, computational soundness and new stock-consensus construction remain open.
