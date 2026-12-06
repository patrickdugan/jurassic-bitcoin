# State-equivalent branch merging: logical versus physical graph

Parent 8ce379b7714cec29d37e58200dbb9924482cafe4. This is a finite abstract graph audit, with no signing, Script generation, or consensus modification.

## Result

For a deterministic trace of N steps, ordinary interval bisection has N terminal intervals and 2N-2 edges. Distinct intervals must retain their identities. Thus the cost is linear in trace length and exponential only in the logarithmic round count. Quotienting by the round number alone would conflate the very step the dispute must identify.

A redundant diamond with two labeled actions per round and identical semantic continuation can collapse to d+1 logical states. Under single-predecessor exact-prevout authorization and distinct output identities, it still requires 2^(d+1)-2 physical template instances. Two outputs with equal witness scripts and values need not be the same UTXO. A shared descendant template does not automatically cover two different predecessors.

If both alternatives are independently established to be witness variants of the same non-witness transaction, and they authenticate the same complete continuation state, the abstract model needs d physical edges. This is a conditional accounting case, not a new Bitcoin construction. In particular, the earlier Lamport history experiment explains why equal txid alone cannot establish claim-state equivalence.

## Equivalence and boundaries

The Python quotient requires equality of claim, program, trace, disputed interval, authenticated endpoint identity, value, timing context, actor, terminal outcome and all labeled future moves. Levels must match. It rejects inconsistent template aliases. The model counts physical instances by propagating predecessor multiplicities through the layered graph. It assumes each distinct template at each physical predecessor creates a distinct successor outpoint; actual transaction bytes and authorization are outside this model.

The five Lean lemmas cover conditional exact-prevout uniqueness, necessary template distinction, witness-independent state under a binding premise, and the two counting recurrences. No proof of Bitcoin consensus, SHA256, PQSB security, or an implementation of native graph compression is asserted.

## Example values

| Depth | Logical states (redundant diamond) | Exact-prevout distinct templates | Conditional witness aliases |
|---:|---:|---:|---:|
| 2 | 3 | 6 | 2 |
| 8 | 9 | 510 | 8 |
| 10 | 11 | 2046 | 10 |
| 20 | 21 | 2097150 | 20 |

A 1024-step interval tree has 2047 distinct semantic states and 2046 physical template instances in this model.

## Reproduce

```sh
cd research/jb-pqvm-03
python -m unittest test_graph_quotient -v
python graph_quotient.py
lean GraphQuotient.lean
```

## Implications for the protocol

Compress the verifier's repeated code and off-chain state first. For a native graph, preserve exact claim identities, independently authorized predecessor transitions, recovery semantics, and authenticated midpoint evidence. A common output script is insufficient evidence for physical graph merging. Before claiming a compressed settlement graph, independently verify its transaction identities and that every witness alternative agrees on the successor state. The existing single-gate prototype and fixed-identity tests remain the native evidence; this package is a mathematical accounting model only.
