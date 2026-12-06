# JB-KLVM-08: bounded word transcripts and exact resource capacity

Parent: [JB-KLVM-07](https://github.com/patrickdugan/jurassic-bitcoin/tree/204b7ffdf31587d8dcd6c0bc88fcad3a6aac21f8/research/jb-klvm-07). Both jobs in [CI 47678383791](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47678383791) independently confirmed green. This successor is an abstract finite-language resource theorem, independent of custody implementation. It creates no Bitcoin scripts, keys, cryptographic proofs, transactions, or signatures.

## 1. Factorization via complete observation transcripts

Fix a deterministic local machine. Its state is initialized from proof identity p and witness w. A step can halt with a verdict, advance to a local state, or issue a complete request q to a deterministic, possibly partial oracle O(o,q) belonging to the output context o. A response a supplies the next local state through a fixed continuation; absence of a response or a failed continuation means abort.

Every step, including a terminal verdict, consumes one unit of execution fuel. Every successful observation additionally consumes its declared nonnegative event charge weight(q,a). All other resource checks can be included in the local transition rule. The model deliberately assumes every output-dependent observation is mediated by this interface: no implicit output dependence in initial state, local rules, weights, or witness admissibility. Any independent eligibility relation must be supplied separately, as in KLVM-04.

The successful run has a finite transcript t of full (request,response) pairs, not merely response bits. Let L(p,w,t) mean local replay accepts under the exact same budgets, verifying every request identity and exhausting the transcript. Let R(o,t) require every recorded response to agree with the output-side oracle. Then

    Accept(p,o) iff exists t: (exists w: L(p,w,t)) and R(o,t).

The proof records each successful observation and checks consistency, and conversely reconstructs the run from local replay and consistent oracle responses. Lean verifies both directions, existential-witness factorization and the bounds on trace length and accumulated event charge. This applies even when a later request depends on earlier observations or repeated private witness data. It does not assume independent witness slots. The entire query descriptor must be counted; a proof-side computation may depend on private data while the output-side consistency predicate sees the complete descriptor. A residual shared input or eligibility condition depending jointly on p and o is not covered by the theorem unless explicitly represented.

## 2. Exact resource-sensitive count

Let E be the finite alphabet of possible complete request/response pairs and let h(c) count its symbols of charge c. With at most d events and total charge at most B, the exact number of syntactically admissible transcripts (including the empty transcript) is

    T(0,B) = 1
    T(d+1,B) = 1 + sum_{c <= B} h(c) T(d,B-c).

Partition nonempty transcripts by their first event. The empty transcript is counted once, not once per remaining budget. This assumes a canonical event alphabet with distinct symbols, an ordered transcript, deterministic charging, and no other information conveyed by framing or termination. It bounds even adaptive query behavior; unrealizable sequences only make the bound looser. If the alphabet contains duplicate symbols the Lean enumeration count is an upper bound.

Lean proves complete and sound enumeration of the bounded traces and equality of the enumeration length to its recurrence, plus membership of every locally accepting trace with alphabet membership. The exact distinct-count claim for a canonical alphabet follows from unique first-event and suffix decomposition. Combining this with the earlier rectangle theorem on the eligible domain yields

    chi(G_eligible) <= T(d,B),

under the stated operational correspondence and alphabet/charge hypotheses. A bound on the number of observation events alone is insufficient when the requests can vary.

For an alphabet of U byte symbols, maximum request length m and maximum response length n, and a fixed framing charge c0, a simple declared model has

    h(c) = sum_{i=0..m,j=0..n: c0+i+j=c} U^(i+j).

This counts lengths as information. It is valid only for a unique representation and a framing convention that can encode the stated lengths. For a single word with length at most m, the cardinality is sum_{i=0..m} U^i, not U^m. The count treats a normal empty response as a value; an absent response is an abort. The absence is not an accepting transcript symbol.

The byte-budget examples are mathematical counts, not estimates of Script costs, grinding work, or security. An actual interpreter's consensus resource limits must independently imply such a charge model and alphabet bound.

## 3. CPU finite audit

The independent Python fixture uses words of length zero or one over byte alphabet {0,1}, fixed finite oracle tables, and a small operational word-stack machine. Each request carries its full word, responses are words or absent, and resource bounds are explicit: machine fuel, an event byte budget with two one-byte length fields, and a separate cap on stack entries and bytes. The stack is checked at every step including halt. The model includes branching, repeated reads, equality, dropping a response, and resource aborts.

The finite audit compares direct recording against every resource-bounded local replay and output-side consistency predicate. It also independently checks the existential-witness relation against the corresponding rectangle union. The count recurrence is compared to explicit enumeration and brute-force Cartesian products. All results are deterministic and CPU-only. No cryptographic semantics are assigned to the tables.

## 4. Implications and remaining obligations

The central change from KLVM-07 is a trace representation theorem for a generic adaptive output-observation interface, with the whole request included. It avoids expanding every Boolean branch into separate paths. The word-stack fixture implements this abstract model, but the Lean theorem is stated for the generic transition relation, not the Python interpreter or Bitcoin Core source.

For actual stock consensus, a concrete correspondence must account for complete query contexts, all output-dependent validation, byte encodings, actual consensus charging, admissible shared input/witness relations, and transcript observability. No mapping from the legacy 201-opcode or 10,000-byte limits to d and B is established in this release. In particular, an internal query descriptor can contain derived data much larger than its instruction encoding; a script byte cap cannot be substituted for a total transcript byte budget. Perfect soundness, computational binding, and efficient witness constructibility are independent.

The exact count is an upper bound for the supplied abstract factorization; it does not rule out general stock-consensus keyless authorization. Spiral's proposed TXCOMMIT remains a functional reference, with consensus activation and cryptographic proof binding outside this model.

## Reproduce

```sh
cd research/jb-klvm-08
python -m unittest test_bounded_transcript -v
python bounded_transcript.py
lean BoundedTranscript.lean
```

Nine new Lean declarations and seven Python tests. CI replays all 80 earlier Lean declarations and 49 earlier Python tests before checking the new package. No production use or real funds.
