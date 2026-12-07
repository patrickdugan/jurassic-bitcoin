# JB-KLVM-09: source-grounded legacy resource ceiling audit

Parent: [JB-KLVM-08](https://github.com/patrickdugan/jurassic-bitcoin/tree/a900c644ee2e3b5d58750fb39044f9d38b8464a1/research/jb-klvm-08). Both jobs in [CI 47709505830](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47709505830) independently confirmed green. This work is a mathematical upper-bound audit and public source inspection. No actual new Bitcoin Script candidate, transaction creation, signature generation, cryptographic search or deployment.

## 1. Complete requests can be reconstructed from fixed local data

KLVM-08 counts complete request/response transcripts. Counting the raw serialized query descriptor at every event is often redundant. For a deterministic local program whose entire initial input and environment are fixed, unfold the successful/rejected execution into a binary observation tree (for Boolean responses). The query at a node is completely determined by the initial data and earlier responses. Local computation between queries can be folded into the node transition. Assume total finite execution under a resource cap and that all observations of the opposing input are represented by those Boolean responses.

Every accepted leaf has a response string of length at most d, and these strings are prefix-free for a fixed tree because a terminal state cannot consume further responses. The complete trace is reconstructed by traversing the tree on that exact response string. Thus there are at most 2^d accepted traces per fixed initial input, rather than the sum of all strings of length <=d. This bound includes early termination; it is conditional on determinism and explicit accounting of all other data and side conditions.

If a finite catalog has H possible initial inputs, and each induces a tree of depth <=d, the union contains at most H*2^d accepted traces. The catalog is counted once. Distinct traces can coincide across catalog entries, so the product is an upper bound, not necessarily attained. Lean verifies decoding, injectivity of accepted response strings within a fixed tree, prefix-freeness, per-tree capacity, and the catalog product.

For factorization, one can take the common transcript to consist of the complete local input u and its exact accepted response sequence. The left predicate checks that u is an admissible encoding of the proof/witness and replays the tree. The right predicate verifies consistency of the reconstructed queries with the opposing context. Apply the KLVM-08 trace characterization and KLVM-04 partial-domain rectangle theorem only when all their premises hold. In particular, if the tree depends on p outside u, the catalog must also account for that dependence; if it depends on o outside the observation interface, this factorization is not justified.

## 2. Pin the actual interpreter resource rules

The source ledger uses Bitcoin Core commit [d0f6d995](https://github.com/bitcoin/bitcoin/tree/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3), the pinned source used by KLVM-02. Both exact Git blob identities are checked by CI, along with 15 source anchors.

- [script.h:28–43](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/script/script.h#L28-L43) defines the 520-byte element, 201 counted-opcode, 10,000-byte script and 1,000 stack-entry limits.
- [interpreter.cpp:427–454](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/script/interpreter.cpp#L427-L454) checks the BASE script byte cap, initializes the counter, and counts opcodes.
- [interpreter.cpp:1057–1073](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/script/interpreter.cpp#L1057-L1073) and [320–343](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/script/interpreter.cpp#L320-L343) show the single-signature checker interface. [1115–1119](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/script/interpreter.cpp#L1115-L1119) charges the number of keys for a multisignature operation; [1166–1178](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/script/interpreter.cpp#L1166-L1178) decrements remaining keys on each checker call. Thus successful BASE EvalScript invocations have at most 201 such Boolean checker calls; the bound is conservative.
- [interpreter.cpp:1996–2052](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/script/interpreter.cpp#L1996-L2052) evaluates scriptSig and scriptPubKey sequentially with separate EvalScript counters, before possible extra P2SH/witness evaluation. For one bare legacy input without either extra path, this gives at most 402 checker calls across the two invocations; with a push-only unlocking script, at most 201.

These are per-invocation source-accounting bounds, not counts of internal hash operations or proof complexity. Miner-direct inclusion changes relay policy, not these consensus checks. Tapscript, P2SH, multiple inputs, transaction-wide rules, nonfixed flags or local context, and implicit input/output dependencies require separate treatment. The correspondence to the abstract response tree is source-motivated, not kernel-mechanized; a full proof needs a faithful interpreter model, including checker state, aborts, eligibility and all context inputs.

## 3. Concrete consequence: the coarse ceiling is nondecisive

Fix the bare legacy locking script and the local context. Assume the only varying local input is the complete raw scriptSig byte string and all proof-side restrictions on that input are represented in the left predicate. The catalog of possible strings of length <=10,000 has size

    W = sum_{i=0..10000} 256^i.

Invalid encodings are included only for an upper bound. This count includes variable lengths. It satisfies 2^80000 <= W < 2^80001. A successful run's reconstructed trace can therefore be represented using a catalog of at most W*2^d tags under the above assumptions. The upper-bound exponent ceilings are:

| Restricted execution case | d | ceil(log2(W*2^d)) |
|---|---:|---:|
| Push-only unlocking script | 201 | 80,202 |
| Two BASE evaluations | 402 | 80,403 |

The same statement applies to any independently justified smaller catalog, but the generic source caps alone give an enormous upper bound. They do not exclude a diagonal relation of 2^256 labels (nor smaller finite allowlists or state spaces). It would be incorrect to convert the number of checker responses alone into an information ceiling of 201 bits; the catalog may already carry much more information. Equally, the loose upper bound does not establish that the actual interpreter realizes all these profiles.

This is a useful negative result for the research method: straightforward resource counting does not decide the keyless dynamic-authorization question. To obtain a meaningful obstruction, one must justify a far smaller bound on *observable support profiles* or derive a computational restriction on which accepted transcripts can be realized by the required public proof relation. That is a stronger question than a byte/opcode cap, and it remains open.

## 4. Verification and reproduction

The CPU suite enumerates abstract labeled response trees of depths 0–2, checks exact decoding and prefix-freeness, compares word counting to Cartesian enumeration, and records the conditional arithmetic capacity envelope. The workflow downloads only the two pinned public source files for verification of their Git blob hashes and anchors; it builds no Bitcoin software and performs no spending tests.

```sh
cd research/jb-klvm-09
python -m unittest test_resource_audit -v
python resource_audit.py
lean LegacyCapacity.lean
# Optional source verification, with the two pinned files in their original layout:
python resource_audit.py --verify-core-source /path/to/pinned-core-source
```

Six new Lean declarations and six Python tests; preserve all 89 prior audited Lean declarations and 56 Python regression tests. No general impossibility or candidate is claimed. No new stock-consensus cryptographic security bound is derived.
