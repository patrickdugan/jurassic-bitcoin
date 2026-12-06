# Checkpointed verifier planning and continuity

Parent e5354753bec7488dcc08c48f60832a21bdadb53c. This package repairs the preceding Lean recurrence proof and adds a synthetic full-replay verifier, hierarchical dispute planner, conditional cost accounting and five Lean lemmas.

## Graph accounting

Partition N steps into m nonempty consecutive segments of lengths n_i. Each full local tree has 2*n_i-2 edges. A binary segment-selection tree contributes 2*m-2 edges. Summing yields 2*N-2, exactly the flat full-tree count. The identity holds for uneven segments as well. Terminal disprove/release, recovery, fee sponsorship, funding, and native script budgets are excluded.

For 1,024 steps:

| Segment size | Segments | Coarse rounds | Local rounds | Local edges | Full hierarchy edges |
|---:|---:|---:|---:|---:|---:|
| 8 | 128 | 7 | 3 | 1792 | 2046 |
| 16 | 64 | 6 | 4 | 1920 | 2046 |
| 32 | 32 | 5 | 5 | 1984 | 2046 |
| 64 | 16 | 4 | 6 | 2016 | 2046 |
| 128 | 8 | 3 | 7 | 2032 | 2046 |
| 256 | 4 | 2 | 8 | 2040 | 2046 |

A direct, independently enforced fanout with 32 choices would have 32 selection edges instead of 62, for 2016 total and one coarse selection round. This is a conditional accounting case: no such native routing mechanism is implemented. Independently addressable segment roots would have a different funding and authorization cost; omitting selection edges from the model does not make selection free.

A sound independently enforceable validity certificate can remove its segment from the dispute graph, provided the exact checkpoints and certificate scope are fixed before setup. With 24 of the 32 length-32 segments certified, the remaining abstract binary graph has 510 edges and at most eight rounds. With all certified there is no endpoint dispute graph. Certificate production, verification, availability, binding to the actual funding/spending state, and any transition gates remain separate obligations. The Python model does not implement a consensus certificate interface.

## Checkpoint replay

A caller-pinned manifest includes deployment, claim, program, step count, initial/final states, and an ordered full-trace digest. Its domain-separated identifier is carried by every segment replay. The verifier checks exact contiguous segment indices, authenticated scope, shared boundary states, every indexed transition, final state, and the reassembled full-trace digest. The program identifier denotes the fixed synthetic relation, not a hash of a deployed binary. Manifest authenticity and application policy remain external requirements. This is full transparent replay with linear work and data, not a succinct proof.

The coarse-to-fine algorithm starts with a valid reference trace and a candidate sharing the first state while disagreeing at the final state. Coarse bisection identifies a segment whose left checkpoint agrees and right checkpoint disagrees. Local bisection preserves the same invariant until one transition remains. Candidate opening authentication is assumed. A trace with an inconsistent interior and correct final endpoint is explicitly rejected as outside this endpoint game's preconditions; full replay still detects it. The test enumerates 500 single-divergence configurations and checks 4656 positive partition dimensions for the edge-count identity.

## Connection to Spiral

[State-linked Keyless CHECKSIG verifier](https://github.com/patrickdugan/Spiral/blob/c22156ebe1401a40f8e3e1ac1801d1ff4dc6b861/BIPSpace/Keyless-CHECKSIG/state-linked-verifier.md) reports 72 verifier stages for a 32-row Fibonacci PLONK Circle-STARK example. It authenticates the consumed state and computed successor using proposed P2MR, CAT and TXCOMMIT rules in a patched interpreter. Its validity argument composes successive verified states. It does not demonstrate the same enforcement under stock P2WSH.

The shared abstraction is indexed transition validity plus exact continuity plus binding the verified state to the actual successor. The present package verifies the first two locally and models the cost of the third. A future stock-consensus integration must independently establish the actual transaction linkage and dispute liveness; the current result does not transplant Spiral's proposed consensus rules.

## Reproduction

```sh
cd research/jb-pqvm-03
python -m unittest test_checkpoint_plan -v
python checkpoint_plan.py
lean CheckpointContinuity.lean
```

The preceding CI run 47627187583 had Core and Python success (20 tests) and a Lean failure for the unqualified identifier pow_succ. This revision changes it to Nat.pow_succ. New results require CI verification. No new native Script graph, real funds, production custody or succinct proof system is included.
