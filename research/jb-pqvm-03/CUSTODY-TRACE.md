# Claim custody and finite verification planner

These modules extend the fixed-identity prototype at 198c93a33ece35e567352c2a06e23bb106b37354. They are deliberately independent of signing code and use public synthetic artifacts.

## Claim fence

The SQLite journal registers a deployment-qualified domain with one claim digest and one successor commitment. Its lifecycle is register → reserve → seal → release. A second reservation never grants new work. The artifact digest and initial audience become immutable. Chain confirmation metadata can change across reorgs without clearing the reservation. Exact replay validates the supplied public artifact bytes against the anchored release.

The hash chain is checked against a caller-supplied, independently authenticated checkpoint. This is a required external trust boundary, not a cryptographic authentication service. Persist the reservation checkpoint outside the database before external signing; persist the seal and release checkpoints before publication. A crash after reservation may freeze the domain. The journal intentionally stores only an artifact digest, so the artifact cache has its own durability obligation. An old backup cannot pass a newer trusted checkpoint. A stale or co-rolled-back external anchor, a caller that fabricates the anchor, an unauthorized signer, or a crash before external anchoring remains outside this guarantee. No database operation signs or broadcasts anything.

## Finite bisection

A deterministic 32-byte state relation provides a checked reference trace. Given a candidate with common initial state and different final state, bisection preserves equality at the left endpoint and inequality at the right endpoint. It terminates at a single inconsistent transition. Tests enumerate every single divergence location for trace lengths 1, 2, 3, 4, 8, 16, 31, and 64. Authenticated midpoint openings against the exact claim identity are a prerequisite. A false intermediate state with the correct endpoint requires a different dispute game; the test explicitly rejects that input to endpoint bisection.

This is a verification algorithm and size model, not a native multi-stage Script verifier. Full binary presigning has 2^(d+1)-2 independent edges and d selected path edges before additional claim choices, abort paths, fee anchors, and terminal recovery. At d=2 there are 6 edges; at d=10 there are 2,046; at d=20 there are 2,097,150. The planner uses the earlier 1,254-vB edge as an illustrative constant, not a measured cost for the new graph. Serialized vbytes are not actual storage bytes.

## Reproduce

```sh
cd research/jb-pqvm-03
python -m unittest test_claim_fence -v
```

The workflow runs this independently of the existing native Core suites. Production custody stays disabled. Next: specify authenticated midpoint openings and compile a bounded depth-two native graph with explicitly allocated independent edge domains; prove the interval invariant under the actual transition relation.
