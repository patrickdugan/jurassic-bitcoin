# PQSB-06G — fixed-membership quorum authorization, safety and deadlock

Status: executed finite JavaScript model, ideal authenticated votes. No distributed service, real signatures, native Core, Lean kernel run or BFT integration. Stacked on PQSB-06F commit 706de65818377c8210e445ae202bf4cbd451325d.

## Conditional safety

For one fixed network, registry, epoch and membership of n distinct authorities, each honest authority votes at most once for a release of a registered commitment pool. It also votes at most once across mutually incompatible registrations (same scope with a different record, or overlapping commitment identities). Votes bind the complete canonical claim including phase and epoch. Let a certificate contain q distinct authenticated members. Any two q-subsets intersect in at least 2q-n members, because their union has at most n members. If 2q-n>f, at least one member of the intersection remains non-equivocating over the entire relevant lifetime, so conflicting certificates are impossible. Availability with f unavailable authorities needs q<=n-f, but this is a necessary threshold condition only, not a liveness guarantee. For n=3f+1 and q=2f+1 the inequalities hold.

The same argument applies to incompatible registration certificates, provided the local incompatibility test includes every overlapping public commitment and same-scope conflict. A release vote requires a certified compatible registration, installed locally before grant. Real adapters must also verify funding outpoint, canonical script, actual commitment set, approved contract outcome and transaction bytes. Registration consistency across networks, epochs and deployments is an explicit policy obligation.

A replica reset can be Byzantine equivocation even without malicious intent. The fault threshold counts the union of equivocating identities over the lifetime of a claim, not just simultaneous faults. A node restored from stale storage must remain quarantined until safe recovery. A new committee needs certified transfer of globally committed registration and release state, and protocol-defined handling of outstanding votes/locks, along with fencing of obsolete signers and egress. Merely pinning a new membership is insufficient.

## Executed receipt

Run: node research/pqsb-06/quorum_model.mjs

Model executed in ECMAScript runtime, 18/18 scenario tests. Total 264465 vote configurations (count includes placement of exactly f potential faulty authorities, with repeated vote vectors across placements). Each nonfaulty authority has states none/A/B; a potentially faulty authority additionally has both. This enumerates reachable final vote vectors in the abstract irrevocable-vote game, not a network message scheduler.

| n | q | f | states | conflicting cert pairs present |
|---:|---:|---:|---:|---:|
|4|3|0|81|0|
|4|3|1|432|0|
|4|3|2|864|12|
|7|5|2|81648|0|
|7|5|3|181440|210|

Negative control n=4: voters 0,1 both vote A and B, voter 2 votes A, voter 3 votes B. Both certificates have three votes. Two sequential resets of different identities can produce the same result even if only one resets at a time.

Scenario tests: exact replay, duplicate voter, forged/unissued token, cross-claim replay, registration required, overlap, same scope, disjoint pools, one rollback, two rollback negative control, mobile rollback negative control, partition deadlock, one unavailable, overlap race one rollback, overlap two rollback negative control, stale epoch, cross-epoch negative control, cross-network. All assertions passed. Token authenticity is idealized by object identity in a WeakSet, not public-key cryptography. Cross-network and cross-epoch fixtures also have separate issuance sets, so they do not independently isolate the effect of the domain checks. No production signature or persistence behavior tested by this model.

Model source: quorum_model.mjs, commit 808f4d7bb1981948971f452256a61e75087dd088.

## Liveness result: first-write voting fails

Exhaustively distribute A/B as first votes among available authorities, with all voting once and no unlock. These are combinatorial assignments, not estimated real-world probabilities.

| n/q | online | assignments | deadlock assignments |
|---|---:|---:|---:|
|4/3|4|16|6|
|4/3|3|8|6|
|7/5|7|128|70|
|7/5|5|32|30|

Example: two authorities lock A and two lock B. Neither certificate can form even after the network heals. The protocol remains safe and unavailable. An arbitrary timeout or local unlock is unsafe: a prior certificate can exist but be withheld. A subsequent conflicting certificate would violate one-release security.

## PQSB-06H gate

Use an existing reviewed Byzantine fault-tolerant ordered state machine, not raw first-write voting as a replacement for consensus. Under its stated synchrony, authentication and fault assumptions, finalize registration, reservation and quarantine commands in one ordered registry; registration must atomically claim all commitment identities and the scope. Only a verified finality proof for the exact reserved witness may authorize local commit and witness egress. A finality proof must bind chain/network, membership epoch, sequence/height, command and resulting state. Exact-witness bytes need durable recovery outside this metadata registry. Never unlock a finalized grant during reorg or restart.

Compare an existing Lightninger sequencer-backed registry with independent authorities, documenting correlated faults. Test contention on same pool and partially overlapping pools, withheld finality, view change, restart, stale snapshot, offline replica catch-up, mobile rollback, membership change and fee-only CPFP. Model finality as an explicit assumption until a real BFT implementation and evidence are present. Measure worst-case authorization latency for CSV-critical paths; network unavailability can block disputes. Keep the stock-consensus keyless output-binding research question open. These are signer-side operational protections, not new on-chain authorization or post-quantum signature proofs.

No mainnet funds.
