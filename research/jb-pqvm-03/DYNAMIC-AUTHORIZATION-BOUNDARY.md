# Dynamic keyless authorization: miner-direct boundary and research decision

Status: design correction; no new consensus experiment or production custody claim.

## Evidence and scope

- [JB-FAD05](../../docs/JB-FAD05.md) established miner-direct inclusion of a FindAndDelete construction under stock consensus, with documented authorization, malleability and challenge limitations.
- [Keyless CHECKSIG](https://github.com/patrickdugan/Spiral/blob/c22156ebe1401a40f8e3e1ac1801d1ff4dc6b861/BIPSpace/Keyless-CHECKSIG/bip-keyless-checksig.md) specifies an actual transaction-digest comparison under proposed semantics.
- [Private Signet evidence](https://github.com/patrickdugan/Spiral/blob/c22156ebe1401a40f8e3e1ac1801d1ff4dc6b861/Private%20Signet/README.md) distinguishes patched and stock validation. The patched observer rejected a forbidden spend that stock validation accepted.
- [JB-PQVM-02](../jb-pqvm-02/README.md) demonstrates a conditional, presigned P2WSH dispute graph, not a general keyless dynamic-output primitive.

## Acceptance versus authorization

Let R(x,y) be the application relation between the authenticated old state x and proposed successor y. Let A(t,w) be the existing consensus acceptance predicate for the actual transaction t and witness w. The desired property is:

    A(t,w) => R(old(t), successor(t))

with an appropriate authenticated initial state, explicit recipient and value policy, and an adversary allowed to see public proof material. Completeness must permit a legitimate successor determined after funding, without a setup secret that can independently authorize arbitrary successors.

A proof of R and a transaction-dependent puzzle are insufficient when there is no enforced relation between the successor in the proof and the actual output. Under the proposed public-pool construction, both parties have the same public predicate and search capabilities. In an ideal independent-trial model with the same acceptance probability p per trial and comparable search domains, their expected search work is 1/p. This is a conditional symmetry observation, not an exact random-oracle reduction for all legacy sighash contexts and not an impossibility theorem for every existing-Script construction. Any claimed separation must exhibit the additional enforced relation and justify its advantage under adversarial choice of public inputs.

The fixed-disclosure PQSB security model is different: the adversary lacks unopened pool secrets. An application verifier checked by the owner is still outside Bitcoin authorization. Increasing the security parameter of the puzzle cannot by itself supply the missing application relation.

## Miner policy

An individual miner can include a nonstandard transaction already valid under stock consensus. Its cooperation is an availability assumption. Local filtering of proposed spends does not change what other miners can put into a valid block. A rule that rejects such blocks constitutes an additional consensus restriction for enforcing nodes. Majority enforcement under an ideal longest-chain model is one possible deployment assumption; an exact activation threshold depends on coordination and economic-node acceptance. A private Signet is evidence for the tested validator rules, not public-chain activation.

## Next experiments

1. Preserve the existing miner-direct and patched-Signet experiments as separate controls. Document which checks are consensus, policy, proof-verifier-only, or setup assumptions.
2. Investigate the defensive hybrid in a separate synthetic-regtest integration: retain witness-independent transaction identifiers for intermediate presigned P2WSH edges, and evaluate an independently provisioned legacy PQSB terminal custody output only where descendants need no fixed spending txid. Verify each boundary, including eventual withdrawal authorization, setup deletion, fees, inclusion and reorg handling. Terminal custody does not strengthen upstream graph edges.
3. Keep keyless dynamic authorization as a separate open research question. Require an explicit stock-consensus relation linking the authenticated proof statement to the actual successor and a mathematical soundness argument before implementing another candidate. A candidate must distinguish proof validity from output binding, and demonstrate authorization without secret setup or relying on miner censorship. Do not assume that the currently proposed CAT/TXCOMMIT/P2MR semantics are active.
4. Benchmark each concrete security profile separately. Use measured signing times and right-censored attempts distinctly from projections. Published per-trial classical work factors and idealized Grover query estimates are not an end-to-end production security proof.

No new transaction generation, key handling, deployment, or network access is needed for this decision record. The existing graph-quotient and checkpoint models remain useful as cost and continuity analyses but do not address the missing authorization primitive.
