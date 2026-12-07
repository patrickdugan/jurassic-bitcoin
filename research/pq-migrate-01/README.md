# PQ-MIGRATE-01 — bounded migration lifecycle

## Status and scope

Standalone exploratory model, based on the December 2026 design at
https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.
The proposed output is simulated. There is no change to Core, no actual signatures,
and no transaction broadcast. The Espresso arm is an explicitly synthetic bounded
one-time authorization pool; its failure under pool depletion or loss is not a
claim about the real Espresso implementation. B and D assume independent, usable
stateless signing material, including after state/cache loss. P-521 is modeled
only as a separate, disableable authorization path, not as an adaptor signature.
This bundle is self-contained and has no dependency on unmerged research branches.

## Replay

Requires Node.js 18+.

```sh
node research/pq-migrate-01/model.cjs > /tmp/pq-migrate-01.json
diff -u research/pq-migrate-01/receipt.json /tmp/pq-migrate-01.json
```

The exact JavaScript model was executed in a V8 isolate before commit. All embedded
assertions passed; no Bitcoin Core execution or Lean compilation was performed.
The optional `Recovery.lean` contains only elementary Boolean lemmas and must be
compiled independently; it does not certify the transition graph.

## Model and assumptions

A single funded contract has either a fixed valid oracle outcome or a timeout
refund. Six exact payout/fee templates and 48 individual invalid mutations are
checked against an abstract binding predicate. The outcome topology is shared:
the graph is enumerated once per backend, not independently for each outcome.
Both participants can use independent authorization to broadcast the exact
contractual template. This assumes a valid oracle attestation or matured timeout,
correct precommitted payouts, and honest access to the required signing material.
The model assumes a chain can eventually confirm a valid spend, faults cease
during the recovery path, fees are adequate, and a reorg removes only settlement
confirmation (not the oracle event or timeout maturity). It does not prove a DLC,
adaptor scheme, covenant, timelock race, or adversarial-chain liveness.

Each backend has two fee variants, a two-slot synthetic stateful pool where
applicable, per-party cached signatures, mempool eviction/replacement, tripwire
disablement (which clears pending ECC-only spends), confirmation and reorg.
A crash can burn a reserved slot. A stale backup can lose the remaining stateful
pool and cached signatures; stateful signing is then disabled for that party.
The disable flag is inert for the Espresso arm, which has no ECC path.
A separate shared-signer finite-state micro-model explores two concurrent
clients, reservation before emission, crash/burn, and safe state loss versus
an unsafe stale-counter restore. Ghost history detects a slot used for two
different messages.

For each state, reverse graph reachability asks if either party *independently*
can reach confirmation using its own actions and cooperative chain events,
without relying on additional actions by its counterparty. A confirmed spend
is treated as success; subsequent reorg states are separately examined.
The graph is exhausted to a fixed point. Counts describe reachable abstract
states, not sampled probabilities, and two-slot exhaustion is a stress fixture.
A negative control with ECC only, a negative control without stateless fallback,
and the unsafe reservation allocator must exhibit counterexamples.

## Results

| Backend | States | Transitions | Unspent after disable | A cannot recover | B cannot recover |
| --- | ---: | ---: | ---: | ---: | ---: |
| A_espresso_abstract | 642 | 3533 | 209 | 26 | 26 |
| B_shrincs_preferred_stateful | 2304 | 16136 | 712 | 0 | 0 |
| C_shrincs_stateless | 616 | 2716 | 188 | 0 | 0 |
| D_p521_with_independent_shrincs | 57504 | 429760 | 11152 | 0 | 0 |
| control_ecc_only | 496 | 1816 | 68 | 68 | 68 |
| control_stateful_without_fallback | 642 | 3533 | 209 | 26 | 26 |

Safe allocator: 62 states, 161 transitions, no distinct-message slot reuse. Unsafe rollback control: 368 states, 1504 transitions; counterexample recorded in receipt. Payout template checks: 6 positive, 48 negative.

Payload sizes from the proposal: stateful SHRINCS 548 bytes, stateless SHRINCS
5777 bytes (up to); witness payload only, excluding framing, script, key,
Merkle proof and transaction base weight. P-521 132 bytes is an illustrative
fixed-width two-scalar encoding, not a specified wire format. Timing, actual
transaction weight, real storage overhead, and verification work are unmeasured.

## Next gate

Replace abstract signing and binding with pinned SHRINCS reference code and
the actual Espresso fixture. Audit the proposed signature sighash/leaf semantics.
Construct a real contract recovery template for every outcome, including
timelock races, signer backup independence, reorg of maturity, and fee funding.
Run portable signing/verification benchmarks and compare real serialized
transactions; test atomic durable index reservation under concurrent processes.
Use Core regtest only for currently supported authorization; native PQ output
requires a separate explicitly experimental verifier. Compile the Lean file and
then formalize the graph and exact payout/timeout recovery assumptions.
