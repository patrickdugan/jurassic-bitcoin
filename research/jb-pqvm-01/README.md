# JB-PQVM-01: post-quantum transaction binding for BitVM without a soft fork

Status: research design and finite countermodel. No production authorization claim, Core run, deployment, or funds at risk. Parent: b84e9e6f8bcfa00d8d849e738cd710c5403866f9.

## Goal and baseline

Port the application-to-transaction binding question in Spiral's Keyless CHECKSIG and its 72-stage Circle-STARK verifier to existing Bitcoin consensus. JB-FAD05 established HORS/FindAndDelete subset attestation, but the malicious setup holder, reorg replay, split inputs, legacy txid malleability and single-fraud non-slash counterexamples remain authoritative. JB-PQBIND01's unknown key type is a proposed consensus change and is excluded from this lane.

Use P2WSH PQSB (Espresso, Dec 5 2026) as the primary current-consensus lane; compare PQSB-legacy, Fireblocks PQB and the existing FAD05 fixture. The published SegWit PPT script is 2526 bytes, exactly 201 counted operations, 44 witness items, 33 ECDSA checks; 80–96-bit classical in-flight targets, one-time locks. Report quantum query exponents 40–48 only as idealized square-root estimates, not concrete quantum attack costs. Legacy higher-security profiles require miner-direct inclusion. The published construction uses private one-time openings and an ECDSA co-signature; model the attacker as having arbitrary discrete-log power. Retain the co-signature for classical defense, but it is not a post-quantum safety assumption.

## Canonical statement

M = versioned length-prefixed encoding of network/genesis, protocol id, reserve outpoint, prevout amount and script, program id, previous state root, next state root, ordered outputs, fee, transaction version and locktime, ordered input outpoints and sequences, nonce, challenge layout and ordered openings (or commitments to their canonical encoding). The circuit authenticates prevouts from the trusted chain context; a fee claim requires authenticated amounts. Compute actual BIP143 digests for every relevant CODESEPARATOR and sighash mode from serialized transaction data. Derive the same puzzle predicate and selection order as the locking script; do not substitute a txid hash for BIP143. An external statement field does not become consensus-bound merely because it appears in this encoding. Reconstruct from authenticated bytes and independently verify the application relation.

Define Accept(T,w) as the actual unmodified Core acceptance predicate (including all existing script rules); Verify(P,M) is the application relation. Desired safety: acceptance of an authorized reserve release implies valid P/M and correct outputs, even if the operator is malicious and can solve ECDLP. Separately define an optimistic safety game with explicit honest challenger, challenge timing, data availability and inclusion assumptions. A finite toy model below demonstrates why a fixed-transcript forgery bound does not imply this stronger authorization property.

## Central separation

For an honestly generated and exposed one-time transcript w, the PQSB bound constrains changing the transaction while reusing w or forging unopened commitments. A malicious holder of the one-time secrets can instead call the honest signing algorithm on a policy-invalid transaction. A signing algorithm that accepts arbitrary valid transaction messages cannot enforce an additional application predicate that it never evaluates. A no-soft-fork BitVM design must supply the missing authorization gate. Moreover, when a malicious prover selects BOTH the claimed and actual transaction, the honest-signer one-time UF game is insufficient; analyze adaptive two-message same-opening collisions and chosen-transcript bias independently. Do not claim collision resistance from the target-forgery estimate. Prove or bound any independence assumptions across digest differences, noncanonical flag choices and conditional passes.

## Three prototype tracks

A. Historical payment binding (IOB or Lightninger reimbursement): prove that the already confirmed payment transaction has the exact claimed outputs using txid Merkle inclusion and a validated-chain anchor; verify amounts and relevant predecessor state. If exact witness/opening identity is needed, verify the BIP141 witness commitment through coinbase plus wtxid Merkle proof; txid alone excludes witness. This can avoid live introspection for historical transactions. It does not authorize release of a separate reserve coin. Use a challenge before reimbursement; an operator can pay recipients with its own funds before the reserve is exposed.

B. PQ presigned finite challenge graph: compile backwards from terminal branches, with random independent one-time commitment pools per permitted edge, witness-independent funding txids, and sign only after all parent outpoints are fixed. Hold or erase unused openings under an explicitly stated setup model; never sign multiple alternatives with the same pool. Pre-signed transactions must be gated by actual Script conditions (e.g. relative delay and/or challenge-dependent hashlock); disclosure by itself cannot enforce an unimplemented condition. Evaluate disjoint pools and opcode budgets for mutually exclusive branches, and enforce shared contested outpoint for alternatives. Ordinary ECDSA-only graph edges, timeout and recovery paths are PQ bypasses. Fixed fee graph plus CPFP anchor is a candidate; test malleability, unconfirmed descendants, package policy and reorgs. This track is conditional on setup integrity or distributed setup, not keyless against setup compromise. Every alternate path must be audited.

C. Proof-conditioned opening release: test whether a publicly checkable BitVM computation can provide or condition the release of a binding witness WITHOUT the operator or setup party knowing enough unused openings to authorize a bad spend. Candidate ideas include distributed secret provisioning or proof-conditioned cryptographic release; each requires a separate security reduction and availability model, and a same-reserve-input authorization gate. Publicly publishing a complete pool destroys the private-selection security argument. A mere external referee or separate bond is not a custody gate. Strict keylessness is an open target. Do not use Taproot key paths, unknown key types, OP_CAT, or any unactivated opcode.

## Composition cautions

SegWit SIGHASH_ALL commits the actual input list and all outputs under canonical flags; it does not by itself require some other input to exist. Reproduce FAD05 split-input CE3 with separate PQSB locks. Jointly spending two independent locks might amplify fixed-disclosure security only if consensus requires both, the attacker cannot bypass either, the conditional joint puzzle probability is proven, and signing search cost for a shared nonce is measured. The stock 201-op SegWit layout cannot simply append a gate or another full verifier; count all branches, standard witness limits and block sigops, and investigate reduced/reoptimized profiles. Legacy is also near resource limits. A public hashlock slash can be front-run and can be censored; penalties do not undo a completed invalid reserve payout.

Use a transparent hash-based proof for PQ claims. Existing Nova Pallas/Vesta IPA verification depends on discrete log; wrapping a false or forgeable EC proof in a STARK does not make the inner statement sound after a DLP break. The existing real Circle-STARK Fibonacci fixture is small and does not authenticate an actual payment. Build a direct transparent payment/state-transition circuit first.

## Work packages and acceptance criteria

- PQVM-01A: pin Espresso source and published proof/Lean version; replay unmodified P2WSH implementation on isolated stock Core regtest; capture script, witness, txid/wtxid, policy, vsize, solve work and exact canonical digest contexts. Use synthetic funds only.
- PQVM-01B: implement canonical statement and independent BIP143/selection checker; different prevout, recipient, amount, fee, state, input list, nonce, code-separator and flag mutations; exercise noncanonical variants at consensus as well as relay. Include fresh malicious-owner signing as positive attack control. Test fixed witness reuse and multiple disclosures.
- PQVM-01C: chosen-pair binding game and conditional slot-independence analysis, with Lean finite theorem distinguishing UF from policy authorization; audit the quantum adversary model.
- PQVM-01D: historical payment proof fixture; independently mutate txid Merkle path, headers, witness commitment and destination; build a transparent verifier relation.
- PQVM-01E: smallest finite two-branch dispute graph with actual consensus-enforced shared contested UTXO, post-quantum authorization on each edge, valid fraud rejection, invalid claim rejection BEFORE release, timeout and reorg tests. Record setup assumptions. If impossible within current layout, record minimal obstruction and test reduced profiles.
- PQVM-01F: measure full-cost graph, storage, signing times, watcher latency, availability and 201-op/standardness constraints. Only scale after independently passing gates A–E.

Required reporting: separately label consensus, relay, application proof, cryptographic assumption, setup, challenger and trusted chain anchor. No mainnet deployment. No claim of trustless custody or complete post-quantum BitVM until graph-level safety is proven and tested.

## Reproducible finite countermodel

Run node finite_model.js. The 64 synthetic transactions use two mod-4 predicates; all 60 policy-invalid transactions are accepted by a holder choosing fresh openings, whereas fixed openings match 4 of 64 transactions, including 3 invalid ones. Each separate predicate matches 16 of 64. This is an illustrative exact enumeration, not a simulation of Bitcoin or a quantitative security result. An ideal independent policy gate is included as an explicit assumption, not implemented by Bitcoin.

## Sources

- Spiral Keyless CHECKSIG: https://github.com/patrickdugan/Spiral/blob/c22156ebe1401a40f8e3e1ac1801d1ff4dc6b861/BIPSpace/Keyless-CHECKSIG/bip-keyless-checksig.md
- State-linked verifier: https://github.com/patrickdugan/Spiral/blob/c22156ebe1401a40f8e3e1ac1801d1ff4dc6b861/BIPSpace/Keyless-CHECKSIG/state-linked-verifier.md
- FAD05: https://github.com/patrickdugan/jurassic-bitcoin/blob/research/jb-fad05-bitvm-enforcement/docs/JB-FAD05.md
- PQBIND01: https://github.com/patrickdugan/jurassic-bitcoin/blob/b84e9e6f8bcfa00d8d849e738cd710c5403866f9/docs/JB-PQBIND01.md
- Espresso: https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228
- Binohash: https://delvingbitcoin.org/t/binohash-transaction-introspection-without-softforks/2288/1
- Fireblocks PQB: https://www.fireblocks.com/blog/post-quantum-bitcoin-pqb-launch
- Related measured garbled STARK verifier, not a complete PQ graph: https://www.zkm.io/whitepaper/pq-bitcoin-bridges
