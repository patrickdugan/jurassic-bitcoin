# Hashcover policy 01: state failure, recovery and witness economics

Date: 2026-12-12. Parent: HBS-04 97beed31f38a92c7f6fb008bbc2aa6503c33113c. Status: abstract policy model and synthetic witness serialization only. No real signing, live Bitcoin execution, or security reduction.

## Drafts reviewed
- SHRINCS 0.2.0: https://github.com/bitcoin/bips/pull/2407 (submitted 2026-12-10; submission commit 7bfbd44).
- Hashcover OP_CHECKSHRINCS draft, 2026-12-11: https://github.com/bitcoin-hashcover/bips/commit/1ad271abd5fbb24c39dd0255077820a779470333
- BIP360: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki (0.13.0 depth-zero execution).

Hashcover draft uses 48-byte keys, fixed native signature encoding, BIP342 message extension key_version 0x03, context bitcoin/tapscript, and validation charges 75/750 for stateful/stateless checks. It permits OP_SIZE on large initial witness elements without copying them. BIP360 control blocks are 1+32d bytes. These are proposed rules, not active Bitcoin mainnet rules.

## Findings
The SHRINCS verifier accepts either stateful or stateless signatures under one key. In the model each component is an independent ideal authorization capability. A compromised stateful component therefore compromises the composite key for authorization, even if the stateless component remains secure. A backup supplies availability; it does not revoke earlier authorization. An ECC-only alternative leaf loses safety when ECC is broken.

The proposed cold leaf explicitly requires OP_SIZE 5777 OP_EQUALVERIFY before checking a SHRINCS signature. It requires SIGHASH_DEFAULT, excludes all stateful encodings (including optional hash type), and does not depend on experimental constant-root key import. A cold signer may generate a normal key and never use its stateful path. A length match is only a mode restriction: cryptographic verification remains mandatory. Any unguarded alternative using the same key can still accept its stateful component.

With two independently provisioned hot SHRINCS keys, requiring both in a routine leaf protects against one stateful signer failure even if ECC is compromised. Independence must include seed and rollback/custody domain. Two cold keys with guarded stateless checks avoid the single cold full-key failure in the corresponding modeled policies. Both cold signers must remain available when the routine path is unavailable. A 2-of-3 hot threshold tolerates one hot key outage. Common SHA-256, software and provisioning failures are outside the model. Component separation and security of SHRINCS still need cryptographic review.

For a two-leaf output, routine script variants are:
- hybrid: E CHECKSIGVERIFY A CHECKSHRINCS
- dual: E CHECKSIGVERIFY A CHECKSHRINCSVERIFY B CHECKSHRINCS
- threshold: E CHECKSIGVERIFY A CHECKSHRINCS B CHECKSHRINCSADD C CHECKSHRINCSADD 2 NUMEQUAL
- cold: SIZE 5777 EQUALVERIFY R CHECKSHRINCS (repeat guarded VERIFY then final CHECKSHRINCS for two cold keys).

E, A, B, C, R, S denote distinct keys, not the repeated dummy bytes used by the serialization calculator. The policy checker reasons about distinct abstract identities; the synthetic byte strings model lengths only. Witness signatures are supplied in reverse stack order, including an empty signature for the non-signing threshold key. No ECC-only bypass. No additional consensus primitive assumed beyond the Hashcover draft. No covenant, unilateral dynamic rollover, or permissionless state allocation follows from this construction.

## Executed
90191 deterministic assertions, 2048 capability assignments per policy, eight policies. Minimal sufficient compromise sets are listed in receipt.json. Routine cost table uses one input and one P2MR output (94 stripped bytes, 2 witness marker/flag bytes), no annex, default sighash. P2MR script/control paths are depth 0 for single leaves and depth 1 for a routine/cold pair. Placeholder signatures and keys are not valid cryptographic objects. No actual fee estimator or Bitcoin Core execution.

| Routine path | First 548-B signatures (vB) | Balanced 16-slot 596-B signatures (vB) |
|---|---:|---:|
| single | 246 | 258 |
| hybrid | 271 | 283 |
| hybrid_with_cold | 279 | 291 |
| dual_hybrid_with_cold | 429 | 453 |
| dual_pq_with_cold | 404 | 428 |
| threshold_hybrid_dual_cold | 442 | 466 |
| threshold_pq_dual_cold | 418 | 442 |

Cold single guarded leaf: 1563 vB; dual guarded leaf: 3021 vB. These are mutually exclusive spend sizes, not additive. The stateless path provides recovery even if the service is offline, provided its independent authorization remains available.

## Integration boundary
HBS-04 demonstrates cached experimental 388/436-byte profiles and a distinct admitted native 596-byte signer. Its experimental profile context and modified parameters are not accepted by Hashcover's pinned consensus verifier. Keep ML-DSA reservation certificates, durable fences, audit receipts and admission policy off chain. Native signing must generate the exact draft transaction digest and fixed context; committee domain and profile binding belong in authenticated off-chain requests, not a changed Bitcoin signature context. A coordinator cannot provide rollback safety if the same seed also lives in an independent restored signer. Burns are irreversible across mempool eviction, RBF, conflicting proposals, and reorgs. A UTXO is not a monotonic signing counter.

Next gates: execute native test vectors against pinned Hashcover interpreter, mutate lengths and sighash types, verify independent signer state on a private regtest, replay concurrent/RBF/reorg/crash cases and compare fee/availability. Keep compact parameter research separate until security reductions and consensus changes are reviewed. No deployment claims.

## Reproduce
`node study.js > replay.json` and compare with `receipt.json` (JSON values, formatting immaterial).
