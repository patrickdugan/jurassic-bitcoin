# PQSB-06E — persistent one-disclosure release gate

Status: research prototype tested with synthetic bytes, not integrated into PQ-DLC signing or live Bitcoin Core. Branch stacked on PQSB-06D e49365f9ceff656d3c30c210a42491896e120f23.

## Design

SQLite with synchronous=FULL, BEGIN IMMEDIATE, separate exclusive provisioning, and explicit existing-database open. A public ordered commitment pool is registered to a caller-validated scope; global commitment uniqueness prevents accidental reuse across pools in this database. Before any signed bytes leave the trusted signer, reserve the fingerprint of the exact canonical parent transaction and witness. The commit completes before the permit returns. Retries with identical bytes are allowed; different bytes are refused. A distinct externally observed release quarantines the pool. Chain events never erase the reservation. CPFP records child fingerprints without changing the parent reservation. No raw witness is stored.

The caller must independently validate canonical transaction serialization, the scope/outpoint, script's actual commitments, and the fee-anchor child relation. A synthetic byte-string gate is not a Bitcoin transaction validator. Every egress path, including signing diagnostics and network RPC, must be mediated. If bytes are lost after reservation, liveness may require recovery of exactly those bytes rather than re-signing. This local gate does not calculate a history-dependent cryptographic security bound.

## Executed receipt

Python 3.13.5, SQLite 3.46.1. Run from this directory: python -m unittest -v test_disclosure_ledger. Final run 15/15 in 1.880s. First iteration 14/14; final version additionally tests raw witness exclusion and binds pool identity to commitment order. Crash tests use actual subprocess os._exit before/after SQLite commit. Concurrent requests use separate SQLite connections.

SHA256 of tested source:
- disclosure_ledger.py: 1333261963001c852f6a3123ea6c7afa0a3c28000c6032972fd4494cf882af06
- test_disclosure_ledger.py: 463d861aa374c9d6bab01447fe2a237f173fa3c1689e4fce7f03daf84c9f06de

Git blob SHAs verified against the remote:
- a71981a583be621491af26be9fe90b291162cb7f
- 6484f02af65343d689998bcd6eae13ee6f0f6a08

## Mandatory negative control

test_backup_rollback_limit passes by reproducing the vulnerability: a valid database snapshot taken before reservation permits a different witness after restoration. SQLite durability and integrity checks do not prevent stale-snapshot rollback. A cloned or independently initialized ledger, dishonest signer, alternate egress, and compromised storage are outside this prototype's threat model. Local access permissions are not a trust boundary against those adversaries.

Next gate: independent append-only compare-and-set authority keyed by the globally registered pool, with conflict and recovery semantics. Require acknowledgment before witness egress, and fail closed if the authority is unavailable or its state disagrees. Test rollback, split brain, crash between local and remote commit, cloned workers and retry idempotence. Do not declare a decentralized or tamper-proof design without an appropriate trust model. Integrate with actual PQ-DLC signer only after this gate; verify anchor spending and reorg on isolated Core 31.1 regtest. Lean and bitcoind unavailable in this local environment. No mainnet funds.
