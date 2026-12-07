# PQSB-06F — independent authorization authority

Status: executed synthetic CPU prototype, separate Unix-socket service process and independent SQLite database. Not integrated with a live Bitcoin signer. Baseline PQSB-06E 72748410cfd0959e7f5366d1ea3ed9bc7abfc257.

## Protocol

Provision a single authoritative database with an externally pinned identity. Register the ordered public commitment set and scope at the authority and local ledger. A pool's global authority grant row is inserted once under BEGIN IMMEDIATE, with synchronous=FULL; duplicate requests for the exact digest are idempotent and different digests are refused. The client verifies the acknowledged authority, pool and digest and commits its local reservation before permission to release. If either step fails, the caller must not release. External conflicting observations quarantine at the authority before local observation. The authority schema has triggers against UPDATE and DELETE on the five tables. A grant is never reset by chain events. No actual witness bytes are sent to the authority.

Safety argument (conditional): if every release is mediated by this gate, the authority is linearizable and never rolled back or forked, and fingerprints bind exact canonical bytes, any two successful releases for a given pool have the same digest because the authority's grant row is immutable. A failed local commit can strand the grant, so recovery must retry the same bytes. This is intentionally fail-closed. The prototype grants permissions rather than controlling the network egress itself; it does not validate the transaction, fee-anchor child, outpoint, script or registration proof. Quarantine blocks future grants; it cannot revoke an earlier permission or recall an already published witness.

Unix socket permissions and pinned identity are not cryptographic network authentication. The authority and local worker were separate processes on one host, not independent administrative domains. SQLite triggers are defense in depth against accidental writes, not protection against malicious database administrators, stale file restoration, or malicious replacement of the socket service. A production adapter requires authenticated and authorized registration and requests, immutable configuration, real egress enforcement, durable exact-witness recovery and independent monitoring.

## Executed test receipt

Run from research/pqsb-06: python3 -m unittest -v test_disclosure_authority

16/16 passed, 16.117 seconds, Python 3 / SQLite 3.46.1. Includes eight concurrent cloned local ledgers (one distinct grant, seven denied), exact replay, local rollback, actual subprocess termination of authority after commit, worker termination between commits and after both commits, service unavailable, local/remote disagreement, synthetic reorg, global quarantine, overlapping registration, wrong identity, append-only trigger controls, raw witness exclusion, two expected-failure security negative controls.

Negative controls deliberately demonstrate that restoring both stale authority and stale local backups permits conflicting release, and that repinning an independently provisioned authority permits conflicting release. A cloned authority database preserves its identity, so identity pinning cannot detect this rollback. These are remaining security blockers, not successful adversarial defenses.

Tested Git blobs (verified by reading back remote at 8e2728dabd482ab995176c6da4ab1697ae57d07d):
- disclosure_authority.py 0059e0d5fc261fb14b653aa65e5ecd29ccbc9045
- test_disclosure_authority.py 617f238cb8e468d1b54d563af7ad8e974f8e1204

SHA256:
- disclosure_authority.py 641ed44597202c794cabe314df2132f3c9511c84353f15ad61125ffeb408ff64
- test_disclosure_authority.py a90d2ae451faa537dbdfef49ba23b8e394baa33cc80cc91a43253fcab44442c1

## Next gate: PQSB-06G

Explore independent rollback fault domains and fixed-membership quorum certificates. For n authorities, at most f Byzantine (including any authority that loses durable state), threshold q needs 2q-n>f for honest intersection. Availability under f unavailable members requires q<=n-f. For n=3f+1, q=2f+1 satisfies both. With each honest authority granting at most one digest per globally registered pool, two conflicting certificates are impossible under these assumptions. This does not give liveness under racing incompatible proposals; first-write voting can lock replicas in different states. Registration must also be globally consistent across partially overlapping commitment sets. Membership rotation and rollback recovery need an explicitly safe handover protocol.

Test n=4/q=3/f=1, partial grants, partition, one rollback, two rollback negative control, stale membership, conflicting registration, duplicate signer votes, and message replay. Use independently authenticated authority identities; distinguish a certificate mock from a real distributed consensus protocol. Do not claim cryptographic PQ safety from classical transport or authority signatures. No mainnet funds.
