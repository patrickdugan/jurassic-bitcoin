# HBS-04 admission review

This review examines the reserve-only preemption trace recorded by HBS-03.
The source baseline is Jurassic Bitcoin commit
`b441aaf77eb5bbb15c2be4ca3985e2cdf3b742ae`, using EspressoVM commit
`07cb0048101ba7749f17a1217bd5df0972eab818`.

## Boundary to protect

The upstream `PqBftReplicaStore.handle_reserve` consumes its reservation ID after
checking the local lock. Its loopback RPC server trusts callers and exposes test
administration. HBS-03's wallet checks an owner policy locally, while a separate
caller can reach the replica reserve operation directly. That path permitted an
outsider to preempt an unused leaf.

The HBS-04 design places authorization checks inside the sole reserve listener
for each replica. It imports the upstream store without starting the upstream
listener. The public listener offers `ping`, `inspect` and guarded `reserve`;
the trusted parent handles process management.

Owner authorization keys come from trusted provisioning indexed by the full
SHRINCS key identity. An owner signature binds the device key and its exact
grant. The device signs the grant digest together with the reservation identity,
policy digest and payload digest. Replica validation reconstructs the canonical
key/leaf identity from the payload before allowing any store mutation.

## Review gates

The independent review requires a valid owner request to remain usable after
each rejected direct-RPC attempt. Both the database count and hash-chain head
must remain unchanged; simulated NV state must agree.

| Input or operation | Required behavior |
| --- | --- |
| Raw HBS-03 reserve request without authorization | Reject before store mutation |
| Valid attacker signature under an unpinned owner key | Reject |
| Device key differing from the owner grant | Reject |
| Changed payload after device signing | Reject |
| Foreign key, policy, network, cluster, epoch or profile | Reject under the exact provisioned/request bindings |
| Slot outside the signed range | Reject |
| Boolean or malformed numeric slot | Reject before coercion |
| Noncanonical hash encoding | Reject |
| Expired or not-yet-valid grant | Evaluate using trusted replica height and reject |
| Revoked grant | Reject future admission using the installed revocation snapshot |
| Exact authorized request replay | Return the existing vote without advancing state |
| `set_byzantine`, `sign_handover` or `shutdown` on the public listener | Reject |

## Assumptions that remain

An authorized device can consume the range its owner granted. The experiment
addresses outsider admission to that range. Cryptographic assumptions include
ML-DSA for the grants and request signatures, in addition to replica votes.

Revocation in this design limits future reservation admission. A certificate
already issued can remain valid, and HBS-03's completed wallet request returns a
cached signature before invoking the certificate hook. Issued signatures need
their own spend/revocation semantics.

Trusted provisioning supplies the current height and revocation snapshot.
Restarting replicas with a new snapshot does not itself establish a distributed
revocation protocol. A test that updates all honest replicas must state that
condition; partial rollout and stale replicas require a separate ordering rule.

Retained replica locks, protected signing-key access and an intact local wallet
ledger remain necessary. A fully restored state snapshot or a caller holding raw
OTS secrets can bypass the modeled boundary.

## Execution review status

The independent admission unit replay passed 10 tests with zero skips. Review of
`AdmissionVerifier`, `admit_and_reserve` and the sole live listener found that
authorization completes before the upstream store is called. The listener
rejects administrative operations and bounded-frame violations.

Review found a restart-helper issue: an explicit revocation snapshot was written
per replica, while the default restart path still selected the original
unrevoked configuration. The fix reloads each replica's latest trusted snapshot
by default. An explicit trusted reconfiguration replaces that file through an
atomic rename, with file and directory fsync. Committee changes require a
separate handover path.

Independent live replay passed after that fix. All 27 direct-request variants
were rejected by each of four replica listeners, giving 108 rejections with
unchanged database and simulated NV state. The owner then used the attacked
leaf 0 and produced one verified 596-byte SHRINCS signature. Its SHA-256 was
`ce98b5f154175c05e2f553f5d7c205d8597827b586e8f4e4e9167f5c31d2f4bd`.
Exact authorized replay preserved the stored votes and counters. A normal
process restart retained the installed revocation snapshot.

The independent replay also reproduced the stale-configuration control: with
one replica updated, the other three issued a certificate for a fresh leaf under
the old grant. The control released no SHRINCS signature for that leaf. After
all four replicas received the update, requests under that grant were denied
before either a new reservation or a cached vote could be returned.

## Revocation quorum calculation

Let `u` be the number of replicas that have installed a revocation snapshot,
with `n` total replicas, quorum size `q` and at most `f` Byzantine replicas. A
prospective quorum must include an honest updated replica when
`u + q - n > f`. This bound concerns fresh vote collection under the installed
snapshots; already emitted votes can still form a certificate.

An independent enumeration checked every updated set, every fault set of size
at most one, and every three-member quorum for `n=4,q=3,f=1`:

| Updated replicas | Cases | Quorums permitted to accept the stale grant |
| ---: | ---: | ---: |
| 0 | 20 | 20 |
| 1 | 80 | 32 |
| 2 | 120 | 12 |
| 3 | 80 | 0 |
| 4 | 20 | 0 |

The threshold is three installed snapshots under this fault model. A trusted
update mechanism must establish which snapshot each honest replica retained.
The enumeration supplies no network protocol for achieving that state.
