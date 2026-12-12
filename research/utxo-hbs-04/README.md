# UTXO-HBS-04: authenticated reservations and conservative recovery

Research date: 2026-12-12. Parent: [HBS-03 at
`b441aaf77eb5bbb15c2be4ca3985e2cdf3b742ae`](https://github.com/patrickdugan/jurassic-bitcoin/tree/b441aaf77eb5bbb15c2be4ca3985e2cdf3b742ae/research/utxo-hbs-03).
All experiments use synthetic public fixtures on the hosted CPU.

## Executed results

The aggregate run passed **55 unit tests with zero skips**. It also produced
three deterministic experiment receipts. Compact profiles now run with cached
trees, including actual **468-byte and 420-byte signatures at 64 signing slots**.
The live service rejects the earlier outsider reservation path before any
replica state changes. A separate recovery model advances from the 2/1 split
by permanently abandoning the old leaf and recording a fence at the signer.

| Arm | Executed evidence | Qualification boundary |
| --- | --- | --- |
| Compact cached signer | 12 byte-identical reference comparisons; 30 foreign-cache rejections before message PRF | Experimental parameters, trusted initial profile binding, no allocator in this arm |
| Authenticated admission | 27 variants across four actual listeners, 108 rejections with unchanged database/NV state; one real 596-byte SHRINCS signature afterward | ML-DSA owner/device authentication and original SHRINCS; trusted provisioning and configuration freshness |
| Conservative recovery | 80 sign/burn quorum cases, 10 callback schedules, actual SQLite persistence and abrupt process exits | Ideal replica identities and owner authorization; deterministic callback probes |

The live service uses the original 596-byte profile. The compact/cache arm and
the burn-recovery arm execute separately. Their joint composition remains a
further gate. The earlier cryptographic qualification boundaries stay open.

## 1. Compact profiles composed with cached trees

`compact_cached.py` wraps the HBS-03 parameter loader and public-tree cache.
It executes widths 4, 6 and 7 at balanced depths 4 and 6. Every profile signs
at counter 0 and its final counter, using the same internal message for each
cached/reference comparison. All 12 signatures match byte for byte.

Counter-zero measurements:

| Chain bits | Slots | Signature | Reference signing blocks | Cached signing blocks | Full verification blocks |
| --- | ---: | ---: | ---: | ---: | ---: |
| 4 | 16 | 596 B | 16,270 | 746 | 506 |
| 6 | 16 | 436 B | 43,835 | 1,476 | 1,423 |
| 7 | 16 | 388 B | 76,545 | 3,466 | 2,467 |
| 4 | 64 | 628 B | 65,922 | 678 | 510 |
| 6 | 64 | 468 B | 180,313 | 2,362 | 1,427 |
| 7 | 64 | 420 B | 309,919 | 2,944 | 2,471 |

These counts include padding for SHA-256 calls inside the pinned primitive.
Policy hashing and fixture derivation use `hashlib` outside that counter. The
profile-bound context adds one verification block relative to HBS-03's
depth-four measurements. Grinding makes signing work message-dependent.
The samples establish neither a latency bound nor a worst-case work claim.

The serialized cache, including its profile wrapper, occupies **661 bytes** at
16 slots and **2,197 bytes** at 64 slots. Each wrapper adds 82 bytes to the
HBS-03 cache format. Setup work remains substantial:

| Chain bits | Slots | Separate cache construction blocks | Cold signer import blocks |
| --- | ---: | ---: | ---: |
| 4 | 16 | 16,574 | 596,698 |
| 6 | 16 | 45,198 | 625,322 |
| 7 | 16 | 77,966 | 658,090 |
| 4 | 64 | 66,302 | 646,522 |
| 6 | 64 | 180,798 | 761,018 |
| 7 | 64 | 311,870 | 892,090 |

Key generation is counted independently in the receipt. Cold import recomputes
the key roots and validates the cache. Gathering cache nodes during key
generation remains an implementation improvement.

### Profile and key binding

A canonical manifest commits the exact source hash together with parameter
choices. Its digest is bound to the full public key. The provisioner pins that
binding before constructing the signer or verifier. Both commitments enter
the signed context, and every signing request must name the pinned binding.
Signature sizes in the table exclude provisioning metadata.

The experiment records 60 foreign-binding verification rejections and 24
foreign-width primitive-verifier rejections. All 30 foreign cache substitutions
fail before the message PRF. Unit cases also alter selected nodes and relabel
foreign caches under local headers.

The unsafe shared-seed control again derives an identical first-chain secret
under different widths, with zero signatures emitted. All six active profiles
derive distinct fixture seeds and first-chain secrets. A deployment must
authenticate the initial profile selection and review parameter-specific key
derivation. Security reductions for the altered parameters remain open.

Detailed observations: [compact-cache-results.json](compact-cache-results.json).
Analysis: [compact-cache-notes.md](compact-cache-notes.md).

## 2. Admission occurs inside each replica's sole listener

The HBS-03 control let an unadmitted caller reserve an owner's unused leaf.
`admitted_bridge.py` imports the existing EspressoVM store into a new listener
that checks authorization before invoking `handle_reserve`. The old test
listener is never started. Public operations are limited to guarded reserve,
ping and aggregate inspection. The trusted parent manages process lifecycle.

Trusted provisioning binds an owner ML-DSA public key to the full SHRINCS key
identity and its capacity. The allowed profile is fixed. An owner-signed grant
names the device public key, policy and permitted leaf interval, together with
network and committee context. It carries an inclusive height window and a
nonce. The device signs the grant digest and the exact reservation payload.

Each replica reconstructs the reservation identity from the actual key and leaf.
Canonical parsing rejects duplicate JSON keys and boolean integer coercion.
The configured height and revocation list come from trusted local state;
request fields cannot replace them. Owner and device signatures use ML-DSA-44
from the pinned EspressoVM implementation.

### Direct process observations

All 27 malformed, unauthorized or out-of-scope variants were sent directly to
every replica port. The **108 requests were rejected**. After every group of
four attempts, inspection confirmed unchanged database counters/hash heads and
simulated NV counters/hash heads. Cases include an attacker-signed grant and
validly signed scope errors, plus the prior raw reserve RPC and public
administration attempts. An oversized frame was also rejected before its body
was read.

The owner then reserved the same attacked leaf 0 and issued one verified
596-byte SHRINCS signature. Its SHA-256 is
`ce98b5f154175c05e2f553f5d7c205d8597827b586e8f4e4e9167f5c31d2f4bd`.
Exact request replay returned the same stored votes without advancing any
counter. Wallet retry returned its cached signature. Restarting all four
processes preserved those observations.

Admission signatures add 2,420 bytes for the owner grant and 2,420 bytes for
each device request, before metadata. Three replica vote signatures contribute
7,260 bytes. These are off-chain bytes; the SHRINCS output remains 596 bytes.
This arm includes ML-DSA's assumptions.

The service authorizes a device to consume its granted interval. Such a device
can exhaust that interval. Transaction interpretation remains at the trusted
signer, while replicas bind the policy digest and exact request digest.

### Revocation requires retained, sufficiently distributed state

The live negative control updated one replica with a revoked grant. The other
three replicas issued a fresh certificate for leaf 1. No SHRINCS signature was
produced from that control. Once all four loaded the update, the revoked grant
could obtain neither new reservations nor cached votes.

Independent review found a restart helper that would select the initial
configuration after a newer snapshot had been installed. The corrected helper
reloads each replica's last installed trust file. Explicit trusted updates use
atomic replacement and file/directory fsync. The full experiment confirms that
ordinary restart preserves revocation.

The finite quorum calculation takes `u` updated replicas, `n` total replicas,
quorum size `q` and at most `f` Byzantine replicas. Every prospective quorum
contains an honest updated replica when:

`u + q - n > f`.

For `n=4,q=3,f=1`, three retained updates suffice for this condition. Enumeration
over every updated set, fault set of size at most one and three-voter quorum
gives:

| Updated replicas | Cases | Possible new quorums accepting the revoked grant |
| ---: | ---: | ---: |
| 0 | 20 | 20 |
| 1 | 80 | 32 |
| 2 | 120 | 12 |
| 3 | 80 | 0 |
| 4 | 20 | 0 |

This calculation assumes honest replicas retain their updates. A network
protocol must still establish snapshot freshness and the required installation
barrier. Previously emitted votes can be assembled later. Existing certificates
remain valid, and wallet-cached signatures remain available after admission
revocation. The receipt explicitly checks that behavior.

Evidence: [admission-results.json](admission-results.json).
Independent review: [admission-audit.md](admission-audit.md).

## 3. Recovering from the split by abandoning a leaf

The prior model stalled when honest votes split 2/1 and the Byzantine replica
withheld. `recovery_model.py` gives the owner an abandonment action for that
actual leaf. Honest replicas retain the old vote locks and record a terminal
burn flag. Every honest participant can agree on abandonment even when their
earlier payload votes differ.

A burn certificate then lets a single enforced signer record a durable fence
in SQLite. After that commit, the recovery helper requests an owner-chosen
proposal at a fresh later leaf. The trace advances to leaf 1, whose callback
runs once including retry. This assumes spare capacity and an available honest
quorum.

The signer commits a pending entry before invoking a callback. Its claim
transaction checks the fence under `BEGIN IMMEDIATE`; a certificate precheck
outside that transaction cannot bypass a newly committed fence. While callback
work is pending, the signer refuses to acknowledge a burn. A second database
connection exercises this race in the tests.

| Observation | Result |
| --- | --- |
| Ordered sign/burn quorum pairs, up to one Byzantine replica | 80 cases |
| Fresh vote collections attempted after burn | 160 attempts, zero new quorums |
| Old signing certificates | All 80 remain valid |
| Old votes assembled into a certificate after burn | Certificate verifies; persisted signer fence blocks callback |
| Legal precheck/begin/finish/burn/retry event schedules | 10 checked |
| Callback count per leaf in every schedule | At most one |
| Fresh-leaf progress after callback completion/fence retry | All 10 schedules |
| Abrupt child exit after pending commit | Restart invokes zero callbacks; fence acknowledgement stays blocked |
| Abrupt child exit after fence commit | Fence survives; old callback remains blocked |

The callback outputs are deterministic public probes. Replica authentication is
ideal in this model, and replica burn flags remain in memory. Actual SQLite
process-exit observations apply to the signer journal. The live ML-DSA replica
service does not yet implement this burn operation.

### Failure controls retained

An isolated signer database accepts a delayed old certificate after the online
signer records its fence. Every key holder therefore needs the enforced shared
signer boundary for the stated guarantee.

Another control restores one honest replica's vote/burn state while the
Byzantine replica equivocates. Two conflicting certificates result. The intact
signer database blocks the second callback. Restoring that database as well
permits two distinct callback messages for the same leaf.

A crash during pending work leaves uncertainty about an external callback.
The experiment keeps recovery blocked. Establishing worker quiescence or
introducing a hardware-enforced fence remains necessary for that case. Issued
signatures retain their validity after a fence. Membership replacement and
same-leaf view changes remain separate protocol work.

Evidence: [recovery-results.json](recovery-results.json).
Protocol discussion: [recovery-notes.md](recovery-notes.md).

## Remaining R&D gates

| Work item | This batch establishes | Next concrete gate |
| --- | --- | --- |
| Owner/device admission | Enforced at every live replica boundary; outsider preemption trace rejected | Review enrollment, production key custody, and authorized-device budget controls |
| Distributed revocation | Partial rollout failure and finite installation threshold | Authenticated ordered updates with retained freshness across restarts and membership changes |
| Contention recovery | Fresh-leaf progress through a persisted signer fence in the model | Signed burn messages integrated into the live service; preserve old locks and delayed-vote controls |
| Interrupted signing | Pending work remains consumed and blocks a fence | Prove worker quiescence or enforce fencing at the actual signing-key boundary |
| Compact profiles | Cached/reference parity at 16/64 slots; bound profile selection in adapter | Security reduction and owner-authenticated profile registry; connect to live admission |
| Durable shared state | Process restart and SQLite races checked | Physical rollback tests, key isolation and safe epoch handoff |
| Bitcoin settlement and ECC retirement | Earlier BIP143 binding remains the imported baseline | End-to-end stock-consensus spend and full introspection/security audit under selected retirement rules |

The pinned EspressoVM wrapper report retains `UNVERIFIED` for its existing
cryptographic qualification. This experiment supplies functional process and
signature evidence plus bounded finite models. It introduces no native Bitcoin
hash-signature verifier or new security theorem.

## Reproduce

Use Python 3.11+ on POSIX. The standard library and pinned Python dependencies
are sufficient. Run from the repository root or the extracted bundle root.

```sh
git clone https://github.com/SHRINCS/shrincs-bip.git /tmp/hbs04-shrincs
git -C /tmp/hbs04-shrincs checkout --detach 4a01ad55578d83931ffa4b29f6a8931691725a12
git clone --branch research/espressovm-09-architecture-20261209 https://github.com/patrickdugan/EspressoVM.git /tmp/hbs04-espresso
git -C /tmp/hbs04-espresso checkout --detach 07cb0048101ba7749f17a1217bd5df0972eab818
python3 research/utxo-hbs-04/run_suite.py --upstream /tmp/hbs04-shrincs --espresso /tmp/hbs04-espresso --out-dir /tmp/hbs04-replay
python3 research/utxo-hbs-04/check_replay.py /tmp/hbs04-replay
python3 research/utxo-hbs-04/bundle.py --check
```

The runner rejects failed or skipped tests. Replay comparison requires every
observation and receipt hash to match; only runtime-version metadata may vary.
The archive contains an explicit allowlist and SHA-256 manifest, including all
imported HBS-02/03 source dependencies. Temporary databases and raw signatures
stay outside the archive.

## Source pins

- [SHRINCS source](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/impl/shrincs.py)
- [EspressoVM replica store and certificate verifier](https://github.com/patrickdugan/EspressoVM/blob/07cb0048101ba7749f17a1217bd5df0972eab818/src/espressovm/pq_bft_disclosure.py)
- [EspressoVM PQ signature implementation](https://github.com/patrickdugan/EspressoVM/blob/07cb0048101ba7749f17a1217bd5df0972eab818/src/espressovm/pq_sigs.py)
- [EspressoVM qualification report](https://github.com/patrickdugan/EspressoVM/blob/07cb0048101ba7749f17a1217bd5df0972eab818/README.md)
- [HBS-03 reference experiment](https://github.com/patrickdugan/jurassic-bitcoin/tree/b441aaf77eb5bbb15c2be4ca3985e2cdf3b742ae/research/utxo-hbs-03)
