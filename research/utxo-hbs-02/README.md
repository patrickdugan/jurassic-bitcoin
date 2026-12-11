# UTXO-HBS-02: persistent signing and rollback experiments

Research date: 2026-12-11. Parent: [HBS-01 at
`9dbb74205656f988a92b0c8fb0345e1b582c7617`](https://github.com/patrickdugan/jurassic-bitcoin/tree/9dbb74205656f988a92b0c8fb0345e1b582c7617/research/utxo-hbs-01).
SHRINCS reference: [`4a01ad55578d83931ffa4b29f6a8931691725a12`](https://github.com/SHRINCS/shrincs-bip/tree/4a01ad55578d83931ffa4b29f6a8931691725a12), version 0.2.0.

## Executed result

The persistent intent service passed **13 wallet tests**, including eight
simultaneous client processes and SIGKILL after reservation, signing and cache
persistence. A software anchor passed **17 protocol tests**. Another **3 tests**
checked the upstream derivation domains and shared key identity. All 33 tests
passed with zero skips. An independent reviewer reran the complete suite after
the cache fix and obtained the same 33 passes.

Real SHRINCS signatures verify in the crash, exhaustion and recovery fixtures.
Restoring an old database produces two valid signatures on different messages
at counter zero. Keeping the anchor current while restoring only its host map
rejects the stale proof before another signing callback. Restoring both the
anchor and host reproduces counter reuse. These controls identify the state
assumptions the device protocol must enforce.

The tree experiment executed **26 real signing samples**, verified each and
rejected each altered message. It separately accounted for **30 symbolic
workload scenarios**. For the declared 20-attempt workload, a balanced 64-slot
tree ends with a 628-byte signature and a conditional 310-vB transaction. The
unbalanced 64-slot tree reaches 854 bytes and 366 vB. Smaller pools exhaust and
invoke the 5,777-byte stateless path.

All seeds and intents are public fixtures. This work uses CPU resources.

## Persistent intent service

`wallet.py` wraps the pinned upstream signer. Each key identifier hashes the
full 48-byte SHRINCS public key under a fixed scheme/version domain. An outpoint
belongs to the signed intent. Repeated deposits and changed parent outpoints
therefore consume the same key's budget when they commit to the same public key.
Tree shape, depth and capacity remain immutable after registration.

The service takes a POSIX advisory lock for that key, using one canonical
database path shared by cooperating callers. It starts a SQLite `BEGIN IMMEDIATE`
transaction, reserves the counter and commits the new state before invoking
SHRINCS. Signing remains serial for each key, as required by the upstream
[state guide](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/docs/state.md).
After verification, the service persists the signature before returning it.

SQLite runs with WAL and `synchronous=FULL`. The [SQLite documentation](https://www.sqlite.org/pragma.html#pragma_synchronous)
describes the synchronization semantics. The executed faults kill a process
at acknowledged phase boundaries while its storage remains intact. Physical
power loss, torn filesystem writes and hardware flush behavior were untested.
The local runtime was Python 3.12.16 with SQLite 3.53.1; the receipt records the
runtime used by each replay.

| Event exercised | Observation |
| --- | --- |
| Eight processes released from a readiness barrier | Counters 0 through 7 allocated; all eight signatures verified. |
| SIGKILL after committed reservation | Counter 0 remained consumed. Explicit abandonment allowed a retry at counter 1. |
| SIGKILL after signing, before cache persistence | Retry used counter 1; the earlier reservation stayed consumed. |
| SIGKILL after cache persistence | The reopened wallet returned byte-identical cached signature bytes. |
| Late completion of an abandoned claim | Rejected after a new reservation had taken its place. |
| Four outpoint aliases for the same public key | Counters 0 through 3 came from one shared budget. |
| Two-slot pool exhausted | Actual stateless signature verified at 5,777 bytes. |
| Caller reported uncertain state | Stateless recovery verified; the fast-path disable flag survived reopening. |
| Old database snapshot reopened | Two distinct messages obtained valid signatures at counter 0. |

A pending claim stays pending until explicit recovery abandons it. Abandonment
retains the consumed counter. Requests for an already completed intent return
the exact verified cache entry. This also handles a response lost after the
cache transaction commits.

The caller's `trusted_state=False` signal records uncertainty and disables fresh
stateful signing for that key. Automatic detection of a restored database is
outside this service. Restoring an older database also restores any older disable
flag, which is why the snapshot control succeeds. Separate database copies or
independent devices require a shared authority or disjoint provisioned keys.

## Review findings closed in this iteration

Review found a completed claim whose cached signature had become SQL NULL could
be mistaken for a new reservation. That path invoked signing again at the old
counter before finalization rejected the claim. The fix validates completed
cache entries before returning them to the signing path. Tampered BLOB, NULL and
TEXT entries now fail with **zero backend signing calls** in the regression.

Imports also recompute public roots from the fixture seed and tree structure.
A forged stored root is rejected before signing. These checks cover specified
corruption cases; the database and signing process remain trusted components.

An earlier review hypothesis asked whether different layouts could derive the
same one-time key from shared seeds. Inspection of the pinned
[`WotsCPrf` implementation](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/impl/shrincs.py)
showed that it includes shape and depth. Direct fixtures produced distinct
one-time secrets for the compared layouts, including distinct public keys at
the same coordinate in unbalanced trees of depths 2 and 3. The hypothesis was
closed, and the checks remain as regressions.

Changing `sk_prf` can preserve the same public key while changing signing
randomization. Such variants share one ledger identity. The executed fixture
used counters 0 and 1 for those variants and verified both signatures under the
same public key. Hashing the entire secret-key blob to choose separate budgets
would violate that identity requirement.

## Host map and trusted-root emulator

`anchor.py` places key counters in a host-side Merkle map. A leaf commits to its
index, key identifier, capacity, counter and disabled flag under domain-separated
hashes. Initial provisioning rejects duplicate key identifiers. The map has a
fixed power-of-two size, bounded to 65,536 leaves in this experiment.

The assumed trusted component retains a 32-byte root and the fixed map size.
It checks a supplied opening, computes the root with the counter incremented,
then updates its root before invoking the trusted signing callback. The callback
receives the exact key identifier, old counter and intent digest. The API exports
no reusable signing grant. Signing secrets and device policy require additional
trusted storage beyond the root itself.

At the maximum map size, a counter proof contains 16 sibling hashes, or 512
bytes. The host can keep the larger map outside the trusted component. This
design follows the commitment approach discussed in the upstream state guide.

| Anchor scenario | Observation |
| --- | --- |
| Host restored while anchor remains current | Stale opening rejected before another signing callback. |
| Leaf field or sibling changed | Opening rejected. |
| Two threads submit the same snapshot | One callback succeeds; the second opening becomes stale. |
| Signing callback fails | Counter remains consumed. |
| Simulated crash after root advance, before host update | Old host opening fails; zero callbacks occurred. |
| Simulated crash after host update | The next request uses the next counter. |
| Both host and anchor restored | Real SHRINCS emits valid signatures on distinct messages at counter 0. |

The emulator uses process memory and a software lock. Durable hardware state,
key isolation and physical rollback resistance are assumptions. Its simulated
crash points are exceptions inside the protocol; the wallet suite separately
uses real process termination. An old root can be loaded into a fresh emulator,
which deliberately reproduces the failure when the trusted-state assumption is
removed.

After a root advance and lost host update, a host may reconstruct the advanced
map from its journal and prove it against the current root. That recovery path
needs a device protocol. The fixture instead demonstrates rejection of the old
opening and verifies an independently selected stateless SHRINCS signature.
Stateless recovery cannot undo disclosures from an already reused fast key.

## Capacity and transaction cost

`compare_trees.py` signs at counters 0, 1, 3, 5 and 19 where capacity permits.
It uses independent public fixture seeds for each profile and rejects a changed
message for every measured signature. The accounting traces separately model
cached retries, new attempts, burned reservations and uncertain recovery.
Complete workloads in this table were evaluated symbolically using the actual
upstream leaf selector and the checked signature-size formula.

| Profile | First confirmed tx | Third-attempt tx | Twentieth-attempt tx | Stateless signatures during 20 attempts | Total new signature payload during 20 attempts |
| --- | ---: | ---: | ---: | ---: | ---: |
| Balanced 4 slots | 294 vB | 294 vB | 1,597 vB | 16 | 94,688 B |
| Balanced 16 slots | 302 vB | 302 vB | 1,597 vB | 4 | 32,644 B |
| Balanced 64 slots | 310 vB | 310 vB | 310 vB | 0 | 12,560 B |
| Balanced 256 slots | 318 vB | 318 vB | 318 vB | 0 | 13,200 B |
| Unbalanced 16 slots | 290 vB | 298 vB | 1,597 vB | 4 | 33,788 B |
| Unbalanced 64 slots | 290 vB | 298 vB | 366 vB | 0 | 14,016 B |

Each column uses a separate declared trace with one final confirmation. Earlier
signatures contribute to the exposed payload total. Their hypothetical
transaction sizes are excluded from the confirmed on-chain cost. The third and
twentieth traces include cached retries, which consume zero additional slots.

The native format comes from HBS-01's proposed P2MR/CHECKSIGMUX accounting:
one input, two outputs, 137 stripped bytes, a 51-byte signature script, an outer
script-tree depth of zero, and the mandatory additional hash-type byte. CompactSize
lengths and SegWit overhead are included. These weights are conditional on that
format. Bitcoin Core acceptance remains unimplemented.

The two-crash/six-intent trace uses eight stateful reservations when capacity
permits. Balanced 4 issues two stateful signatures and four stateless signatures.
Balanced 16 finishes at 302 vB, while the unbalanced profiles finish at 318 vB.
Every profile in the uncertain-restore trace takes stateless recovery and finishes
at 1,597 vB. The full receipts retain all five event sequences and every assigned
counter.

An early-use wallet benefits from the shallow leaves of an unbalanced tree.
Repeated revisions consume those leaves and lengthen later paths. A 64-slot
balanced pool gives the best final transaction size among the profiles tested
on the 20-attempt trace. This result depends on the declared workload; choosing
capacity for channel or DLC signing needs the actual distribution of attempts
and aborted sessions.

## Measured reference hash work

Instrumentation counted each upstream SHA-256 call and the compression blocks
needed for its input and padding. For an input of `n` bytes, the count is
`floor((n + 72) / 64)`. The following samples use counter zero.

| Profile | Key generation blocks | Signing blocks | Verification blocks |
| --- | ---: | ---: | ---: |
| Balanced 4 | 584,236 | 3,786 | 501 |
| Balanced 16 | 596,668 | 16,300 | 505 |
| Balanced 64 | 646,396 | 65,952 | 509 |
| Balanced 256 | 845,308 | 265,110 | 513 |
| Unbalanced 16 | 596,668 | 16,168 | 499 |
| Unbalanced 64 | 646,396 | 65,904 | 499 |

The Python reference recomputes authentication data. These counts describe
individual uncached calls, including padding. An implementation that shares
midstates or caches paths needs its own measurement. The samples establish
neither optimized signing cost nor a worst-case verifier bound. Signature hashes
and all sampled counters appear in `tree-comparison.json`.

## Reproduce

Use Python 3.10 or newer on POSIX. The code uses the standard library and the
pinned upstream Python implementation. Run from the repository root, or extract
the bundle and use its root as the working directory.

```sh
git clone https://github.com/SHRINCS/shrincs-bip.git /tmp/utxo-hbs-02-shrincs
git -C /tmp/utxo-hbs-02-shrincs checkout --detach 4a01ad55578d83931ffa4b29f6a8931691725a12
python3 research/utxo-hbs-02/run_suite.py --upstream /tmp/utxo-hbs-02-shrincs --out /tmp/utxo-hbs-02-results.json
python3 research/utxo-hbs-02/compare_trees.py --upstream /tmp/utxo-hbs-02-shrincs --out /tmp/utxo-hbs-02-trees.json
python3 research/utxo-hbs-02/check_replay.py /tmp/utxo-hbs-02-results.json /tmp/utxo-hbs-02-trees.json
python3 research/utxo-hbs-02/bundle.py --check
```

The replay requires matching observations, signature hashes and hash-work
counts. Only runtime metadata is excluded from receipt comparison. No test may
be skipped. The allowlisted ZIP has fixed timestamps and a SHA-256 manifest.
Hosted CI performs the same replay and archives fresh receipts.

## Next implementation gate

A device implementation must make the anchor advance durable before releasing
signing material. Its recovery protocol must handle host journals lagging behind
that durable root, and cloning must preserve the key's consumed budget. Power-cut
testing belongs at those boundaries. Host-only rollback, simultaneous requests
and full-state rollback should retain the controls established here.

Native integration then needs an exact consensus transaction digest and verifier,
with the key and signature parameters fixed by the spending script. The current
intent digest is a synthetic JSON fixture. HBS-02 completes the process and
protocol experiment while leaving those device and consensus gates explicit.

## Primary sources

- [Pinned SHRINCS specification](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/SHRINCS.md)
- [Pinned SHRINCS state guide](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/docs/state.md)
- [Pinned SHRINCS implementation](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/impl/shrincs.py)
- [RFC 10033: state and backup management](https://www.rfc-editor.org/rfc/rfc10033.html)
- [SQLite WAL](https://www.sqlite.org/wal.html)
- [SQLite synchronization semantics](https://www.sqlite.org/pragma.html#pragma_synchronous)
- [SQLite atomic commit](https://www.sqlite.org/atomiccommit.html)
