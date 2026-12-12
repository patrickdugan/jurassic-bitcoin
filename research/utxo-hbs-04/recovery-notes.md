# Recovering a blocked leaf through abandonment

The HBS-03 model left a leaf blocked when honest replicas divided their votes
2/1 across competing requests and the Byzantine replica withheld its vote.
HBS-04 advances to a fresh leaf after the owner authorizes abandonment. The
experiment uses four replicas and a quorum of three, with at most one Byzantine
replica. Owner authorization and replica authentication are ideal inputs in
this model. The live admission experiment has a separate authentication path.

## Protocol and scope

Every signing reservation retains its original lock on the actual public key
and leaf. An authorized burn request binds that same key and leaf, together
with the fixed committee and epoch. It carries no replacement intent. An
honest replica can acknowledge abandonment regardless of its previous intent
vote, and it sets a terminal burn flag before emitting the acknowledgement.
Its old vote remains stored.

The signer accepts a burn certificate after checking its scope and the owner's
authority. A SQLite transaction checks for a pending callback before storing
the fence. Once the fence commits, a recovery helper can request a certificate
for an owner-chosen intent at a later leaf. All holders of the key must use
the same protected signer state. The experiment tests several connections to
one database, together with a negative control using independent databases.

This procedure spends a signing slot. A subsequent conflicting proposal at the
fresh leaf can cause another stall. The positive recovery trace assumes one
fresh proposal and availability of the honest quorum. Exhausted capacity stops
the helper, and committee replacement requires further work.

## Why the delayed-certificate case requires the signer fence

For burn quorum size `q`, at least `q-f` honest replicas retain a terminal flag.
At most `n-q+f` replicas remain able to emit a fresh signing vote. The inequality

```text
2q > n + f
```

therefore prevents a quorum formed entirely by collecting fresh votes after
the burn. Here `n=4`, `q=3` and `f=1`.

Previously emitted votes remain valid. A collector can assemble them into a
certificate after the burn, and an old certificate can arrive arbitrarily
late. The receipt includes that exact event order. The assembled certificate
passes the ideal verifier; the persisted signer fence blocks its callback.
An already issued output also retains its validity.

The fresh-vote enumeration covers all 80 ordered pairs of signing and burn
quorums, combined with every faulty set of size at most one. Across 160 fresh
vote collections after the burn, zero quorums form. The 80 old signing
certificates continue to pass verification.

## Callback ordering and persistence

`DurableSigner` uses `BEGIN IMMEDIATE` to serialize claims against fence
installation. The claiming transaction checks the fence and consumed entry,
then commits a `pending` record before invoking its callback. A successful
callback stores a verified output. An identical completed request returns the
cached bytes. A pending entry remains consumed after failure.

Fence installation refuses a pending entry. This prevents an acknowledgement
while a callback is active, including when another database connection asks to
burn the leaf. A certificate precheck confers no privilege to bypass the check
inside the later claiming transaction.

The model enumerates all ten orders of the following events subject to
`precheck < begin < finish` and `burn < fresh retry`. A blocked burn or fresh
retry is attempted again after the final event.

| Observation | Count |
| --- | ---: |
| Legal event orders | 10 |
| Old callbacks begun before fencing | 3 |
| Old claims blocked by a committed fence | 7 |
| Burn attempts held pending callback completion | 2 |
| Fresh-leaf callbacks after recovery | 10 |
| Maximum callbacks for any leaf within one order | 1 |

The SQL transactions use rollback journaling with `synchronous=FULL`. Two child
processes terminate with `os._exit(73)`, one after committing pending state and
one after committing a fence. Reopening both databases causes zero additional
callbacks at the old leaf. The pending case also blocks a burn acknowledgement.
It remains unavailable until an external mechanism can establish that the old
worker is quiescent. No timeout clears this state.

These tests cover abrupt process exit and database reopen. SQLite's atomic
commit design depends on filesystem and hardware behavior, including working
locking and flush operations. The run includes no power-loss experiment and
provides no hardware anti-rollback evidence. Relevant primary documentation:
[atomic commit](https://www.sqlite.org/atomiccommit.html) and
[transaction control](https://www.sqlite.org/lang_transaction.html).

## Executed recovery and negative controls

The 2/1 split trace retains every old vote. Honest replicas 0, 1 and 2 certify
the canonical burn while replica 3 continues withholding. The signer commits
its fence, closes its connection and reopens the database. A fresh intent at
leaf 1 then receives three honest votes and reaches its callback exactly once,
including an identical retry.

An independent signer database can still execute a delayed old certificate
after the online signer commits a fence. It has received no state update that
could enforce that fence. This control records the failure of global
revocation under unsynchronized key custody.

A stronger rollback control restores one honest replica's lock and burn maps
while the Byzantine replica equivocates. Two conflicting certificates then
exist for the same leaf. The intact signer database rejects the second one.
After deliberate removal of that database, a fresh signer instance invokes
the callback on the conflicting intent. The resulting trace contains two
distinct callback messages for one leaf. Retained signer state remains a
security assumption.

Replica burn flags and locks live in the finite model's memory. Their
persistence is assumed; SQLite persistence evidence applies to the signer
journal. Callback outputs are deterministic public probes. Connecting this
protocol to real PQ burn certificates and the live SHRINCS adapter requires a
further integration test.

## Replay

The implementation imports the pinned HBS-03 `reservations.py` already present
in this repository. Its SHA-256 is included in the receipt. Both commands use
the Python standard library:

```sh
python3 -m unittest discover -s research/utxo-hbs-04 -p test_recovery_model.py -v
python3 research/utxo-hbs-04/recovery_model.py --out research/utxo-hbs-04/recovery-results.json
```

The suite currently contains 27 tests. The deterministic receipt covers quorum
enumeration, event ordering and the complete split-vote recovery trace. It also
records both process exits and the retained negative controls.
