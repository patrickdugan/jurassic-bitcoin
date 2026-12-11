# UTXO-HBS-01: UTXO-native stateful hash signatures

Research date: 2026-12-11. Base: `research/pq-migrate-01` at
`3660cd23faac2186d7ea203c6a90e1f5c1c09775`.

## Outcome

Each fresh output can start a small family of one-time signing keys. Spending it
authenticates the next outputs and their keys through an ALL-style transaction
digest. Verification uses the current UTXO commitment, so the witness avoids
carrying the historical key chain. The useful construction pairs this rotation
with an irreversible leaf allocator and an independent stateless recovery path.

The wallet must count every exposed signing attempt. Observers can retain many
conflicting signatures before a spend confirms. This bundle demonstrates that
failure with full-SHA-256 Lamport signatures, tests a guarded lifecycle, and
separately executes the current pinned SHRINCS reference.

**Executed:** 16 lifecycle tests passed. The unsafe Lamport transcript forged a
spend to an attacker-controlled root. The actual SHRINCS run verified 17
signatures and rejected 102 altered inputs. A balanced 16-slot tree produced
596-byte signatures. The conditional native format below costs 302 vB for a
one-input/two-output transaction with one script leaf.

**Scope:** the lifecycle model uses an ideal shared state service and educational
Lamport cryptography. The SHRINCS run exercises upstream Python on synthetic
message digests. Native Bitcoin consensus, physical rollback resistance, and a
production wallet remain separate implementation gates. Fixtures use public
deterministic seeds and synthetic funds.

## Construction and invariants

An output commits to a stateful root, its public parameters, a recovery public
key and the applicable spending policy. SHRINCS already combines both roots in
one public key, making its existing format a useful baseline.

A fast witness identifies a leaf and authenticates its one-time signature to
the committed root. The signed message binds the spent outpoint and amount,
input position, signature mode, and intended output amounts and scripts. Our
synthetic message also binds an explicit network/domain identifier. A real
integration needs the precisely specified transaction sighash of its consensus
interface.

Successor keys live in the new output scripts. An ALL-style signature already
covers them, so another copy of the successor key adds no authentication for
this purpose. Payments can split or merge: the keys follow a transaction graph.
A covenant becomes relevant when a protocol must restrict which successor
policies may be chosen.

Generate each root from a wallet identifier or nonce chosen before funding.
Deriving it from its own final funding outpoint creates a circular dependency,
because the funding transaction ID includes the output commitment. Bind the
actual outpoint when spending it later.

The signature invariant quantifies over all exposed signing material: each
actual one-time key may expose material for at most one distinct internal OTS
message. A primitive's internal randomizer belongs to that message where
applicable. The separate chain invariant allows at most one accepted spend of
an outpoint in a particular valid history. A validator sees the presented
transaction and cannot infer prior private signing sessions.

Allocation therefore belongs to the actual key family and leaf. Duplicate
deposits can commit to the same root under different outpoints. An RBF replacement
can also preserve a change root while changing the change output's outpoint.
Both cases must share the same signing budget.

## Executed disclosure experiment

`model.py` uses SHA-256 with 256-bit message digests and 32-byte Lamport secrets.
A 16-leaf Merkle tree authenticates the OTS keys. All seeds are public fixtures.
The attack function receives only the released transaction/witness pairs, its
target and the public root; it recombines exposed preimages.

Sixteen conflicting transactions reuse leaf zero while the funding UTXO remains
unspent. In this deterministic transcript, all 512 Lamport secret choices become
public. The forged transaction pays 98,900 synthetic units to a distinct attacker
root, verifies, and becomes the first accepted spend. The honest conflicting
spend then fails. An attacker-signed child spends that new output, establishing
the transfer of authority.

The guarded run allocates 16 different leaves to the same sequence of requests.
Recombination against each individual leaf fails in all 16 controls. A seventeenth
distinct request encounters exhaustion; a cached retry returns identical bytes.
These results establish fixture behavior. The chosen 16-signature transcript
is neither a minimum attack threshold nor a reuse allowance, and provides no
attack estimate for SHRINCS WOTS+C.

Lifecycle coverage includes signed-field and Merkle-path mutations, reservation
followed by a crash, duplicate funding, uncertainty after restore, successor
budgets and child signing after parent replacement. Both hypothetical replacement
branches accept their correctly signed children. Allocation calls are sequential
and model an ideal atomic service. Reorganization coverage is one synthetic
spend rollback. Persistent storage, process races, hardware rollback protection
and recovery cryptography are outside this model.

`results.json` contains the deterministic receipt. An independent reviewer reran
all 16 tests and reproduced the receipt, then reviewed the authority-transfer
and replacement-parent cases.

## Actual SHRINCS measurements

Upstream is pinned to
[`4a01ad55578d83931ffa4b29f6a8931691725a12`](https://github.com/SHRINCS/shrincs-bip/tree/4a01ad55578d83931ffa4b29f6a8931691725a12).
Version 0.2.0 describes its target as NIST category 1, with 128-bit classical and
64-bit quantum security, and links a work-in-progress proof. Stronger quantum
work targets need separate parameters and accounting.

The benchmark creates six distinct fixture key families. It checks both ends
of several balanced trees, early and late unbalanced leaves, exhausted signing,
and explicitly selected stateless signing. Each stateful leaf is used once.
All 17 signatures verify. Six mutations per sample are rejected: message,
context, signature contents, truncation, public key and appended signature byte.
Depth-zero key generation is rejected.

| Tree or path | Signature | Observed reference signing time |
| --- | ---: | ---: |
| Balanced, 2 slots | 548 B | 3.1-3.8 ms |
| Balanced, 4 slots | 564 B | 6.4-6.6 ms |
| Balanced, 16 slots | 596 B | 28.9-29.5 ms |
| Balanced, 64 slots | 628 B | 114.2-117.0 ms |
| Balanced, 256 slots | 660 B | 443.7-449.5 ms |
| Stateless | 5,777 B | 6.21-6.31 s |

For an unbalanced depth-16 tree, counters 0, 1, 7, 15 and 16 measured 548, 564,
660, 789 and 789 bytes. The final two leaves share a depth. Stateful verification
took 0.79-1.05 ms in these samples; stateless verification took 5.34-5.87 ms.
Key generation ranged from 1.06 to 1.47 seconds.

The intentionally unoptimized Python reference recomputes authentication data,
contributing to the growing signing cost of larger balanced trees. These small
samples describe the executed reference, with platform and source hashes in the
receipt. Optimized implementations and cached paths require their own benchmark.
The work used CPU resources.

## Size accounting

Current SHRINCS signature size at leaf depth `d >= 1` is

```
531 + ceil(min(d, 64) / 8) + 16*d bytes.
```

Its 32 WOTS+C chain values occupy 512 bytes before the rest of the signature.
UTXO rotation resets the tree position while retaining that component. The
earlier 324-byte proposal used different parameters. A sub-400-byte project must
change parameters or format and evaluate the resulting security and computation
costs. The 250-300-byte range remains a research target.

SHRINCS internal authentication nodes occupy 16 bytes under its construction.
The outer P2MR script tree uses 32-byte nodes. For 4/16/64/256 leaves, internal
paths add 32/64/96/128 bytes; separate P2MR script leaves add
64/128/192/256 bytes. The two paths need separate accounting.

`sizes.py` builds dummy serializations for proposed P2MR/CHECKSIGMUX rules. It
uses one input, two 34-byte output scripts and 137 stripped bytes. The signature
script occupies 51 bytes including a scheme flag and 48-byte public key. The
signature includes CHECKSIGMUX's mandatory extra hash-type byte. The control
block is `1+32*outer_depth` bytes. CompactSize lengths and the SegWit marker/flag
are included.

| Profile | Signature | Whole tx, outer depth 0 | Whole tx, outer depth 1 |
| --- | ---: | ---: | ---: |
| Earliest unbalanced / balanced 2 | 548 B | 290 vB | 298 vB |
| Balanced 4 | 564 B | 294 vB | 302 vB |
| Balanced 16 | 596 B | 302 vB | 310 vB |
| Balanced 64 | 628 B | 310 vB | 318 vB |
| Balanced 256 | 660 B | 318 vB | 326 vB |
| Stateless | 5,777 B | 1,597 vB | 1,605 vB |

Outer depth zero means the signature script is the only script-tree leaf.
SHRINCS retains its internal tree and stateless component. Activation and scheme
flags remain proposals. Dummy cryptographic payloads make the serialization an
accounting fixture. Core acceptance has not been exercised.

## Wallet behavior

| Event | Required behavior |
| --- | --- |
| New request | Reserve irreversibly before invoking signing. |
| Crash after reservation | Keep the leaf consumed. |
| Retry after lost response | Return cached bytes or reserve another leaf. |
| Replacement or revised outputs | Allocate a new leaf in that key family. |
| CPFP | Preserve parent bytes; safely allocate the child's authorization. |
| Duplicate deposits | Share the committed root's budget. |
| Parent replacement preserves change root | Share its ledger across changed child outpoints. |
| Reorg or mempool eviction | Preserve every reservation. |
| Uncertain restore | Use independently safe stateless recovery. |
| Offline devices | Provision disjoint keys or leaves before disconnecting. |
| Exhaustion | Recover and move funds to fresh keys. |

An OR recovery path restores availability when state is lost while the fast key
remains sound. After a practical fast-path forgery becomes possible, its holder
can race recovery. Additional theft recovery needs a separately analyzed policy.

Aborted cooperative transactions consume leaves too. A counterparty can retain
a signature privately, so confirmations and mempool entries undercount exposure.
Small pools need an explicit availability budget and a usable fallback.

Each family has bounded capacity, while total historical wallet state can grow.
Old roots may receive late deposits or reappear after reorgs. Retirement needs
persistent counters/tombstones or a fallback-only rule. The SHRINCS state guide
already describes a secure device retaining a commitment while an untrusted
host stores counters and authentication paths.

For channels and repeatedly revised DLC transactions, count every off-chain
signature when choosing capacity. A tiny wallet pool can exhaust long before
settlement. An EspressoVM batch reserve offers a useful integration experiment,
with each authorization and fee change accounted for explicitly.

## Prior art and research contribution

The original SHRINCS work already exploits few uses per Bitcoin key and provides
static-backup recovery. Its current flexible XMSS supports balanced and
unbalanced layouts. Fresh-key SHRINCS supplies the relevant baseline.

P2WOTS proposed 64 Winternitz slots per native output in May-June 2026. Review
identified repeated-address deposits and replacement-signing failures, alongside
recovery and scripting concerns. Those discussions directly motivate fixtures
in this bundle.

Javier Mateos's WOTS-Tree preprint reports a 353-byte fast path and 675-byte
fallback at 1,024 leaves, with different Winternitz parameters and a stated
115.8-classical/57.9-quantum-bit bound. These are the author's estimates; the
proof and implementation have not been audited here. Comparisons require a
matched concrete security target and verification budget.

This bundle contributes a reproducible disclosure trace, tests keyed by actual
root identity across changing outpoints, current-reference measurements, and
conditional native weight calculations. It makes no new primitive or deployment
claim.

## Reproduce

Python 3.12 was used; the local model uses only the standard library.

```sh
python3 -m unittest discover -s research/utxo-hbs-01 -p 'test_*.py' -v
python3 research/utxo-hbs-01/run_experiment.py
python3 research/utxo-hbs-01/sizes.py
python3 research/utxo-hbs-01/bundle.py --check
```

For the cryptographic reference:

```sh
git clone https://github.com/SHRINCS/shrincs-bip.git /tmp/utxo-hbs-shrincs
git -C /tmp/utxo-hbs-shrincs checkout --detach 4a01ad55578d83931ffa4b29f6a8931691725a12
python3 research/utxo-hbs-01/bench_shrincs.py --upstream /tmp/utxo-hbs-shrincs --out /tmp/utxo-hbs-shrincs-replay.json
python3 research/utxo-hbs-01/check_replay.py /tmp/utxo-hbs-shrincs-replay.json
```

Stable sizes, signature hashes and outcomes are compared; timings and platform
fields vary. `bundle.py` builds a manifest and ZIP using fixed archive timestamps.
Its `--check` mode verifies the existing archive and manifest.

## Next experiment

Integrate the pinned SHRINCS backend with a wallet intent service. Test atomic
allocation, process kills and stale host proofs. Physical rollback protection
needs a hardware test. Compare balanced pools of 4/16/64/256 with early-use
unbalanced trees on identical intent traces, recording total transaction weight,
hash work and recovery frequency.

A separate parameter study can examine longer Winternitz chains using the older
SHRINCS design and WOTS-Tree as starting points. Require a matched concrete
security bound and maximum verifier work before accepting smaller encodings.

## Sources

- [Current SHRINCS specification, pinned](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/SHRINCS.md)
- [State-management guide, pinned](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/docs/state.md)
- [Original 324-byte SHRINCS](https://blog.blockstream.com/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups)
- [RFC 8554, especially section 5.4.1](https://www.rfc-editor.org/rfc/rfc8554.html)
- [RFC 10033: state and backup management](https://www.rfc-editor.org/rfc/rfc10033.html)
- [P2WOTS review](https://delvingbitcoin.org/t/p2wots-post-quantum-utxo-winternitz-signatures/2530)
- [P2WOTS bitcoin-dev discussion](https://groups.google.com/g/bitcoindev/c/ZFZWvxpqsXs/m/y96QF4zkCwAJ)
- [WOTS-Tree, ePrint 2026/374](https://eprint.iacr.org/2026/374)
- [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki)
- [BIP 360 draft](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki)
- [CHECKSIGMUX draft](https://github.com/pqc-workgroup/CHECKSIGMUX/blob/main/leaf-version-0xc2.mediawiki)
