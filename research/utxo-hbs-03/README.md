# UTXO-HBS-03: compact parameters, cached signing and EspressoVM reservations

Research date: 2026-12-11. Parent: [HBS-02 at
`e445c9d9485fff12ffd7c9dd535aa863023b7a55`](https://github.com/patrickdugan/jurassic-bitcoin/tree/e445c9d9485fff12ffd7c9dd535aa863023b7a55/research/utxo-hbs-02).
All work ran on CPU in the hosted workspace using synthetic public fixtures.

## Executed results

**56 unit tests passed with zero skips.** Five experiment receipts accompany
the code. The modified parameter probe produced actual **436-byte and 388-byte
stateful signatures** at 16 signing slots. A separate cache adapter reproduced
the unchanged upstream signature bytes while reducing online hash work. The
integration then connected HBS-02's persistent allocator to four existing
EspressoVM replica processes using ML-DSA-44 certificates.

| Experiment | Executed evidence | Scope |
| --- | --- | --- |
| Public authentication cache | 9 cached/reference byte comparisons; all verified; 9 altered messages rejected | Original SHRINCS parameters and wire format |
| Changed chain width | 6 signatures at counters 0 and 15; 24 foreign-context/verifier rejections | Experimental parameter sets; security reduction open |
| Codebook arithmetic | Exact counts for 15 uniform profiles, 5 padded-digest profiles and 4 golf layers | Finite integer calculations and stated random-draw model |
| Reservation model | 80 safe-quorum cases and 180 weak-quorum controls | Ideal replica authentication and retained honest locks |
| EspressoVM bridge | 4 real replica processes; two 596-byte SHRINCS signatures after valid certificates | Off-chain envelope, trusted signer, simulated replica NV storage |

The bridge uses unchanged SHRINCS. The 388-byte and 436-byte profiles run in
their own isolated modules. Native Bitcoin spending, hardware rollback testing
and new cryptographic qualification remain outside this run.

## 1. Smaller stateful signatures now execute

The pinned SHRINCS source exposes `WOTS_C_CHAIN_BITS` and derives its chain
count and constant sum from that value. `parameter_probe.py` loads three isolated
modules from the exact source, changing that one declaration for two profiles.
The original checkout stays clean. Source hashes and the exact one-line diffs
are recorded in `parameter-results.json`.

Each profile uses a fresh public fixture seed and a distinct context. Tests sign
at the first and last counters of a balanced 16-slot tree. Matched experimental
verifiers accept all six signatures; altered messages and signature bytes fail.

| Chain width | Chains | Signature | Counter-0 signing blocks | Complete verification blocks |
| --- | ---: | ---: | ---: | ---: |
| 4 bits, original parameters | 32 | 596 B | 16,407 | 505 |
| 6 bits, experimental | 22 | 436 B | 44,132 | 1,422 |
| 7 bits, experimental | 19 | 388 B | 75,800 | 2,466 |

Work counts include padding for every individual SHA-256 call. The changed
profiles use ordinary reference signing with tree recomputation. Combining
those profiles with cached signing is a further implementation step. Complete
verifier work is about 2.82 times baseline for the 436-byte profile and 4.88
times baseline for the 388-byte profile. Signature reductions are approximately
26.85% and 34.90%, respectively.

These results establish functional behavior on the recorded fixtures. A
parameter-specific adversarial reduction, many-key and lifetime accounting, and
a concrete quantum target remain open. The inherited `SHRINCS_SECURITY_BITS`
constant grants no qualification to the altered modules. Their raw signatures
carry no additional profile tag. Deployment would require authenticated
parameter selection in the key/spending policy and an agreed wire format.

### Parameter changes need independent key derivation

The deliberate shared-seed control produced the same first-chain secret beneath
three different stateful roots. It emitted zero signatures. The current
`WotsCPrf` domain includes tree shape and depth; chain width is fixed in upstream
and is absent from that domain. An extension that supports several widths must
address this overlap.

The active profiles derive independent seeds under a profile-specific KDF
domain. Their first-chain secrets and public keys differ. Merely changing the
public root or assigning another ledger identifier would leave the shared-seed
overlap unresolved. Future parameter migration needs fresh key material or a
reviewed domain-separated derivation.

## 2. Cached public nodes remove repeated tree work

`cached_signer.py` stores the public FXMSS nodes, validates every parent on load,
and authenticates the selected path again before secret-dependent signing. The
cache namespace contains the complete public key, tree structure and upstream
commit. Importing a key recomputes its roots from its seed.

At capacities 16, 64 and 256, counters 0, 1 and the final counter all produce
byte-identical signatures compared with the unchanged reference. The comparison
evaluates identical deterministic vectors; each sampled leaf keeps one internal
OTS message.

| Slots | Serialized public cache | Separate cache precompute blocks | Counter-0 reference signing | Counter-0 cached signing | Signature |
| --- | ---: | ---: | ---: | ---: | ---: |
| 16 | 579 B | 16,574 | 16,958 | 1,434 | 596 B |
| 64 | 2,115 B | 66,302 | 65,952 | 708 | 628 B |
| 256 | 8,259 B | 265,214 | 264,722 | 574 | 660 B |

The cache validation on load costs 30 / 126 / 510 blocks. Cold key-import
validation, including that cache validation, costs 596,698 / 646,522 / 845,818
blocks. Ordinary key generation is recorded separately as well. The prototype
builds its cache after key generation; collecting nodes during generation could
avoid that repeated precomputation. The bridge also retains the conservative
root-validation checks in both adapters.

Across the three 256-slot samples, cached signing took 574, 748 and 594 blocks.
Grinding accounts for much of the variation. These figures measure hash work;
serialized cache size excludes Python object overhead. No end-to-end hardware
latency or worst-case signing-time claim follows from the samples.

Mutation tests cover cross-key caches, namespace changes, altered nodes and
malformed encodings. Selected-path failures produce zero message-PRF calls.
Public cache copies carry no extra signing authority. HBS-02 still reserves
the leaf before this adapter runs.

## 3. The stateless compaction connection is source-grounded

The source at [shrincs.golf
`37d62fe56ff01637edbed77731c43916ed240058`](https://github.com/patrickdugan/shrincs.golf/tree/37d62fe56ff01637edbed77731c43916ed240058)
declares a 2,758-byte stateless entry. Its contest acceptance was not rerun here.
We independently reproduced all four exact constant-sum codebook coefficients
from its layer parameters.

The golf layers use 21 or 22 chains, radices 54 or 43, and full-set cardinalities
of about 111.35 to 111.60 bits. Its node values occupy 129 bits before restricted
radices, matched sibling bits and mixed-radix packing. A `16 * chains` byte
projection therefore describes a different encoding that needs its own proof.

The golf contract states a classical single-user random-oracle bound of
`Q / 2^127`, charging honest and adversarial hash calls across at most `2^40`
signing requests. Its full construction and reduction matter. A layer's
codebook cardinality cannot independently inherit that contract bound.

`compact_frontier.py` computes coefficients of
`(1 + x + ... + x^(w-1))^L`, cross-checks them with inclusion-exclusion and
exhaustively checks small antichains. It also handles padded final digits in
the upstream 128-bit message map.

| Chain bits | Chains | Depth-4 signature | Depth-6 signature | Expected independent grinding draws | Log2 failure after 65,536 draws |
| --- | ---: | ---: | ---: | ---: | ---: |
| 4 | 32 | 596 B, executed | 628 B, original reference | 65.676 | -1,450.696 |
| 5 | 26 | 500 B, projected | 532 B, projected | 118.673 | -800.088 |
| 6 | 22 | 436 B, executed | 468 B, projected | 218.388 | -433.933 |
| 7 | 19 | 388 B, executed | 420 B, projected | 406.290 | -232.999 |
| 8 | 16 | 340 B, projected | 372 B, projected | 748.007 | -126.485 |

The probabilities assume independent uniform mapped digests. The eight-bit
profile misses a chosen per-request failure target of `2^-128` with a 16-bit
grinding counter. This is a completeness/availability calculation. Lifetime and
all-message completeness require their own bounds.

Another explicit control keeps radix 16 while reducing the chain count to 20.
Its largest fixed-sum set has about 74.30 bits of cardinality. Requiring the
omitted 48 digest bits to be zero makes expected signing search about
`2^53.70` draws. Extra grinding does not enlarge that fixed codebook. Adding
the logarithm of a search allowance to codebook size also supplies no security
reduction. The derivation and primary sources are in `compact-notes.md`.

## 4. Reservations identify the actual leaf

The independent finite model uses four replicas, quorum size three and at most
one Byzantine replica. Honest replicas retain their first vote for a slot.
The application reservation identifier hashes a fixed scheme/version domain,
the full public-key identity and the leaf counter. The signed value separately
binds the intent, signer, epoch and committee.

For two quorums to share an honest replica, the relevant bound is
`2q - n > f`. With `n=4,q=3,f=1`, the intersection contains at least two
replicas. The model enumerates every ordered quorum pair and every fault set
of size at most one.

| Control | Result |
| --- | --- |
| q=3 with retained honest locks | 0 conflicting certificate pairs across 80 cases |
| q=2 | 54 conflicting pairs across 180 cases |
| Include payload in reservation identity | Distinct messages get valid certificates for the same actual leaf |
| Include epoch in reservation identity | A new epoch can reopen the same actual leaf |
| Restore one honest lock while another replica equivocates | Conflicting q=3 certificates become possible |
| Split into two-member partitions | Both fail to certify |
| Heal the network while everyone supports one proposal | Certification succeeds |
| Honest votes split 2/1 while the Byzantine replica withholds | Both proposals remain blocked after healing |

The stalled trace identifies an ordering/recovery obligation. The small model
implements one-vote locks and has no view-change protocol. It is an independent
leaf-binding audit of the desired interface, rather than a new BFT consensus
implementation.

Its signer boundary verifies the bound request, consumes the slot before the
callback, and verifies cached output before returning it. Withdrawal burns the
slot. Clearing the signer's history lets an old certificate invoke the callback
again in the negative control. A holder of raw OTS secrets can bypass this
interface, so protected key access remains part of the threat model.

## 5. Existing EspressoVM certificates now gate real SHRINCS signing

The live experiment imports [EspressoVM
`07cb0048101ba7749f17a1217bd5df0972eab818`](https://github.com/patrickdugan/EspressoVM/tree/07cb0048101ba7749f17a1217bd5df0972eab818).
Its research branch already contains a PQ reservation service. HBS-03 reuses
that service's four loopback replica processes and public-key certificate
verifier with ML-DSA-44 authentication. This stage introduces the SHRINCS leaf
adapter and its transaction envelope.

The wallet commits a local reservation first. Its hook requests a certificate
under the canonical key/leaf ID. The guard checks the expected committee and
epoch, exact policy and payload, distinct replica votes and their signatures.
Cached SHRINCS signing begins only after those checks. The policy digest is
pinned during trusted wallet construction.

| Integration trace | Observed result |
| --- | --- |
| Three valid replica votes | Real 596-byte SHRINCS signature verifies at counter 0 |
| Retry the same request | Exact cached bytes returned with no new signing call |
| Caller substitutes owner policy | Rejected before local reservation |
| Change transaction output amounts | Existing SHRINCS signature fails on the changed envelope |
| Second device requests the same key/leaf | Rejected before signing |
| Only two replicas reachable | Signing blocked; local reservation remains consumed |
| Explicit recovery after that partition | New valid signature uses counter 2 |
| Nine altered certificates | All rejected before SHRINCS signing |
| Unsafe intent-derived reservation IDs | Two real valid certificates issued for different values of leaf 15 |

The nine certificate mutations cover committee/epoch context, reservation and
policy identifiers, payload, repeated or insufficient votes, a corrupted vote
signature and a malformed vote. Canonical hash encodings are required.

The three ML-DSA vote signatures contain **7,260 bytes** before certificate
metadata. Those are off-chain service bytes. The delivered SHRINCS signature
remains 596 bytes. This authentication arm introduces ML-DSA's lattice
assumptions; a hash-only replica-authentication arm requires a separate run.

### Admission is an observed deployment gap

The loopback replica harness trusts admission and test administration. A
controlled caller using only its reserve operation preempted unused leaf 12
under the canonical key/leaf ID. The legitimate guarded request then failed
before issuing a SHRINCS signature. The failure concerns availability under
that reserved-operation trace.

The harness also exposes test administration operations. Shared deployment
needs authenticated per-key admission and isolated administrative control.
Pinning a policy in the wallet prevents policy substitution there, while the
reservation service still needs to verify the caller's authority before
consuming that key's budget. These fixtures grant no public-service deployment
qualification.

### Bitcoin digest and policy scope

`intent_binding.py` reproduces the Native P2WPKH `SIGHASH_ALL` vector from pinned
[BIP143](https://github.com/bitcoin/bips/blob/24e96e870fffaa257b465ce1f0370c14aac588e8/bip-0143.mediawiki).
The service envelope additionally commits network and policy domains. Tests
change every relevant transaction component and exercise funding, recipient,
payment and fee constraints. The fixture policy supports one input, one
recipient and optional change. It rejects unsupported sighash flags and scripts
containing an `OP_CODESEPARATOR` opcode; a pushed `0xAB` byte remains data.

Height comes from a trusted input. Policy expiry limits signing-time issuance;
an already issued signature may remain usable afterward. This envelope is an
off-chain authorization object. Connecting it to a stock-consensus PQSB spending
script or a future native verifier requires its own end-to-end test.

## Evidence and remaining research

The cache and intent adapter received independent focused test replays. The
parameter source diffs and complete verifier counts were independently checked.
Bridge review led to canonical identity checks, malformed-vote rejection and
policy pinning before the final aggregate run. The final suite passed 56 tests
in 9.44 seconds locally, with five further receipt-generating experiments in
the same runner. Hardware and proving campaigns were outside this turn.

| Backlog item | Progress here | Next gate |
| --- | --- | --- |
| HBS-03A/B, compact stateful primitive | 436/388-byte profiles execute; exact codebook and tail calculations | Full security reduction, authenticated parameter format, fallback verification |
| HBS-03C, cached trees | Byte-identical original signatures at 16/64/256 slots | Port cache to qualified compact profiles; collect cache during key generation |
| HBS-04A/B, shared reservations | Existing PQ service connected; finite quorum and rollback controls | Authenticated admission, ordering under contention, protected signing and durable hardware state |
| HBS-04C, recovery journals | Lost/pending requests burn slots | Recover an advanced map and transfer locks safely across membership epochs |
| HBS-05A/B, intent/delegation | BIP143 vector, fixed owner policy and exact certificate binding | Authenticate owner grants and trusted chain view; enforce chosen spend policy on chain |
| HBS-06, ECC retirement | Source requirements remain explicit | Audit the full introspection construction under the selected retirement rules |
| HBS-07, batching | Existing EspressoVM source pinned | Compose per-leaf admission and freshness with a batch certificate/proof |
| HBS-08, lower bounds | Exact finite antichain counts and known-framework controls | Prove a scoped lower bound with stated computation and authentication assumptions |

EspressoVM's pinned research report continues to mark its reduced stock-consensus
wrappers' cryptographic assurance `UNVERIFIED`. The new leaf adapter leaves that
qualification unchanged. Process tests, functional signatures and integer
counts each establish their stated observations.

## Reproduce

Use Python 3.11 or newer on POSIX. Everything here uses the standard library
and the pinned Python source dependencies. Run from the repository root or the
root of the extracted bundle.

```sh
git clone https://github.com/SHRINCS/shrincs-bip.git /tmp/hbs03-shrincs
git -C /tmp/hbs03-shrincs checkout --detach 4a01ad55578d83931ffa4b29f6a8931691725a12
git clone --branch research/espressovm-09-architecture-20261209 https://github.com/patrickdugan/EspressoVM.git /tmp/hbs03-espresso
git -C /tmp/hbs03-espresso checkout --detach 07cb0048101ba7749f17a1217bd5df0972eab818
python3 research/utxo-hbs-03/run_suite.py --upstream /tmp/hbs03-shrincs --espresso /tmp/hbs03-espresso --out-dir /tmp/hbs03-replay
python3 research/utxo-hbs-03/check_replay.py /tmp/hbs03-replay
python3 research/utxo-hbs-03/bundle.py --check
```

The runner rejects failed or skipped tests. Replay comparison checks all recorded
observations, signature hashes, exact arithmetic and source hashes. Runtime
version metadata alone may differ. The archive includes HBS-02's wallet adapter,
an explicit file allowlist and SHA-256 manifest. External dependencies are
fetched at exact commits. No temporary databases or raw signatures are exported.

## Source map

- [SHRINCS reference](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/impl/shrincs.py)
- [Upstream stateful parameter explorer](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/impl/meta/stateful_params.py)
- [Golf contract](https://github.com/patrickdugan/shrincs.golf/blob/37d62fe56ff01637edbed77731c43916ed240058/RULES.md)
- [Golf layer parameters](https://github.com/patrickdugan/shrincs.golf/blob/37d62fe56ff01637edbed77731c43916ed240058/submission/ShrincsGolfCandidate/Match/SkelParams.lean)
- [EspressoVM replica implementation](https://github.com/patrickdugan/EspressoVM/blob/07cb0048101ba7749f17a1217bd5df0972eab818/src/espressovm/pq_bft_disclosure.py)
- [EspressoVM qualification report](https://github.com/patrickdugan/EspressoVM/blob/07cb0048101ba7749f17a1217bd5df0972eab818/README.md)
- [BIP143 test vector](https://github.com/bitcoin/bips/blob/24e96e870fffaa257b465ce1f0370c14aac588e8/bip-0143.mediawiki)
- [Optimal Winternitz-based one-time signatures, ePrint 2023/850](https://eprint.iacr.org/2023/850)
