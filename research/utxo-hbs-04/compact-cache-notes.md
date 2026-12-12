# Compact profiles with cached authentication trees

The HBS-04 arm composes the HBS-03 experimental chain-width modules with its
public-tree cache. It executes widths 4, 6 and 7 at balanced depths 4 and 6,
using the first and last leaf of each tree. All **12 cached signatures equal
the corresponding reference bytes** and pass their matched verifiers.

The 64-slot **468-byte and 420-byte profiles now execute**. Their values were
arithmetic projections in HBS-03. Parameter security remains unqualified.

## Measured work

Counts include padding for SHA-256 calls made inside the pinned primitive.
The counter-zero samples are:

| Chain bits | Slots | Signature | Reference signing blocks | Cached signing blocks | Complete verification blocks |
| --- | ---: | ---: | ---: | ---: | ---: |
| 4 | 16 | 596 B | 16,270 | 746 | 506 |
| 6 | 16 | 436 B | 43,835 | 1,476 | 1,423 |
| 7 | 16 | 388 B | 76,545 | 3,466 | 2,467 |
| 4 | 64 | 628 B | 65,922 | 678 | 510 |
| 6 | 64 | 468 B | 180,313 | 2,362 | 1,427 |
| 7 | 64 | 420 B | 309,919 | 2,944 | 2,471 |

The final-leaf cached measurements are 780 / 2,292 / 2,702 blocks at 16 slots
and 812 / 1,748 / 2,646 at 64 slots, in chain-width order. Grinding causes
variation between messages. These samples supply no worst-case latency bound.

| Chain bits | Slots | Key generation blocks | Separate cache construction blocks | Cold signer import blocks |
| --- | ---: | ---: | ---: | ---: |
| 4 | 16 | 596,668 | 16,574 | 596,698 |
| 6 | 16 | 625,292 | 45,198 | 625,322 |
| 7 | 16 | 658,060 | 77,966 | 658,090 |
| 4 | 64 | 646,396 | 66,302 | 646,522 |
| 6 | 64 | 760,892 | 180,798 | 761,018 |
| 7 | 64 | 891,964 | 311,870 | 892,090 |

Cold import recomputes the roots from the seed and validates the public cache.
Loading the serialized cache separately costs 30 blocks at 16 slots and 126
at 64 slots. These costs are separate measurements, so a workflow that performs
both operations incurs both checks. The cache is still constructed after
key generation in this prototype.

The public node payload occupies 496 bytes at 16 slots and 2,032 at 64 slots.
The complete profile-bound cache encodes to **661 / 2,197 bytes**, including an
82-byte outer header around the HBS-03 cache. All widths have the same public
node count and node size at a given tree depth. Python object overhead is
outside these byte counts.

The profile-bound context is longer than HBS-03's probe context. Its digest work
accounts for a one-block difference from the previous depth-4 verifier counts.
The source remains pinned to
[`4a01ad55578d83931ffa4b29f6a8931691725a12`](https://github.com/SHRINCS/shrincs-bip/tree/4a01ad55578d83931ffa4b29f6a8931691725a12).

## Profile selection and cache identity

A canonical manifest commits the exact loaded-source hash and its reference
revision. It also fixes chain width and constant sum, alongside the balanced
tree depth. The resulting digest enters a key binding containing the full
48-byte public key. A trusted provisioner supplies the expected binding digest
to the signer and verifier.

The signer accepts no caller-selected profile or context after construction.
Each request must name the provisioned binding. The signature's context includes
both the profile digest and the key-binding digest, so verification authenticates
those values together with the message. The raw stateful signature retains its
original encoding and size; distribution of the public manifest and binding
requires separate authenticated provisioning. This arm does not implement
owner-grant authentication.

Cache headers contain the same profile and key-binding digests. Checks precede
the message PRF, and the inherited selected-path check still verifies the chosen
leaf against the public root. The receipt records **30 foreign-cache rejections
with zero message-PRF calls**, **60 foreign-binding verifier rejections**, and
**24 foreign-width primitive verifier rejections**. The unit suite also covers
relabelled foreign caches and malformed headers. Changing a selected public
node fails before message-dependent signing.

## Parameter derivation control

Reusing one public fixture seed across widths reproduces the HBS-03 overlap:
the first chain secret remains equal while the three stateful roots differ.
That control produces no signatures.

Active fixture derivation includes the entire profile digest under a distinct
KDF domain. All six active seeds and first-chain secrets differ. Migration
still requires reviewed derivation. These fixture observations supply no
cryptographic reduction for a many-parameter deployment.

Each accepted reference/cache comparison evaluates the same internal OTS message
at its leaf. The first and final leaves are distinct. A caller must consume
leaves durably before using this adapter; state allocation and rollback
protection remain outside its interface.

## Reproduce this arm

From the repository root, with the clean pinned SHRINCS checkout:

```sh
UTXO_HBS_SHRINCS_UPSTREAM=/path/to/shrincs python3 -m unittest discover -s research/utxo-hbs-04 -p test_compact_cached.py -v
python3 research/utxo-hbs-04/compact_cached.py --upstream /path/to/shrincs --out /tmp/compact-cache-results.json
```

The receipt includes signature hashes and every measured count. No private
fixture seeds or raw signatures are exported. Fixture derivation is public in
the source. Stateless fallback, hardware performance and Bitcoin spending
remain outside this arm.
