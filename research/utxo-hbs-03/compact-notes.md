# Exact codebook frontier and the stateless connection

The arithmetic stream evaluates constant-sum words using exact integer counts.
It reproduces the current SHRINCS parameters and four declared codebook counts
from the public golf source. The sibling `parameter_probe.py` now executes the
four-, six- and seven-bit profiles at tree depth four. Their security reductions
remain open. The ten arithmetic tests pass in about 0.05 seconds locally.

## What transfers from the stateless work

The checked golf source is
[`37d62fe56ff01637edbed77731c43916ed240058`](https://github.com/patrickdugan/shrincs.golf/tree/37d62fe56ff01637edbed77731c43916ed240058).
Its [claim](https://github.com/patrickdugan/shrincs.golf/blob/37d62fe56ff01637edbed77731c43916ed240058/submission/claim.json)
declares a 2,758-byte signature, and `Solution.lean` exports that size. The contest
acceptance run was outside this experiment. The
[contract](https://github.com/patrickdugan/shrincs.golf/blob/37d62fe56ff01637edbed77731c43916ed240058/RULES.md)
requires classical, single-user strong unforgeability in a shared random-oracle
game, with a `Q / 2^127` bound and at most `2^40` signing requests. It charges
honest and adversarial hash calls. Quantum security and concrete SHA-256 security
require additional arguments.

The [layer parameters](https://github.com/patrickdugan/shrincs.golf/blob/37d62fe56ff01637edbed77731c43916ed240058/submission/ShrincsGolfCandidate/Match/SkelParams.lean)
give the following full fixed-sum sets. Here `w` is the number of possible index
values in each chain, including zero. A chain contains `w-1` hash steps.

| Layer | Chains L | Radix w | Target sum S | log2 of the full N_HTX count |
| --- | ---: | ---: | ---: | ---: |
| 0 | 21 | 54 | 444 | 111.598941 |
| 1 | 22 | 43 | 400 | 111.378769 |
| 2 | 21 | 54 | 444 | 111.598941 |
| 3 | 22 | 43 | 399 | 111.352609 |

All four decimal `N_HTX` coefficients reproduce exactly with our independent
count. The golf signer uses a `skipOK` subset and searches alternate tree roots.
The generic uniform-word grinding probabilities in the receipt describe the
specified mathematical model, while measuring that complete signer would require
its own run. The source also uses 129-bit node values with restricted radices,
matched sibling bits and mixed-radix serialization. A proposed `16*L` byte
payload belongs to a new encoding whose proof must cover its node size.

The transferable work includes counting tables and the choice of constant-sum
words. The full security reduction also covers the surrounding construction and
its search behavior. Its 127-bit contract bound does not make each layer's
111-bit codebook an interchangeable standalone signature scheme.

## What the count proves

For words `(a_1,...,a_L)` with `0 <= a_i < w` and sum `S`, the number of words is

```
N(L,w,S) = coefficient of x^S in (1+x+...+x^(w-1))^L.
```

The program computes that coefficient by a sliding-window recurrence and checks
it using inclusion-exclusion. Small fixtures also enumerate every word and every
candidate antichain. Forward hashing moves a known chain value to a larger
index. If two coordinatewise-comparable words have the same sum, they are equal;
this is the relevant antichain property.

The largest rank occurs at the middle sum. Optimal encoding within the
Winternitz product-of-chains framework is established prior work in
[Zhang, Cui and Yu, ePrint 2023/850](https://eprint.iacr.org/2023/850).
HBS03 contributes finite, reproducible arithmetic for the selected parameters.
A lower bound covering arbitrary state services and proof systems remains open.

The current upstream profile is `L=32,w=16,S=240`. Its chain payload is 512 bytes
and its central rank has `log2(N)=121.962709`. Holding `w=16` while dropping to
20 chains gives a maximum of `74.297607` codebook bits. A larger signing search
can find acceptable words more often, but cannot enlarge that fixed set.

One explicit alternative keeps a full 128-bit digest constraint and demands that
the 48 bits omitted by a 20-chain mapping are zero. With the constant-sum rule as
well, the expected independent search takes about `2^53.702393` draws. A 16-bit
counter then has success probability at most `2^-37.702393` by a union bound.
This particular construction supplies a negative control for the idea that a
small extra signing budget can simply remove twelve current-width chains.

## Longer chains give a concrete parameter frontier

The [upstream parameter explorer](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/impl/meta/stateful_params.py)
already considers increasing chain bits. We independently count its reachable
128-bit digest words. If the chain width does not divide 128, the final digit has
padding bits; counting it as a full digit would overstate the reachable set.

| Bits per chain | Chains | Projected signature, 16 slots | Projected signature, 64 slots | Signing chain steps | Verification chain steps | Expected grinding draws |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 32 | 596 B | 628 B | 240 | 240 | 65.676 |
| 5 | 26 | 500 B | 532 B | 402 | 404 | 118.673 |
| 6 | 22 | 436 B | 468 B | 686 | 700 | 218.388 |
| 7 | 19 | 388 B | 420 B | 1,191 | 1,222 | 406.290 |
| 8 | 16 | 340 B | 372 B | 2,040 | 2,040 | 748.007 |

These projections retain 16-byte chain and Merkle nodes, the two-byte grinding
counter, and HBS02's remaining signature fields. The arithmetic stream evaluates
the full table. The sibling [parameter probe](parameter_probe.py) executes the
four-, six- and seven-bit profiles with 16 slots, using isolated copies of the
pinned source with exactly one constant changed. The other table entries retain
their status as arithmetic projections. Chain-step counts exclude PRF calls,
message hashing, public-key compression and authentication paths.

Its [receipt](parameter-results.json) records two signatures per executed profile,
at counters 0 and 15. Each signature verifies with the matching experimental
verifier. The full verification counts include each SHA-256 call's padding and
all message and authentication work:

| Bits per chain | Executed signature | Chain verification steps | Complete verifier SHA-256 calls | Complete verifier uncached compression blocks |
| --- | ---: | ---: | ---: | ---: |
| 4 | 596 B | 240 | 248 | 505 |
| 6 | 436 B | 700 | 708 | 1,422 |
| 7 | 388 B | 1,222 | 1,230 | 2,466 |

The sampled messages give identical verification work within each profile.
Signatures are rejected when the message, signature bytes or profile context
changes; the two foreign profile verifiers also reject each sample. These
fixtures establish execution behavior, with adversarial security still requiring
a reduction. The raw wire signature has no new parameter tag, so a production
spending policy would need to authenticate parameter selection.

The probe uses separate seed KDF domains and contexts for every profile. A
shared-seed control finds the same first chain secret under different widths,
alongside different stateful roots. That control produces zero signatures.
Upstream fixes one width and therefore omits it from `WotsCPrf`; the experimental
extension must separate widths when deriving keys.

The eight-bit profile exposes an availability constraint: with 65,536 independent
attempts, its failure probability is about `2^-126.485067` per request. A target
below `2^-128` per request already requires a larger attempt allowance or another
construction change. Lifetime and all-message completeness targets impose their
own stronger accounting. A cache can remove repeated tree construction, while
the chosen chain length and grinding rule still determine these costs.

## Security questions for the next primitive

`log2(N)` measures the number of encodable chain vectors. The probability of
finding a valid vector depends on its density in the digest domain. A security
reduction must also count adversarial searches and possible chain inversions.
Adding `log2` of the signer's search allowance to `log2(N)` does not by itself
establish a security level. The
[SPHINCS+C paper](https://eprint.iacr.org/2022/778) treats those obligations as part
of a complete construction and reduction.

The executed six- and seven-bit candidates now need security and failure-tail
analysis against fixed classical and quantum targets. A separate port can explore
golf's non-power-of-two chain alphabets. That port must carry its domain separation
and serialization rules, then supply a stateful security argument for the intended
number of keys and signatures.
