# HBS-17: widened direct-rank parameter screen and synthetic fixtures

Parent: [HBS-11–16](https://github.com/patrickdugan/jurassic-bitcoin/tree/f04a8bde2bf886599fbad035eb750c650d2a8ad9/research/hbs-11-16), draft PR #20. Its four hosted jobs passed at the pinned parent. This is the first CPU-only slice of HBS-17–24. No production security qualification.

## Findings

The exact joint-capacity theorem gives the largest codebook for a fixed count of independent chains and joint work budgets. We search symmetric, balanced caps at widths 20 and 24–32 bytes, 16–48 chains, and at most 6,000 verification links. The label width equals the node width in bits. Each row uses the smallest total chain work that covers every label. A stateful-only numerical screen evaluates the HBS-12 strict modular classical ROM and squared-amplitude QROM expressions at U=2^32, Q_tot=2^40, at most 1,024 signatures per user. Public seed is 24 bytes for the 20-byte baseline, 32 bytes otherwise. The original reduction assumptions are retained for this arithmetic comparison. They are not established for the new fixture encoding.

Of 330 grid points, 227 meet the work and capacity limits. 139 clear the conditional 96-bit modular QROM threshold. Independent suffix-table DP reproduces all 454 exact boundary coefficients. The smallest depth-10 signature among those 139 is 1,002 bytes (27-byte nodes, 26 chains). The 26-byte/32-chain point gives fewer verification links, with only 0.19 bits of model margin over 96. These are scoped grid results, not global signature optima.

| Node bytes / chains | 16 slots B | 64 slots B | 1,024 slots B | Verify links | HBS12 model strict modular QROM bits |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20 / 20 | 502 | 542 | 623 | 3,638 | 70.4797 |
| 27 / 26 | 839 | 893 | 1,002 | 5,452 | 98.2749 |
| 26 / 32 | 964 | 1,016 | 1,121 | 1,737 | 96.1906 |
| 32 / 32 | 1,186 | 1,250 | 1,379 | 5,111 | 118.6625 |
| 32 / 40 | 1,442 | 1,506 | 1,635 | 1,948 | 120.3352 |

The full 227-row grid can be regenerated; its canonical JSON SHA-256 is in `receipt.json`. The screen compares the exact HBS12 formula rather than assigning security from label cardinality. Displayed bits use Decimal arithmetic and rounding. Eligibility uses the unrounded amplitude expression at q=2^96 and at q=1. No directed rounding proof or new cryptographic reduction is claimed. In particular, the 16/64-slot experiments cannot realize the 1,024-signature per-key exposure regime. Depth-10 wire sizes are projections.

## Functional fixture

`direct_fixture.py` executes a new stateful-only experimental format with a full-domain lexicographic rank map and SHA-256, explicit length framing, manifest-bound domains and per-leaf secret derivation. It stores public authentication nodes and keeps a cooperating fixture's consumed set in memory. This is not a patch to the upstream SHRINCS wire format. The public seed and root constitute the fixture public key; profile metadata is provisioned separately. A signature consists of depth, randomizer, leaf index, chain points and authentication path. There is no transmitted grinding counter. Full-domain coverage follows from the exact coefficient; tests check the rank map, not all possible digest labels.

Six independently derived public fixture keys at depth 4 or 6 signed every leaf once. All 192 signatures verified, 2,112 negative checks (malformed or changed verification inputs and local duplicate sign requests) passed, and 1,554 small rank/unrank round trips matched exhaustive enumeration. Both intermediate profiles execute at 16 and 64 slots, along with the 502-byte and 1,186-byte depth-4 baselines. No raw signature or secret material is exported. All fixture keys are public by construction. The in-memory guard supplies no durable, cloned-device or rollback assurance. No constant-time, production API, HBS12 security refinement, stateless fallback or consensus verifier is implemented.

## HBS-22 accounting correction

HBS15's 511.09 B/spend projection for 256 wallets and 64-leaf grants used the 402-byte depth-4 signature. At the minimum depth 6 the original profile is 434 B, giving 543.09 B/spend with all prior assumptions held fixed; at fleet depth 10 it is 499 B, giving 608.09 B/spend. Repricing the widened 27B/26 and 26B/32 profiles at depth 10 yields 1,111.09 and 1,230.09 B/spend. These are byte substitutions in a conditional projection, not measurements of a multi-wallet circuit or a new workload. The actual proof and authentication costs may change. Comparisons to stateless recovery must also align security and capacity assumptions.

## Replay

Python 3.11+ standard library, with assertions enabled:

```sh
python -B checks.py
python -B frontier.py > full-frontier.json
```

The first command checks exact receipt equality. In the complete repository, use `python -B checks.py --parent ../hbs-11-16/security/security_bounds.py` for differential parity with the pinned parent's evaluator across the grid. Local CPU tests passed and replayed byte-for-byte. The direct git transport from the hosted workspace could not resolve github.com, so publication uses the GitHub connection. The hosted job will verify its own checkout, source manifest, bundle and parent model; consult the actual CI status.

## Remaining work

HBS17 next needs parameterized implementation in the actual SHRINCS-compatible construction, proof refinement of the domains, implementation audit, many-key tests and a co-specified or independently qualified fallback. The intermediate node widths are candidates, not deployment recommendations. HBS18–21 need a real GPU prover integration, SPARK comparison, genuine recursive verification and composed commitment-security analysis. HBS22 needs an actual independent-wallet batch relation; this accounting arm only corrects the size inputs. HBS23 requires explicitly authorized disposable hardware and non-exportable custody. HBS24 needs an enforceable settlement construction; reduced EspressoVM wrappers remain UNVERIFIED. No GPU, CUDA toolchain, Lean or Rust toolchain was available in this hosted runtime. No public chain or third-party wallets were used.
