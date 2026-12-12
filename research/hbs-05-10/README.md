# HBS-05–10 · Authenticated statefulness

[Paper draft](PAPER.md) · [Portable bundle](bundle/hbs-05-10.zip) · [Pins](pins.json) · [Linux replay](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/48941397879) · [HBS-04 baseline](https://github.com/patrickdugan/jurassic-bitcoin/tree/97beed31f38a92c7f6fb008bbc2aa6503c33113c/research/utxo-hbs-04)

**Research only.** Synthetic fixtures and disposable isolated regtest. The signature variants have no deployment qualification. The EspressoVM reduced wrappers remain **UNVERIFIED**.

The practical shortlist is a 404-byte threshold profile for moderate verifier cost, a 338-byte direct profile for predictable availability, and 16- or 64-leaf grants for further workload testing. The 293-byte result is real, with a smaller reachable codebook and higher verification work. The joint bound rules out saving even one 16-byte chain while preserving both reference work ceilings and codebook size in the independent-chain model.

## Evidence and qualification

| Class | Result | Boundary |
|---|---|---|
| Executed | [10,240 verified signatures](results/samples.json) on 40 distinct 256-leaf keys, [12 wider or enumerative fixtures](results/variants.json), [64 direct-rank signatures](joint/direct.json) | Public deterministic seeds. Scale fixtures allocate sequentially outside the live quorum |
| Executed | [11 live cases](results/live.json) using IPC processes, EspressoVM votes, authenticated burns, SQLite locks and a serialized signer | Nine N=4 combinations plus 4-bit/16-slot controls at N=7 and 10. Simulated NV. One shared signer assumed |
| Executed | [Core 31.1 boundaries](results/core.json), [19 wrapper controls](results/wrapper.json), [two settlement observations](results/core-timing.json) | Standard regtest policy, network disabled. No native PQ opcode on stock Core |
| Finite model | [Certified journal transfer and 1,080,000 fault events](results/recovery.json), [10,000 wallets](results/leases.json) | Trusted order at a freeze barrier. Simulated crashes, latency and device demand |
| Exact arithmetic | [Pareto set and grinding](results/frontier.json), [joint work frontier](joint/joint.json) | Code capacity, not bits of security. Separate work ceilings |
| Machine checked | [10 Lean 4.19 lemmas](Bounds.lean) and [axiom inventory](results/axioms.txt) | Local finite and resource inequalities. Complete theorem argument in [§2](PAPER.md) |
| Executed and imported | [Authenticated batches](results/batches.json), [historical WHIR measurements](results/historical.json) | New measurements cover exact replay and certificates. WHIR proves a different relation |
| Open | Adaptive strong unforgeability, many-key and QROM bounds, an enforced non-clonable signer, live ordered reconfiguration, HBS-specific proof circuit and enforceable settlement | No production, quantum or ECC-retirement certification |

## Signature and work frontier

Lengths exclude public keys, grants, votes and profile data. Each WOTS+C link is a logical chain step. Block counts instrument uncached SHA-256 compression inside the primitive, including padding. Rank arithmetic is extra.

| Encoding | 16 slots B | 64 slots B | Sign links | Verify links | Mean digest trials | Verify blocks at 16 |
|---|---:|---:|---:|---:|---:|---:|
| 4-bit | 596 | 628 | 240 | 240 | 65.68 | 506 |
| 6-bit | 436 | 468 | 686 | 700 | 218.39 | 1,423 |
| 7-bit | 388 | 420 | 1,191 | 1,222 | 406.29 | 2,467 |
| 8-bit | 341 | 373 | 2,040 | 2,040 | 748.01 | 4,102 |
| 9-bit | 325 | 357 | 3,769 | 3,896 | 1,446.53 | 7,814 |
| 10-bit | 293 | 325 | 6,648 | 6,651 | 2,702.96 | 13,323 |
| 20 × radix 92 | 404 | 436 | 985 | 835 | 65.66 | 1,693 |
| 16 × radix 302 | 340 | 372 | 2,515 | 2,301 | 65.63 | 4,624 |
| 16 mixed, direct | 338 | 370 projected | 3,152 | 3,200 | 1 | 6,422 |

The first three depth-four block figures come from HBS-04. All other depth-four entries executed here. The direct map uses 16 balanced caps totaling 6,352, with no transmitted counter. Its one trial is an unconditional map. At 256 slots the live 4/6/7-bit sizes were 660/500/452 bytes. At that capacity the 48-byte public key and 8,341-byte public cache are constant.

| Width | Keygen blocks | Public precompute | Cold import | Mean cached sign | Verify |
|---|---:|---:|---:|---:|---:|
| 4 | 845,308 | 265,214 | 845,818 | 705.62 | 514 |
| 6 | 1,303,292 | 723,198 | 1,303,802 | 1,875.29 | 1,431 |
| 7 | 1,827,580 | 1,247,486 | 1,828,090 | 3,244.99 | 2,475 |

Cold import recomputes roots and validates a supplied cache. Total worker seconds across 40 keys were 535.21 keygen, 293.07 precompute, 564.26 import, 272.13 sign and 141.76 verify. [Timing data](results/timing.json) include instrumentation and contention. The sampled digest experiment used 16 synthetic prefixes and 65,536 counters each. It accepted 1,435 labels for 8-bit and 15,947 for radix 92. The [exact sweep](results/frontier.json) covers widths 4–12, uniform and mixed products, counter budgets, modulo multiplicities and a two-objective frontier conditional on baseline acceptance. No extreme tail is inferred from samples.

## Service and recovery

Each of four replica processes authenticates grants and device requests and reserves distinct vote and owner-burn records in the same EspressoVM store. The lock identity excludes epoch, committee, transaction and policy. The signer checks certificates against local scope before entering its journal. One actual invocation implies at most one internal OTS message here. Duplicate release reads the stored bytes. After a strict fence even cached release is denied, while the already released signature still verifies. Pending work blocks strict cancellation. Relaxed retirement consumes the uncertain leaf and advances. It makes no claim about retracting an external effect.

The 7-bit, 256-leaf case also assembled delayed votes after burn, reopened the signer after interrupted output, restarted replicas, then restored one replica snapshot. A first run performed this restore too early and correctly lost that replica for later tests. The final test performs it last and requires the stale replica to remain unavailable. The N=7/Q=5 and N=10/Q=7 cases use the same service. [Certified handover](recovery.py) is a separate journal experiment with old and new signatures. The three simulated fault configurations certified 3,955, 2,015 and 1,038 of 10,000 short conflicting schedules respectively, with no double certificates. Unresolved schedules remain counted. No throughput inference follows from these artificial event probabilities.

## Lease and batch economics

The synthetic model assumes 75 ms per coordination, 7 ms local signing, 250 ms fallback and an extra 1.5 ms for the hybrid local guard. Per grant traffic assumes three ML-DSA votes, two authorizations, 256 metadata bytes and 32 bytes per range or individual reservation. All service and journal figures below are model projections. Unused live slots and permanently stranded slots are counted separately. The fixed 1,024-leaf cache projects to 32,917 bytes, requiring 2,470,912 endpoint links before tree and stateless setup. The measured 256-slot import above is the concrete comparator.

| Mode | Requests per completion | Coordination B | Mean ms | Lost leaves | Fallback | Signature B |
|---|---:|---:|---:|---:|---:|---:|
| Per signature | .959 | 11,880 | 88.89 | 0 | 4.10% | 701.89 |
| 4 | .271 | 3,359 | 30.15 | 7,785 | 1.16% | 546.19 |
| 16 | .095 | 1,177 | 15.11 | 43,769 | .40% | 506.41 |
| 64 | .064 | 793 | 12.43 | 230,818 | .26% | 498.60 |
| 256 | .056 | 698 | 41.25 | 1,003,885 | 12.36% | 1,138.98 |
| 1,024 | .041 | 508 | 131.10 | 2,427,422 | 49.80% | 3,120.61 |
| Adaptive | .228 | 2,829 | 26.47 | 48,568 | .96% | 536.03 |
| Queued batch | .143 | 1,796 | 27.67 | 0 | 4.10% | 701.89 |
| Hybrid 16 | .095 | 1,177 | 16.60 | 43,769 | .40% | 506.41 |

The 64-leaf strategy completed 9,326 compact authorizations offline and used a compact signature on 4,817 of 5,001 observed post-replacement returns. The 1,024-leaf strategy managed only 204 such returns. The separate [device experiment](results/restricted.json) used leaf-specific chain starts and an altered per-leaf randomizer key. Retaining a master seed bypasses this isolation.

[Batch accounting](results/batches.json) includes one owner grant and one device signature for a whole ordered vector, three replica signatures, metadata, framed data and individual paths. Public replica and owner keys are provisioned. Among ten sizes from 1 to 8,192, ML-DSA-44 minimizes at 397.18 B per item at 256. SLH-DSA-SHA2-128f votes minimize at 460.55 B at 1,024. Both retain ML-DSA owner/device authentication. At 8,192, [local timing](results/batch-timing.json) gives 3.47 s transition, 2.45 s independent reconstruction and paths, 5,955,350 peak traced Python bytes in that phase. The vote timing includes key setup on first use and a rejection control. VRAM was not used.

For comparison only, [EspressoVM's 8,192-trade WHIR evidence](https://github.com/patrickdugan/EspressoVM/blob/07cb0048101ba7749f17a1217bd5df0972eab818/receipts/recursive_whir_batch_v6.json) reports 2,244 root bytes, 2,562,972 tree bytes, 0.039 s proving plus tree verification, 0.12 ms native root verification, 260.45 MiB peak RSS, 85,296,441 nonfree gates and 7.77 s outer garble/evaluation. No HBS relation circuit, VRAM measurement or in-circuit recursive verifier is implied.

## Bitcoin migration

| Arm | Weight or size | Cost and recovery | Enforcement |
|---|---|---|---|
| A · ordinary P2WPKH | 437 WU, 110 vB | 5.14 ms wallet RPC, 3.61 ms mempool RPC, standard backup | Stock ECC authority |
| B · EspressoVM/PQSB | 3,573–3,578 B reduced scripts, historical monolithic graph 4,287 vB honest and 4,507 vB dispute | 19 isolated controls at test length T=59, 11 block accepts. Historical 52.6–68.2× solve penalty. CSV and watcher availability matter | Stock P2WSH test wrappers, constrained ECC predicates, UNVERIFIED |
| C · compact service | 437 WU stock spend plus 388 B external | 57.73 ms host sign and verify, 23.16 ms wallet RPC, 29.67 ms mempool RPC | Host gate only in this isolated spend. Separate quorum tests. Independent ECC authority remains |
| D · experimental native | Imported 826 WU, 324 B signature | 2.929/1.642 ms Python sign/verify | [Experimental engine](https://github.com/patrickdugan/EspressoVM/blob/07cb0048101ba7749f17a1217bd5df0972eab818/receipts/experimental_pq_consensus_audit.json), consensus and wallet changes required |
| E · hybrid | Imported 8,358 WU SLH recovery | 3,568.46/10.521 ms Python sign/verify, independent stateless emergency key | Requires a valid fallback branch. Separate from modeled 5,777 B SHRINCS fallback |

The two wallet timings are single observations, not incremental latency estimates. B's graph numbers come from the [architecture comparator](https://github.com/patrickdugan/EspressoVM/blob/07cb0048101ba7749f17a1217bd5df0972eab818/receipts/architecture_comparison.json). Script size, graph vbytes, external authorization bytes and transaction weight are not interchangeable. See [the paper](PAPER.md) for ECC retirement and safety obligations.

## Reproduction

Use Python 3.12 with the standard library. Place clean LF checkouts named `shrincs` and `espresso` beside the repository or extracted bundle root. Alternatively set absolute `HBS_REF` and `HBS_EV`. Use [the exact commits](pins.json). From the parent of that root, the following commands prepare dependencies.

```sh
git clone -c core.autocrlf=false https://github.com/SHRINCS/shrincs-bip.git shrincs
git -C shrincs switch --detach 4a01ad55578d83931ffa4b29f6a8931691725a12
git clone -c core.autocrlf=false https://github.com/patrickdugan/EspressoVM.git espresso
git -C espresso switch --detach 07cb0048101ba7749f17a1217bd5df0972eab818
```

Run these inside `research/hbs-05-10`. The default replay uses temporary directories. Set WORKERS=2 on a busy machine. Do not disable assertions.

```sh
python -B -m unittest -v
python -B replay.py
python -B joint/study.py
python -B joint/direct.py
lean +leanprover/lean4:v4.19.0 Bounds.lean
python -B bundle/make.py
```

The last command compares the repository archive. In an extracted archive use `sha256sum -c SHA256SUMS` from its root instead, or rebuild with `--write`. The archive contains the exact earlier Python modules needed by these gyms. The full HBS-04 regression uses POSIX fcntl and runs separately from the repository via [the Linux job](../../.github/workflows/hbs-05-10.yml). Optional native replay requires the pinned Core 31.1 binary directory in BITCOIN_BIN and a clean LF checkout of EspressoSystems/PQSB at the pinned commit in HBS_PQSB. Run `python -B settlement.py` with OUT set to a fresh directory. It verifies hashes before starting disposable nodes. Timing files and native wallet sizes can vary. No private fixture or wallet files are included.

The 55-test historical suite ran on Linux after local WSL failed to start. The first full replay also caught standalone import ordering after formatting. The corrected [three-job run](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/48941397879) checks the main receipts and 15 focused tests. The direct encoder, Lean and isolated Core trials were checked locally. The pinned EspressoVM suite passed all 25 tests and the SHRINCS unit suite passed all 18. Keep PYTHONDONTWRITEBYTECODE=1 when testing checkouts and use PYTHONPATH=src for EspressoVM.

**Resource record.** Ryzen AI 9 365, 10 cores/20 threads, 49,406,836 KiB usable RAM, 2,745,536 KiB initially free, about 79.76 GB free on C. The RTX 5080 Laptop GPU reported 16,303 MiB total, 16,003 MiB free, 0% use and 52.22 °C initially. A later 43.09 °C snapshot reported no hardware or software thermal slowdown. No power limits changed, no GPU trials scheduled or censored, no continuous CPU throttle telemetry. A 256-leaf calibration took about 19 s. The full sampler used three workers, parameter and fault jobs two, and IPC up to ten listeners. Windows enumerated TPM 2.0 and Pluton devices, with no authorized hardware counter or HSM operations. Journal rollback resistance is software-only.
