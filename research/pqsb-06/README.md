# PQSB-06: pinned SegWit composition and custody gates

Status: research preflight, numerical estimates only; no Bitcoin Core, solver, or Lean runs in this tranche yet. Regtest-only; no real funds.

## Pinned inputs

- Jurassic baseline: a63ec2836182142522e5ea1b12ff392534a9e69a, research/jb-pqvm-04.
- Espresso PQSB: d021ad902931f606430276268941856df11f1415, implementation-app/docs/pins.md and security.md.
- Upstream public discussion: https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228

JB-PQVM-04 reports 77 live Core checks, a 63-bit dispute graph, a 63-bit holding output and a terminal legacy vault. Preserve all three as controls. Upstream pinned P2WSH consumes all 201 counted operations and has a one-disclosure security argument. Its mathematical bound does not establish interpreter-level or graph-level security. The existing keyless grinding symmetry theorem has its own model assumptions; do not generalize it to arbitrary Bitcoin scripts.

## Architecture

A: unchanged JB-PQVM-04 baseline.
B: replace only the standalone safe-holding output with an upstream pinned P2WSH 72/80/87/88 candidate. Keep the urgent dispute graph and fee anchor intact. Test direct output standardness and next-spend txid invariants; require fresh secret pools for each reachable output.
C: retain terminal legacy vault as a separate control, with no presigned children. Compare B with C on signing tail, relay, witness size and exposure. No claim that B solves keyless dynamic-output enforcement. No claim that stronger downstream custody upgrades the weakest upstream edge.

The complete upstream pinned script cannot simply be appended to the existing fraud branch: its 201-op budget is exhausted. A future combined script must have a separately derived bound and a measured resource budget, including operations in inactive branches and multisig accounting.

## Numerical preflight

The following are upstream log2 mean signing trials and advertised per-trial classical bounds. Hardware rates are reference values (4.05e9/s RTX 5090, 51.2e6/s M3 GPU, 42.1e6/s four x86 cores); they are NOT measured rates on the user's machines. Some rates were measured on different layouts. Under iid fixed-rate trials, p99 approximately equals ln(100) times the mean. Exclude setup, transaction assembly, node and network latency here.

| bits | log2 trials | RTX 5090 mean/p99 s | M3 GPU mean/p99 s | x86 mean/p99 s |
|---:|---:|---:|---:|---:|
|64.09|15.79|0.000014/0.000064|0.00111/0.00510|0.00135/0.00620|
|72.09|23.79|0.00358/0.0165|0.283/1.30|0.344/1.59|
|80.09|31.79|0.917/4.22|72.5/334|88.2/406|
|87.00|37.79|58.7/270|4641/21370|5645/25990|
|88.09|39.79|235/1081|18570/85500|22580/104000|
|95.00|45.79|15020/69180|1188000/5472000|1445000/6655000|

Prioritize 72 and 80 for non-urgent regtest holding outputs, with 87 and 88 as asynchronous sensitivity arms. The 64 profile is a low-cost real-length CI control. No chosen profile is declared safe for mainnet.

## Registered experiments

1. Vendor or fetch the exact upstream revision and hash all inputs. Run upstream tests/run.py, tests/pins.py, and count; reconcile README, docs and source discrepancies. Record full solver/build and verifier versions. Re-run JB-PQVM-04 controls.
2. For each profile report actual compiled bytes, counted ops, stack limits, witness item count and vsize. Verify all input types, sighash flags and transaction fields. On isolated Core 31.1 regtest with standard policy enabled, test creation, funding, spending, fee anchor package relay and reorg. Keep consensus and policy verdicts separate. No public network broadcasts.
3. Generate independent toy secret pools. Exhaustively enumerate accepted assignments in small models and compare against upstream arrangement counts. Check that every released witness meets the configured maximum arrangement count; gate on failure. Test cumulative disclosure state across replacement, abort, reorg, refund and mutually exclusive DLC branches. A second distinct opening set invalidates the one-use bound unless a new theorem covers it. Exact rebroadcast of the same transaction/witness is distinct from resigning. Never reuse a pool across alternative transactions or expose failed search candidates.
4. Fee strategy: use independently controlled standard anchor/CPFP where applicable; prohibit automatic re-signing after disclosure. Verify ancestor/descendant and package policies with Core. Include delayed confirmation and reorg scenarios. Legacy vault never has presigned descendants.
5. Formal obligations: prove disclosure-monotone accounting, pool-domain separation across reachable graph states, one-disclosure conditional bound, and weakest-edge accounting. Use Lean 4.19.0 for local baseline, upstream pinned toolchain for upstream proofs. State every random-oracle, preimage, scheduling and interpreter assumption. A symbolic graph theorem is not a machine-checked Bitcoin consensus proof.
6. Risk model: for independent classical attempts with per-query bound alpha=2^-b, fixed Q attempts give union bound min(1,Q*alpha). For ideal quantum search over a fixed random oracle with marked fraction alpha, use the small-angle amplitude-amplification bound min(1,(2Q+1)^2*alpha), subject to a separately justified quantum oracle model. This is not a proof for the full protocol. Report resource scenarios using reversible circuit depth, logical qubits, error correction, parallel processors and explicit exposure windows (10 min, 1 h, 6 h, 24 h, 7 d); do not translate query exponents directly to wall time. Combine other failure terms only with justified assumptions.
7. Hardware benchmark: RTX 5080, RTX 3050, M4, and CPU. First measure fixed-work throughput and end-to-end overhead; then at least 30 independent runs where feasible. Time-capped runs stay right-censored. Report measured tails with uncertainty; do not claim empirical p99 from 30 trials. Use geometric predictions separately. Default CI CPU-only with 6 GiB hard process-tree memory limit, 25 s per low-work arm; no expensive GPU or QPU work without allocation.
8. Export only sanitized receipts: commit hashes, settings, seeds for synthetic fixtures, counts, timing, memory, exit codes and explicit skips. Never export secret-bearing lock.json or private key material.

## Advancement gate

Advance B only if baseline reproduces, actual pinned output relay/consensus checks pass, the one-use lifecycle is enforced, the known legacy nonterminal malleability control stays rejected architecturally, and full end-to-end resource receipts support its intended deadline. All cryptographic-size or untested paths remain labeled theoretical/blocked. For Spiral keyless dynamic outputs, require an independent constructive proof of transaction/output binding with no secret signer or explicitly classify the remaining authorization assumption. No mainnet deployment recommendation.
