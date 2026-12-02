# JB-PQB-01 research gym

The [research report](REPORT.md) contains the results, security assumptions, BIP text, companion manuscript note and local-agent handoff. The default gym uses synthetic uniform labels and exact rational arithmetic. A separate validation driver reads historical public fixture bytes.

## Reproduce the local models

Run from the repository root with Python 3.12. The finite model and tests use the standard library. The checked-in catalog can be used offline.

```sh
g=research/jb_pqb01
python3 -m unittest discover -s "$g" -v
python3 "$g/gym.py" --action 13
python3 "$g/gym.py" > /tmp/frontier.json
python3 "$g/scenarios.py" > /tmp/scenarios.json
python3 "$g/check_scenarios.py" /tmp/scenarios.json
python3 "$g/verify_traces.py" /path/to/lean-4.19.0/bin/lean > /tmp/traces.jsonl
diff -u "$g/datagoblin.jsonl" /tmp/traces.jsonl
```

For compact-model training, import `DesignEnv` from `gym.py`, load `catalog.json` and propose an integer action indexing one complete construction. Each action returns the measured model quantities, reward and terminal flag. Feasible actions earn reciprocal expected honest work. Resource or exposure failures receive zero. Constructor arguments set byte, opcode and security limits. `evaluate` accepts explicit per-stage disclosure, extra accessible table openings and domain size. Extend the action grid in `designs.py` or supply additional rows with independently sourced resource estimates. Keep the source of resource measurements with any new catalog. The Pareto file records every nondominated feasible action, including candidates that trade more bytes for a less frequent restart.

The DataGoblin JSONL contains Lean statements and proof scripts extracted from the verified file, a normalized source digest and the checker-reported axioms. Its namespace and supporting definitions are in `Binding.lean`. The frontier contains numerical simulations and assumptions in a separate format.

## Replay Bitcoin Script

Use a C++20 toolchain, Ninja, Boost headers, CMake and the usual Bitcoin Core build dependencies. Prepare local checkouts at the exact commits below. The build script adds one CMake target and links stock Core libraries. Two compilation workers are used. CI also downloads and checksum-checks the released daemon.

```sh
git -C "$PQB" rev-parse HEAD  # e99da3d2ed5d7e248bfdadb6f935ca837214572d
git -C "$CORE" rev-parse HEAD # 4d7d5f6b79d4c11c47e7a828d81296918fd11d4d
python3 "$g/designs.py" "$PQB" > /tmp/catalog.json
diff -u "$g/catalog.json" /tmp/catalog.json
bash "$g/build_replay.sh" "$CORE" /tmp/jb-pqb01-build
python3 "$g/fixture_matrix.py" "$PQB" /tmp/jb-pqb01-build/bin/jb_fixture_replay > /tmp/matrix.json
diff -u "$g/fixture_matrix.json" /tmp/matrix.json
python3 "$g/regtest.py" /path/to/bitcoind /path/to/bitcoin-cli
node --test --test-concurrency=1 "$PQB/explorer/test/mainnet-v1.test.ts"
```

Use Node 24 for the TypeScript fixture tests. The raw v1 files in `fixtures/` are the upstream explorer's mainnet lock and spend under the accompanying MIT license. The archived generations are in the pinned upstream `integrations/mara/testdata` directory. The node harness starts a fresh regtest chain with standardness enabled, no peer connections and a separate temporary datadir. Block hashes depend on mining timestamps. Acceptance outcomes and script diagnostics are the portable checks.

## Reproduce architecture and quantum controls

With Node 24 and the indicated checkouts, the architecture runner executes the two reference programs and compares their entire JSON results against the upstream fixtures. The dependency pins are in the runner and receipt.

```sh
python3 "$g/architecture_replay.py" "$SPIRAL_PR21" "$SHZ_PR44" > /tmp/architecture.json
diff -u "$g/architecture_receipt.json" /tmp/architecture.json
python3 "$g/quantum_demo.py"
```

The final command is a local statevector check using Qiskit 2.6.2. The archived hardware result also used qiskit-ibm-runtime 0.52.0. Hardware is opt-in. The `--submit LOCAL_RECEIPT` entry point uses an existing Open Plan account, verifies its balance, sets a 30-second QPU cap and submits one job. The `--collect LOCAL_RECEIPT` entry point retrieves that same job after an interruption. The local receipt includes the private job handle and balance. The public receipt retains the counts, backend, shot count, cap and charge. CI uses the recorded hardware counts and performs no hardware submission.
