# Native evidence handoff

The optional observer on JB-PQVM-04's existing isolated hybrid fixture captures public block bytes, expected output pins, and active-chain UTXO observations without changing the transaction or signer logic. It records four snapshots: confirmed safe holding, confirmed reduced-difficulty terminal holding, terminal spent (unresolved in the two-output classifier), and reorg to the reserve (also unresolved). It checks the active tip before and after every observation. This is a local trusted-node fixture, not a portable proof of active-chain membership or unspentness.

The consumer independently recomputes the block and transaction commitments, sweep lineage, and fees. The fixture manifest is pinned by the generating test; application authorization, true PQ security, and deployment remain outside this experiment. It exports no wallet or setup secrets. Only use private regtest synthetic coins.

```sh
BITCOIN_BIN=/path/to/bitcoin-31.1/bin python research/jb-pqvm-05/capture_hybrid.py /path/to/implementation-app /tmp/new-capture-directory
```

The output directory must not exist. SHA256SUMS covers the emitted files. The terminal profile stays reduced_cpu_fixture. The downstream SatsHedgeZero workflow consumes the exact source revision and retains the receipts as CI artifacts.
