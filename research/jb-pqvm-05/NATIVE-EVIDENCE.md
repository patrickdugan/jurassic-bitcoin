# Native evidence handoff

The optional observer on JB-PQVM-04's existing isolated hybrid fixture captures public block bytes, expected output pins, conservation/anchor metadata, and active-chain UTXO observations without changing the transaction or signer logic. It runs stock Bitcoin Core 31.1 with networking disabled and standard-relay policy enforced (`-connect=0 -networkactive=0 -acceptnonstdtxn=0`).

It records four active-chain checkpoints:

1. `safe_holding`: confirmed Stage 1 recovery output (`285,000` sats, plus the `240`-sat P2A anchor at `vout 1` in the same raw block).
2. `terminal_holding`: confirmed reduced-difficulty Stage 2 terminal output (`250,000` sats, profile `reduced_cpu_fixture`).
3. `terminal_spent`: terminal output spent (unresolved in the two-output classifier; `TerminalSpent` in the stateful UTXORef coordinator).
4. `reorg_to_reserve`: chain reorganization invalidating the recovery/sweep blocks and restoring the original `300,000`-sat reserve output (`reserve_present=1`, accompanied by its raw funding block).

## Additive conservation and reserve pins (`jb-pqvm04-native-capture-v1`)

In addition to the original `safe_*`, `terminal_*`, `recovery_debit=15000`, and `sweep_fee=35000` pins, `pins.tsv` records the exact Stage 0/Stage 1 conservation breakdown while remaining backward-compatible with older readers:

- `reserve_txid`, `reserve_vout=0`, `reserve_sats=300000`, `reserve_script_sha256`, `reserve_block` (`495` B raw block archived in `receipts/native-capture/`).
- `assert_txid`, `assert_vout=0`, `assert_sats=295000`, `assert_script_sha256`, `assert_fee_sats=5000`.
- `anchor_vout=1`, `anchor_sats=240`, `anchor_script_sha256` (BIP-431 P2A `51024e73`).
- `disprove_fee_sats=9760` (`5,000 + 9,760 + 240 = 15,000 = recovery_debit`).

`reorg_to_reserve.tsv` additionally records `reserve_present=1`, `reserve_hash`, `reserve_height`, `reserve_sats`, and `reserve_script_sha256` so downstream UTXORef reconciliation can independently verify the restored reserve UTXO against its raw consensus block.

## Replay & archived bundle

An archived public regtest capture bundle (`41/41` source checks, 3 raw blocks, 4 checkpoint TSVs, `pins.tsv`, `receipt.json`, and `SHA256SUMS`) is committed under `research/jb-pqvm-05/receipts/native-capture/`.

Fresh capture command (output directory must not already exist):

```sh
BITCOIN_BIN=/path/to/bitcoin-31.1/bin python3 research/jb-pqvm-05/capture_hybrid.py /path/to/implementation-app /tmp/new-capture-directory
```

## Trust and scope boundaries

- This is a local trusted-node fixture on isolated regtest synthetic coins, not a portable proof of active-chain membership or unspentness.
- The consumer independently recomputes block hashes, Merkle roots, BIP-141 witness commitments, transaction outputs, anchor commitments, sweep lineage, and conservation fees.
- The live CPU fixture uses reduced difficulty `D=(59,59,59,59)` (`profile=reduced_cpu_fixture`); it verifies stock Bitcoin Core consensus and custody state-machine semantics only and is **not** a full-strength cryptographic signing demonstration.
- No wallet keys or setup secrets are exported. Production custody remains disabled (`production_ready=false`).
