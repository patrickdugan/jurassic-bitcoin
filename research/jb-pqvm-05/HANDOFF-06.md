# JB-PQVM-06: next steps for stock-consensus post-quantum BitVM

Stack `research/jb-pqvm-06` on `research/jb-pqvm-05-pq-sig-model` (pinned bundle & CI verdict recorded in `research/jb-pqvm-05/ci-verdict.json`).

## Completed in JB-PQVM-05 (pure PQ signature model, zero ZK layer)
- Solved and confirmed LIVE on unmodified Bitcoin Core 31.1 (`-acceptnonstdtxn=0` + `generateblock`) at **real full published security levels** on RTX 5080 (`sm_120`, `36/36` checks in `94.6 s`):
  - Standard-relayable P2WSH **Level 80** (`2^-80.09`, `1.48 s` GPU) and **Level 87** (`2^-87.00`, `45.95 s` GPU), with full DLP-oracle and all-ECDSA-passing `OP_SIZE` isolation.
  - Miner-opt-in terminal Legacy PQSB **Level 124** (`2^-124.00` / `62`-bit Grover, `0.81 s` GPU, `9,987` B, `199` ops, + live `CE4`) and **Level 132** (`2^-132.00` / `66`-bit Grover, `25.97 s` GPU, `10,000` B, `199` ops).
- Verified live SHA-NI CPU Core 31.1 spends at **real Level 64 P2WSH, Level 92 Legacy, and Level 100 Legacy**, plus independent zero-secret `qsb2.model.run` replay of all 4 archived RTX 5080 raw transaction vectors in CI.
- Built and verified **Single-UTXO 1-of-N Partitioned Multi-Party PQSB Pools** (`201/201` ops, `1,565` B for `1-of-2`; `194/201` ops, `1,394` B for `1-of-3`) with explicit `<pool - 1> OP_MIN` consensus clamping, zero-secret-sharing cooperative signing, live `N-1` corrupt-setup + DLP attacks, empirical residual-forgery game (`mean=14,984.2` vs `16,384` expected), and sequential-hop negative control.
- Kernel-checked **10/10 Lean 4.19.0 theorems** (`PQSigModel.lean`, zero `sorryAx`, zero `Classical.choice`).

## Next work packages
1. **GPU-accelerated cooperative `1-of-2` solver at `68`-bit / `84`-bit per-party residual security:** Extend Espresso's `solver/search.cu` Mode 4 to filter candidate `(seq, lt)` hits for Party A (`D=(55,58,59,59)`) and pipe hits to Party B on GPU, benchmarking real `68`-bit residual (`136`-bit combined) single-UTXO `1-of-2` spends live on Core 31.1.
2. **Integrate `1-of-2` partitioned pools into the `JB-PQVM-04` Two-Stage Hybrid Dispute Graph:** Replace single-party `P_reserve`, `P_release`, `P_disprove` pools with `1-of-2` partitioned pools (splitting across `U_reserve` / `U_assert` budget or 2-stage ceremony) and sweep into a real Level-124/132 terminal Legacy PQSB vault.
3. **Optional ZK layer re-attachment:** When ready to resume `SHZ-CHAR-02 Stage 6` (`nb3-prove-gpu` in WSL, `7,611` checkpoints preserved on disk), connect the verified Groth16 wrapper or Circle-STARK checkpointed dispute graph on top of this proven PQ signature model.
