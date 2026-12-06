# JB-PQVM-02: post-quantum BitVM transaction binding without a soft fork

Status: research prototype, native Bitcoin Core 31.1 regtest verification (`-acceptnonstdtxn=0`), and Lean 4.19.0 formalization. No mainnet funds, no soft forks, no production security claim.
Stacked on: `research/jb-pqvm-01` (`e07b2ad9fbbddb3c99ad0d5a6ca85d628f6104f3`).
Pinned upstream Espresso PQSB: `944bc932151ea61bfd4774b6855a36a2b96b62bb`.

## Executive result

Under stock Bitcoin Core 31.1 consensus (`-acceptnonstdtxn=0`, no `OP_CAT`, no `TXCOMMIT`, no `P2MR`, no unknown-key activation) and assuming elliptic-curve discrete logarithms are computationally trivial (`DLP` oracle):

1. **Taproot (`P2TR`) is unusable for post-quantum reserve custody.** Even with an unspendable `OP_RETURN` script leaf, a DLP-capable adversary recovers `q = dlog_G(Q)` from the on-chain `OP_1 <Q>` output key and spends via BIP341 key path (verified on Core 31.1). Every stock post-quantum BitVM output must therefore use **P2WSH** (`OP_0 <SHA256(witnessScript)>`), which is quantum-safe at rest behind SHA-256 and standard-relayable up to `3,600` script bytes, `100` witness items (`<= 80` B each), and **`201` counted opcodes summed across all script branches**.
2. **Strongest achievable stock-consensus dispute architecture (Track A + Track B Shared-Gate Dual-Pool P2WSH):**
   - **Shared-Gate Dual-Pool branching** fits **two completely independent PQSB commitment pools** (`P_disprove` and `P_release`, `n = 54` commitments each, disjoint classical keys via `OP_TOALTSTACK`/`OP_FROMALTSTACK`), a **10-op dynamic 2-bit Lamport single-fraud disprove gate**, and a **`CSV(delta)` timelock** inside a **single `2,763`-byte, `201/201`-op standard-relayable P2WSH contested reserve output (`U_assert`)** by branching only on commitment pushes (`0` counted ops) and sharing the `186`-op PQSB pick/pin/gate tail (`h = 8, k = 6`, `2` arrangements).
   - Every edge (`AssertTx`, `TakeTx`, `DisproveTx`) runs at **real signature lengths `(58, 59*7)`** (`2^-63.00` classical per-trial forgery bound; exact same script layout scales to `2^-87.00` at `(55, 59*7)`).
   - **Invalid computation claims are genuinely prevented from releasing reserve funds BEFORE `CSV(delta)` matures**, and **DisproveTx cannot be front-run/redirected even by a DLP-trivial miner**, because `DisproveTx` is output-bound to the safe recovery address by its own independent PQSB pool `P_disprove`.
   - **Track A (dynamic payouts via operator fronting + delayed reimbursement)** verifies historical confirmed payments via raw block header, `txid` Merkle branch, **full BIP141 coinbase + `wtxid` witness commitment**, and a 4-step transparent SHA-256 state-transition/conservation relation.
   - **Track C (proof-conditioned release of PQSB openings without setup deletion) remains OPEN** and is formalized as an explicit obstruction.

All **129/129 native Core 31.1 (`-acceptnonstdtxn=0`) checks** and **16/16 Lean 4.19.0 theorems** (zero `sorryAx`, zero `Classical.choice`) pass locally and in GitHub Actions CI.

---

## 1. Core 31.1 (`-acceptnonstdtxn=0`) reproduction & real-length level-64 PQSB

Standardness enforcement is verified explicitly by submitting a bare non-standard scriptPubKey output probe to `testmempoolaccept`, which Core `/Satoshi:31.1.0/` rejects with `scriptpubkey`. All **34/34 checks** from `research/jb-pqvm-01/native_regtest.py` reproduce cleanly under Core 31.1 with `-acceptnonstdtxn=0` (all-59 baseline explicitly labeled `INSECURE_REDUCED_FIXTURE`). Upstream Espresso PQSB suites `tests/pins.py` (`0 failed`) and `tests/run.py` (`0 failed`) also pass against pinned commit `944bc932151ea61bfd4774b6855a36a2b96b62bb`.

### Published Level-64 PQSB real-length measurement (local Core 31.1, `-acceptnonstdtxn=0`)

| Metric | Measured Value | Limit / Notes |
|---|---|---|
| Profile | `PinLock.level(64, test=False)` | 9 positions, 79 commitments, 4 pins, limits `(58, 59*8)` |
| Classical per-trial forgery bound | `2^-64.093` (`120` arrangements left) | Idealized Grover query bound `~2^-32`; **not production PQ security** |
| Witness script size | `1,985` B | `<= 3,600` B standard P2WSH limit |
| Counted opcodes | `201 / 201` | Exact P2WSH consensus cap |
| ECDSA sigops (`4h + 1`) | `37` | 36 gate checks + 1 classical co-signature |
| Witness items (excl. script) | `50` (max item `71` B) | `<= 100` items, `<= 80` B each standard P2WSH limits |
| Witness payload / Tx weight / vsize | `3,857` B / `4,241` WU / `1,061` vB | Core `testmempoolaccept` reported `vsize = 1,061` |
| Fee / feerate | `4,000` sats (`3.77` sat/vB) | Accepted by mempool (`-acceptnonstdtxn=0`) and mined |
| CPU solve (pure Python, single core) | `29,774` tries in `0.0971` s (`306,666` tries/s) | Expected `56,580` (`2^15.79`); keygen `0.0027` s |
| Independent BIP143 verification | `10 / 10` `CODESEPARATOR` contexts exact match | Verified via `pqvm_relation.bip143_sighash` |

---

## 2. DLP-break separation & fixed-disclosure security game

In `dlp_binding_game.py`, the adversary is given an **exact DLP oracle** returning the ECDSA/Schnorr private key for every public key exposed in script or `scriptPubKey`, while withholding unopened PQSB pool commitments/openings/tags:

- **ECDSA-only control (`control_ecdsa_only_broken_by_dlp_*`)**: DLP adversary forges an unauthorized spend of `<pub> OP_CHECKSIG` in 1 try -> **Core 31.1 accepts** (relay & block).
- **Taproot key-path control (`control_taproot_keypath_broken_by_dlp_*`)**: DLP adversary recovers `q = dlog_G(Q)` from a P2TR output committing to an unspendable `OP_RETURN` leaf and spends via key path -> **Core 31.1 accepts** (relay & block).
- **Level-64 PQSB isolation (5 mutations × 2 adversary strengths = 25 checks)**:
  1. Adversary mutates `recipient`, `one_sat`, `locktime`, `sequence`, or `extra_output` and **re-signs the final ordinary ECDSA co-signature with `lock64.key`** -> Core 31.1 **rejects** every mutation (relay & block).
  2. Stronger DLP adversary **also recomputes algebraically valid `(T_i, A_i, B_i)`** for every gate from the disclosed openings `Sigma_j`, so **all 37 ECDSA checks would pass** -> Core 31.1 **still rejects** every mutation specifically at the PQSB `OP_SIZE <D_i> OP_EQUALVERIFY` gate!
- **Noncanonical sighash flag audit (`0x41`)**: Signing the final co-sig with undefined sighash byte `0x41` (`ALL` semantics, invalid under `STRICTENC`) is **rejected by standard mempool** (`Signature hash type missing or not understood`), yet **accepted at consensus (`generateblock`)**. This confirms empirically why Espresso's Lemma 1 correction `delta(D)` must sum over all **256** flag bytes rather than only the 6 canonical flags.
- **Bounded synthetic DLP fixed-disclosure game (`INSECURE_REDUCED_FIXTURE`, `n=14, h=2, k=1, D=(59,59)`, 5 rounds)**:
  - Theoretical 1-disclosure per-trial forgery probability: `alpha_1 = 2^-14.0` (expected `16,384` tries).
  - Empirical 1-disclosure DLP forgery (using ONLY disclosed openings + tag + DLP key): mean **`14,042.6` tries** (`[7442, 8561, 21833, 29417, 2960]`); forged spend **accepted by Core 31.1 mempool and mined**.
  - **One-time reuse (2 disclosures from the same pool)**: valid arrangements jump from `1` to `5–8`; empirical mean drops **`7.5x` to `1,866.8` tries** (`[350, 1316, 556, 3202, 3910]`); forged spend **accepted by Core 31.1 mempool and mined**.
- **Exact combinatorial one-time reuse loss on published PQSB profiles (`arrangements_multi` DP)**:
  - `(n=79, h=9, k=4)` (Levels 64/72/80/88): 1 spend `120` arrangements -> 2 disjoint spends **`46,849,440` arrangements** (**`18.57` bits lost** from a single reuse!).
  - `(n=88, h=8, k=6)` (Levels 87/95): 1 spend `2` arrangements -> 2 disjoint spends **`64,334` arrangements** (**`14.97` bits lost** from a single reuse!).
- **Adaptive cutoff & conditional digests**: Without `PinLock`'s `cutoff = (h-k)!`, ~4.8% of solutions leak `2x–4x` more arrangements (`{120: 1907, 240: 89, 360: 3, 480: 1}` on 2,000 samples for `(79,9,4)`; `{2: 1896, 4: 99, 6: 4, 8: 1}` for `(88,8,6)`). With `cutoff`, even an adaptively chosen message leaks at most `(h-k)!` arrangements. Shared-digest differences `d_i = 2(z_{i+1} - z_i) mod q` are bijective on `(ZMod q)^(h+1)` for fixed `z_0`; SHA-256d mod-`q` statistical distance is `2^-127.65`.
- **Split-input CE3 & joint 2-input PQSB**: Reproduces FAD05 CE3 (malicious owner holding `pool_A` spends `UTXO_A` alone while `UTXO_B` remains unspent -> Core accepts). Conversely, for a disclosed 2-input joint PQSB spend (`2,080` vB), a DLP adversary cannot strip `UTXO_B` (`hashPrevouts` changes all digests -> Core rejects). Because `hashSequences` commits all input sequences, joint 2-input honest search scales multiplicatively as `1/(theta_A * theta_B)`.

---

## 3. Shared-Gate Dual-Pool BitVM dispute graph (Track A + Track B)

### Architecture

```
FundingTx ──► U_reserve (201 ops, 1,804 B, n=64, P_reserve + 12-op Lamport (x,y))
                  │
                  │ AssertTx (witness-independent SegWit txid; carries 240-sat P2A anchor)
                  ▼
              U_assert (201 ops, 2,763 B, SHARED-GATE DUAL-POOL P2WSH)
              ├── OP_IF   : 10-op Lamport disprove ((0,0) or (1,1)) + P_disprove (n=54) + pub_dis
              │             ──► DisproveTx (immediate, 1,254 vB + 240-sat P2A CPFP) ──► safe recovery_spk
              └── OP_ELSE : CSV(delta=6) + P_release (n=54) + pub_rel
                            ──► TakeTx (delayed, 1,224 vB) ──► operator reimburse_spk
```

Every edge uses a **distinct, independent one-time PQSB pool** (`P_reserve`, `P_release`, `P_disprove`) at real signature lengths `(58, 59*7)` (`2^-63.00` per-trial bound, `2` arrangements) and disjoint classical keys (`pub_res`, `pub_rel`, `pub_dis`).

### Measured graph costs on Core 31.1 (`-acceptnonstdtxn=0`)

| Component | Script Bytes | Counted Ops | Pool `(n,h,k)` | Real Bound (`58,59*7`) | Tx vsize / Wit items | Core 31.1 Std Relay |
|---|---:|---:|---|---|---:|---|
| `U_reserve` (`AssertTx`) | `1,804` B | `201 / 201` | `(64, 8, 6)` | `2^-63.00` | `1,027` vB / `51` items | Accepted |
| `U_assert` (`TakeTx`, `OP_ELSE`) | `2,763` B | `201 / 201` | `(54, 8, 6)` | `2^-63.00` | `1,224` vB / `48` items | Accepted (after `CSV`) |
| `U_assert` (`DisproveTx`, `OP_IF`) | `2,763` B | `201 / 201` | `(54, 8, 6)` | `2^-63.00` | `1,254` vB / `51` items | Accepted (`submitpackage` + CPFP) |
| `U_reserve_timeout` (PQ recovery audit) | `2,595` B | `201 / 201` | `(50, 8, 6)` × 2 | `2^-63.00` (tries `2^21.67`) | `1,183` vB | Accepted (after `CSV`) |

### Verified adversarial & operational scenarios (`41/41` checks)

- **Track A BIP141 historical verification (`pqvm_relation.py`)**: Independently parses raw 80-byte header, coinbase tx, payment tx, `txid` Merkle branch, and **BIP141 `wtxid` witness commitment**. Flipping 1 bit in the payment witness leaves `txid` Merkle inclusion passing while **BIP141 witness commitment rejects**, proving witness-field authentication. Mutated recipient, amount, reserved value, and stale reorg anchor all reject.
- **Transparent 4-step SHA-256 relation**: Reconstructs prevout amount/script from funding bytes, checks exact conservation `sum(outputs) + fee == reserve_amount`, computes deterministic `s_0 -> s_1 -> s_2 -> s_3 -> s_4` Merkle trace and canonical versioned statement digest `M`.
- **Honest path + anti-framing**: Valid `(x, 1-x)` assertion confirms with exact witness-independent `txid`; challenger attempts to trigger `DisproveTx` (cases `0` and `1`) are rejected by Core 31.1 (relay & block); premature `TakeTx` rejected at heights `< delta`; mature `TakeTx` accepted at `delta`.
- **Adversarial invalid claim blocked BEFORE release**: Dishonest DLP-trivial operator cannot redirect `U_reserve` or `TakeTx` and cannot omit valid Lamport preimages; invalid `(0, 0)` assertion confirms -> honest challenger extracts `(pre_x, pre_y)` directly from the confirmed block (zero challenger secrets) -> **DLP-trivial miner/operator front-running `DisproveTx` (re-signing `pub_dis`) is REJECTED by Core 31.1 (relay & block)** -> `DisproveTx` + `240`-sat P2A CPFP child are accepted as a 1p1c package (`submitpackage: success`) and mined before `CSV(delta)` -> full reserve lands in `recovery_spk` and `TakeTx` is permanently excluded (`missingorspent`).
- **Fee sponsorship finding (`0`-sat vs `240`-sat P2A)**: Core 31.1's ephemeral dust policy rejects a `0`-sat P2A anchor on a non-zero-fee parent (`dust, tx with dust output must be 0-fee`); using a `240`-sat P2A anchor allows BOTH standalone standard relay AND permissionless CPFP sponsorship via `submitpackage`.
- **Censorship & reorg controls**: Rolling back `DisproveTx` and mining `delta` empty blocks allows the invalid `TakeTx` to confirm (confirming challenger availability is strictly necessary); rolling back the censored block restores `U_assert` and lets `DisproveTx` win.
- **Unspent-reserve timeout audit**: Demonstrates a `201`-op, `2,595`-B dual-pool `U_reserve_timeout` (`n = 50` per pool) so even unspent-reserve recovery requires no ECDSA bypass.

---

## 4. Extended Lean 4.19.0 verification (`GraphVerification.lean`)

Kernel-checked with `leanprover/lean4:v4.19.0` (`lean-receipt.txt`): **16/16 theorems**, **zero `sorryAx`**, **zero `Classical.choice`**, **zero `Quot.sound`** (15 theorems depend on zero axioms; 1 depends only on `propext`).

| Theorem | Property Proven | Axioms |
|---|---|---|
| `unrestrictedOwnerCannotEnforce`, `exactBinding`, `exactBindingStillPermitsBad` | Preserved JB-PQVM-01 separation between binding and policy authorization | none |
| `ecdsaOnlyBrokenUnderDLP`, `taprootKeyPathBypassUnderDLP` | Universal DLP oracle breaks ECDSA-only locks and P2TR regardless of Tapscript | none |
| `compositeSafetyReducesToPQ` | Composite `(ECDSA ∧ PQSB)` safety reduces strictly to `PQAccept` under DLP | none |
| `oneTimeReuseExpandsForgerSpace` | Reuse monotonically expands (and strictly enlarges when new pairs exist) forger space | none |
| `outpointMutualExclusion`, `prematureTakeImpossible` | Consensus UTXO exclusion and BIP68/CSV delay lower bound | none |
| `invalidClaimBlockedBeforeRelease` | Under explicit `ValidChain` + `GraphAssumptions`, invalid claim never executes `TakeTx` and routes reserve exclusively to `Dest.recovery` | none |
| `honestClaimCannotBeDisproved` | Anti-framing: under `hashSoundnessForHonest`, honest claim cannot be disproved | none |
| `challengerCensorshipCounterexample` | Negative control: dropping `challengerLiveness` allows invalid `TakeTx` after `delta` | none |
| `unboundDisproveFrontRunCounterexample` | Negative control: dropping `P_disprove` output binding allows front-running to `Dest.attacker` | `propext` |
| `singleStepConservation`, `multiStepStateContinuityAndConservation` | Inductive satoshi conservation `s_n.balance + totalPayout + totalFee = s_0.balance` and step continuity | none |
| `publicPoolCollapsesToUnrestrictedOwner` | Track C obstruction: publicly derivable PQSB pools allow arbitrary invalid spends | none |

---

## 5. Enforcement classification

| Property | Classification | Evidence |
|---|---|---|
| Contested outpoint mutual exclusion (`TakeTx` vs `DisproveTx`) | `bitcoin-consensus` | Core 31.1 + Lean `outpointMutualExclusion` |
| Relative timelock challenge window (`CSV(delta)`) | `bitcoin-consensus` | Core 31.1 + Lean `prematureTakeImpossible` |
| Operator Lamport commitment & 10-op single-fraud disprove predicate | `bitcoin-consensus` | Core 31.1 (`U_reserve`, `U_assert`) |
| `240`-sat P2A CPFP fee sponsorship package | `bitcoin-consensus` + standard relay | Core 31.1 `submitpackage` under `-acceptnonstdtxn=0` |
| Output binding & anti-front-running on `AssertTx`, `TakeTx`, `DisproveTx` | `bitvm-dispute-graph` + `setup-assumption` | Core 31.1 DLP controls + Lean `compositeSafetyReducesToPQ` (requires honest setup deletion & PQSB binding `2^-63.00`) |
| Full historical BIP141 payment proof & 4-step SHA-256 state trace | `transparent-verifier-only` + `trusted-anchor` | `pqvm_relation.py` (exceeds single P2WSH 201-op cap) |
| Timely inclusion of `DisproveTx` before `delta` blocks | `challenger-availability` | Core 31.1 censorship control + Lean `challengerCensorshipCounterexample` |
| Keyless proof-conditioned release of PQSB openings (Track C) | `OPEN` | Lean `publicPoolCollapsesToUnrestrictedOwner` |

---

## 6. Remaining mathematical & protocol obstructions

1. **201-opcode P2WSH ceiling (forced by P2TR's DLP key-path break):** Because every P2TR output exposes a curve point `Q` breakable under DLP, stock post-quantum BitVM is confined to P2WSH's `201`-op cap across all branches. Our Shared-Gate Dual-Pool layout leaves `10–26` ops for an on-chain disprove gate—sufficient for a single BitVM gate, but ~3 orders of magnitude below a full SHA-256 / Circle-STARK step verifier. Closing this gap without a soft fork (such as BIP360 P2MR) requires a multi-UTXO interactive bisection graph of `<= 201`-op P2WSH stages.
2. **Setup deletion trust (Track B):** Presigned PQSB graphs require the setup entity (or at least 1 of N participants in a sequential multi-hop PQSB setup) to delete unopened pool scalars after presigning. Unlike MuSig2, PQSB pools do not linearly aggregate inside a single 201-op lock; 1-of-N security without MPC requires sequential chained PQSB hops.
3. **Track C (proof-conditioned opening release) remains OPEN:** Deriving openings publicly collapses directly into `unrestrictedOwnerCannotEnforce`; conditioning release on a valid transparent proof without setup secrets requires post-quantum witness encryption (impractical) or consensus transaction introspection (`OP_CAT` + `TXCOMMIT` + `P2MR`).
4. **Fixed presigned destinations & fee spikes:** Presigned `TakeTx` fixes `hashOutputs`; supporting arbitrary user recipients requires Track A operator fronting + delayed reimbursement, and fee spikes require P2A CPFP sponsorship (`240`-sat non-dust or `0`-sat ephemeral with `0`-fee parent) plus challenger inclusion within `delta` blocks.
5. **Security parameter gap vs signing cost:** Real-length `(58, 59*7)` yields `2^-63.00` classical (`~2^-31.5` idealized Grover) per trial in ~1–12 s in pure Python. Reaching `2^-87.00` classical (`~2^-43.5` idealized Grover) at `(55, 59*7)` in our `n=54` dual-pool layout requires `~2^44.5` signing trials (~hours on GPU or multi-core SHA-NI/AVX-512 cluster).

---

## 7. Reproduction

```bash
# 1. Offline unit tests (BIP141 witness commitment + transparent relation)
python research/jb-pqvm-02/pqvm_relation.py

# 2. Lean 4.19.0 kernel verification
lean research/jb-pqvm-02/GraphVerification.lean

# 3. Full native Core 31.1 (-acceptnonstdtxn=0) suite (129 checks, ~40s on CPU)
# Clone EspressoSystems/PQSB at 944bc932151ea61bfd4774b6855a36a2b96b62bb
BITCOIN_BIN=/path/to/bitcoin-31.1/bin \
  python research/jb-pqvm-02/run_all.py \
    /path/to/PQSB/pqai-btc-everything/implementation-app \
    /tmp/jb-pqvm-02-native.json
```

CI workflow: `.github/workflows/jb-pqvm-02.yml` (SHA-256-pinned Bitcoin Core 31.1 `b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e`, pinned Espresso PQSB `944bc932151ea61bfd4774b6855a36a2b96b62bb`, Lean 4.19.0).
