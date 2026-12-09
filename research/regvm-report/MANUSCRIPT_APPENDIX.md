# Manuscript Appendix: RegVM Formal Verification, Trust Boundary & Reproducibility Ledger

This appendix compiles the strongest machine-checked and differentially executed results of the RegVM suite (`REGVM-01` through `REGVM-10`), explicitly separating **demonstrated properties**, **conditional cryptographic claims**, and **open boundaries**.

---

## A.1 Complete Lean 4.19.0 Formal Verification Ledger (63 Declarations, 0 `sorryAx`)

All 10 files compile independently under `Lean (version 4.19.0)` with zero `sorryAx`, zero custom axioms, and only standard Lean foundations (`propext`, `Quot.sound`, `Classical.choice` where classical decidability/clamping is invoked).

| Tranche | Lean File | Declarations | Zero-Axiom | Key Proven Theorems |
|---|---|---:|---:|---|
| REGVM-01 | `research/regvm-01/Binding.lean` | 10 | 6 | `output_change_yields_hash_collision`, `accepted_settlement`, `multiple_inputs_rejected`, `same_opening_cannot_select_distinct_commitments` |
| REGVM-02 | `research/regvm-02/GeneralizedCovenant.lean` | 7 | 3 | `full_field_binding`, `multi_input_conservation`, `distinct_input_indices_prevent_alias`, `merkle_change_yields_collision`, `rollover_preserves_invariants`, `emitted_covenant_sound` |
| REGVM-03 | `research/regvm-03/SigAgility.lean` | 7 | 2 | `hybrid_and_survives_ecc_break`, `hybrid_and_survives_pq_break`, `sunset_remains_pq_safe_at_all_heights`, `wots_reuse_enables_dominated_forgery`, `wots_vector_reuse_forgery` |
| REGVM-04 | `research/regvm-04/VerifierFrontier.lean` | 7 | 3 | `mul_mod_hint_sound`, `mul_mod_hint_complete`, `sumcheck_round_binds_boolean_sum`, `sumcheck_chain_trans`, `single_input_block_infeasibility`, `hybrid_verifier_soundness` |
| REGVM-05 | `research/regvm-05/KeylessBitVM.lean` | 5 | 1 | `sighash_access_refutes_output_blind`, `step_conserves_collateral`, `honest_claim_cannot_be_disproved`, `native_mul_fraud_proof_sound`, `four_hop_dispute_exact_conservation` |
| REGVM-06 | `research/regvm-06/PQDLC.lean` | 6 | 2 | `dlc_collateral_conserved_and_bounded`, `dlc_rejects_outside_policy_recipient`, `clamped_payoff_exact_conservation`, `quorum_2of3_forces_equivocation`, `general_quorum_intersection`, `honest_oracle_cannot_be_slashed` |
| REGVM-07 | `research/regvm-07/PQChannel.lean` | 7 | 2 | `channel_update_conserves_capacity`, `stale_state_cannot_overwrite`, `watchtower_single_latest_supersedes_all_stale`, `no_self_delegation`, `delegation_scan_implies_earlier_source`, `delegation_strictly_reduces_witness` |
| REGVM-08 | `research/regvm-08/AssetSolvency.lean` | 4 | 1 | `atomic_spot_exchange_conserves_both_assets`, `ceiling_maker_price_unique`, `batch_rollover_preserves_supply_and_solvency`, `solvent_snapshot_immune_to_fraud_slash` |
| REGVM-09 | `research/regvm-09/ThreatModel.lean` | 5 | 2 | `crqc_breaks_vanilla_not_regscript`, `compound_quad_failure_separates_regscript`, `sha256_break_breaks_regscript_sha256`, `delegation_accelerates_migration`, `slh_migration_1M_blocks_bound` |
| REGVM-10 | `research/regvm-10/SoftForkFrontier.lean` | 5 | 0 | `t1_vs_t2_keyless_covenant_separation`, `t3_vs_t4_delegation_separation`, `t4_vs_t5_native_zk_separation`, `t5_subsumes_all_capabilities`, `regscript_block_work_ceiling` |
| **TOTAL** | **10 Standalone Lean Files** | **63** | **22** | **0 `sorryAx`, 0 custom axioms** |

---

## A.2 Explicit Trusted Computing Base (TCB) & Epistemic Boundaries

| Boundary Layer | Status | Exact Scope & Remaining Formal Obligation |
|---|---|---|
| **Lean 4.19.0 Kernel & Algebraic Models** | `DEMONSTRATED` | Machine-checked conservation, binding reductions, quorum intersection, backward delegation scan, block work ceiling, and covenant IR soundness (`63` theorems). |
| **Native C11 `libregister.so` <-> Python Reference VM** | `DEMONSTRATED` | Exact counter-for-counter differential agreement across `170+` executed fixtures across `REGVM-01..09`, pinned to `JeremyRubin/regscript@ed47cbc3`. |
| **Compiler / Bytecode-to-C Refinement** | `OPEN_BOUNDARY` | `GeneralizedCovenant.lean::emitted_covenant_sound` bridges a typed covenant IR to digest binding; full machine-checked refinement from `.regasm` bytes through `assembly.mjs` and C11 `verify.c` to application theorems remains open (complementing upstream `interpreter/proofs/`). |
| **Cryptographic Primitives (SHA-256, FIPS 205)** | `CONDITIONAL` | Never assumed globally injective in Lean; positive binding theorems take explicit pair-specific `Separates` premises, and tampering reductions emit concrete SHA-256 collisions. Concrete QROM security bounds remain external cryptographic assumptions. |
| **Experimental PQ Signatures (WCT, SHRINCS Stateless)** | `SPECULATIVE` | Replayed executably in C11+Python, but explicitly quarantined as `EXPERIMENTAL_OPEN_BOUND` pending formal EUF-CMA/QROM proofs. |
| **Bitcoin Consensus Integration & Activation** | `SPECULATIVE` | No Bitcoin Core consensus PR, block-admission test, or mainnet execution of BIP 360 / RegScript / Delegation is claimed. All host contexts use `strict_host.py` canonical stripped transaction parsing + trusted synthetic UTXOs. |

---

## A.3 Strongest Supported Quantitative Results (Summary Table)

1. **Keyless Covenant Obstruction Resolution (`REGVM-01/02/05`):** Exposing the BIP-341 digest via `SIGHASH DEFAULT` refutes `JB-KLVM-02`'s `OutputBlind` hypothesis and `JB-PQVM-04`'s `digestUniform` symmetry without setup keys, delivering `219 vB` two-outcome settlement, `371 vB` recursive P2MR state-leaf rollover, `354 vB` happy-path Keyless BitVM, and `896 vB` full 4-hop native-`MUL` permissionless dispute (`12.1×` / `5.0×` smaller than EspressoVM).
2. **Native SHA-256 vs. Poseidon2 ZK Verification Cliff (`REGVM-04`):** Inside RegScript, native `PATH` SHA-256 Merkle folding costs `3.12` work/level while software KoalaBear Poseidon2-16 costs `~12,245` work/perm (`3,924.7×` worse). Consequently, Poseidon2-based Spartan-WHIR (`~14.7M` work) is provably infeasible in a single Bitcoin block, whereas SHA-256-based M31 Sumcheck (`504 vB`), WHIR (`1,761 vB`), Ligerito (`2,498 vB`), and FRI (`3,013 vB`) execute natively in a single standard transaction with zero annex padding and zero BitVM3 garbled circuits.
3. **Zero-CET PQ-DLCs & On-Chain PQ Oracle Slashing (`REGVM-06`):** Replaces `1,910,500` pre-signed CETs (`124.2 MB`) per 100 SatsHedgeZero contracts with `0` CETs (`329 vB` direct arithmetic / `462 vB` 2-of-3 threshold / `135.3 vB` batched), adds trustless `ABS_HEIGHT` refunds (`237 vB`), and enforces permissionless on-chain PQ oracle equivocation slashing (`286 vB`) without elliptic curves.
4. **Scoped Cross-Input Delegation for Mass PQ Scaling & Emergency Migration (`REGVM-07/09`):** Verified at `N = 1..1,024` inputs via `delegation.py`: cuts 1,024-input stateless SLH-DSA-128s transactions from `8.59M WU` (`>2.1×` block limit) down to `214,404 WU` (`53,601 vB` = `52.34 vB/in`, **40.05× reduction**), and cuts 1,000,000-UTXO emergency quantum migration from `2,117` blocks (`~14.7 days`) to `53` blocks (`~8.8 hours`).
5. **Differential Asset Solvency (`REGVM-08`):** `12/12` exact transition equivalence between `TradeLayer-Rust` (`33/33` live Rust tests) and native RegScript atomic DEX (`292 vB`) + recursive state-root rollover (`305 vB`).
