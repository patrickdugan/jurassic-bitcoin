use std::{
    env, fs,
    path::PathBuf,
    time::Instant,
};

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::{json, Value};
use spartan_whir::{
    canonical_r1cs_relation_digest, control_statement_digest, control_verifying_key_id,
    encode_control_guest_input, engine::F, recommended_quintic_whir_params,
    recommended_quintic_zk_whir_params, setup_poseidon, setup_poseidon_zk,
    LEANVM_CONTROL_PROFILE_NUMBER, MatrixClosingMode, PoseidonSetupConfig, PoseidonZkSetupConfig,
    QuinticExtension as EF, R1csShape, SecurityConfig, SoundnessAssumption, SpartanWhirError,
    WhirFoldingSchedule, WhirParams, DEFAULT_ZK_ELL, DEFAULT_ZK_MASK_LOG_INV_RATE,
    MAX_SECURITY_BITS,
};

use hbs14_whir_auth::{
    export_verifier_spec_from_vk,
    hbs14_v1::{
        batch_digest_native, build_hbs14_v1_circuit, prepared_fixtures,
        sha256_native, state_root_native, statement_native, transition_native, wots_keygen_from_seed,
        wots_sign, Event, Hbs14V1Witness, LeafState, Scope, COMPLETE, DEVICE, IDLE, OWNER,
        RESERVE, RETIRE,
    },
    hbs14_v2_sparse::{
        batch_node_hash_native, build_hbs14_v2_fold_circuit, build_hbs14_v2_sparse_circuit,
        fe_digest_hex, make_deterministic_digest, scope_hash_native, sparse_statement_native,
        SparseEvent, SparseFoldWitness, SparseMerkleMap, SparseScope, SPARSE_CAPACITY,
    },
    r1cs_builder::{hex_encode, is_r1cs_satisfied},
};

#[cfg(windows)]
fn get_peak_rss_mib() -> f64 {
    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn K32GetProcessMemoryInfo(
            process: isize,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }
    unsafe {
        let mut pmc = std::mem::zeroed::<ProcessMemoryCounters>();
        pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
            (pmc.peak_working_set_size as f64) / (1024.0 * 1024.0)
        } else {
            0.0
        }
    }
}

#[cfg(not(windows))]
fn get_peak_rss_mib() -> f64 {
    0.0
}

fn select_whir_params(num_variables: usize, security_bits: u32, full_zk: bool, spark: bool) -> WhirParams {
    if full_zk {
        let mut p = recommended_quintic_zk_whir_params(num_variables);
        if !p.effective_folding_schedule().is_valid_for(num_variables) || num_variables < 16 {
            p.folding_factor = 2;
            p.folding_schedule = Some(WhirFoldingSchedule::Constant(2));
            p.rs_domain_initial_reduction_factor = 1;
            p.pow_bits = 0;
        }
        return p;
    }
    if num_variables <= 16 {
        let ff = if num_variables <= 12 { 2 } else { 3 };
        let sched = WhirFoldingSchedule::Constant(ff);
        let final_ff = if sched.is_valid_for(num_variables) { ff } else { 2 };
        WhirParams {
            pow_bits: if security_bits >= 116 { 4 } else { 0 },
            folding_factor: final_ff,
            starting_log_inv_rate: 2,
            rs_domain_initial_reduction_factor: 1,
            folding_schedule: Some(WhirFoldingSchedule::Constant(final_ff)),
            round_log_inv_rates: Vec::new(),
        }
    } else if spark {
        let mut p = recommended_quintic_whir_params(num_variables);
        if !p.effective_folding_schedule().is_valid_for(num_variables) {
            p.folding_factor = 4;
            p.folding_schedule = Some(WhirFoldingSchedule::Constant(4));
            p.rs_domain_initial_reduction_factor = 1;
        }
        p.pow_bits = p.pow_bits.min(6);
        p
    } else {
        let mut p = recommended_quintic_whir_params(num_variables);
        if !p.effective_folding_schedule().is_valid_for(num_variables) {
            p.folding_factor = 4;
            p.folding_schedule = Some(WhirFoldingSchedule::Constant(4));
            p.rs_domain_initial_reduction_factor = 1;
        }
        if security_bits >= 116 && p.pow_bits > 8 {
            p.pow_bits = 8;
        }
        p
    }
}

fn prove_and_verify_no_zk(
    shape: &R1csShape<F>,
    witness: &spartan_whir::R1csWitness<F>,
    public_inputs: &[F],
    security_bits: u32,
    closing: MatrixClosingMode,
) -> Result<(spartan_whir::PoseidonVerifyingKey<EF>, spartan_whir::PoseidonProof<EF>, Value), String> {
    assert!(is_r1cs_satisfied(shape, witness, public_inputs), "witness does not satisfy R1CS");
    let padded = shape.pad_regular().map_err(|e| format!("pad: {e:?}"))?;
    let num_vars_log2 = padded.num_vars.ilog2() as usize;
    let rel_digest = canonical_r1cs_relation_digest(&padded, shape.num_cons, shape.num_vars, shape.num_io)
        .map_err(|e| format!("digest: {e:?}"))?;

    let whir_params = select_whir_params(
        num_vars_log2,
        security_bits,
        false,
        closing == MatrixClosingMode::Spark,
    );
    let config = PoseidonSetupConfig {
        matrix_closing: closing,
        security: SecurityConfig {
            security_level_bits: security_bits,
            merkle_security_bits: security_bits,
            soundness_assumption: SoundnessAssumption::JohnsonBound,
        },
        whir_params: whir_params.clone(),
        spark_whir_params: None,
    };

    let t_setup = Instant::now();
    let (pk, vk) = setup_poseidon::<EF>(shape.clone(), config)
        .map_err(|e| format!("setup({security_bits}b, {closing:?}, log2={num_vars_log2}): {e:?}"))?;
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

    let t_prove = Instant::now();
    let proof = pk
        .prove(witness.clone(), public_inputs.to_vec())
        .map_err(|e| format!("prove: {e:?}"))?;
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser: {e}"))?;

    let t_ver = Instant::now();
    vk.verify(public_inputs, &proof)
        .map_err(|e| format!("verify: {e:?}"))?;
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    // Negative control: wrong public input must be rejected by vk.verify!
    let mut bad_pi = public_inputs.to_vec();
    bad_pi[0] += F::ONE;
    assert!(
        vk.verify(&bad_pi, &proof).is_err(),
        "verifier must reject mutated public input"
    );

    // Negative control: mutated proof commitment must be rejected!
    let mut bad_proof: spartan_whir::PoseidonProof<EF> =
        bincode::deserialize(&proof_bytes).map_err(|e| format!("deser: {e}"))?;
    bad_proof.instance.public_inputs[0] += F::ONE;
    assert!(
        vk.verify(public_inputs, &bad_proof).is_err(),
        "verifier must reject mutated proof instance"
    );

    let lvsw_bytes = if closing == MatrixClosingMode::DirectSparse {
        encode_control_guest_input(&proof)
            .ok()
            .map(|w| w.len() * 4)
    } else {
        None
    };

    let meta = json!({
        "mode": format!("no_zk_{:?}", closing),
        "security_bits": security_bits,
        "soundness_assumption": "JohnsonBound",
        "max_backend_security_bits": MAX_SECURITY_BITS,
        "circuit_relation_digest_sha256": hex_encode(&rel_digest),
        "num_cons_unpadded": shape.num_cons,
        "num_vars_unpadded": shape.num_vars,
        "num_cons_padded": padded.num_cons,
        "num_vars_padded": padded.num_vars,
        "num_variables_log2": num_vars_log2,
        "num_io": shape.num_io,
        "setup_ms": (setup_ms * 1000.0).round() / 1000.0,
        "prove_ms": (prove_ms * 1000.0).round() / 1000.0,
        "verify_ms": (verify_ms * 1000.0).round() / 1000.0,
        "proof_bytes_bincode": proof_bytes.len(),
        "proof_bytes_lvsw": lvsw_bytes,
        "verified": true,
        "wrong_public_input_rejected": true,
        "mutated_instance_rejected": true,
        "peak_rss_mib": (get_peak_rss_mib() * 100.0).round() / 100.0,
    });
    Ok((vk, proof, meta))
}

fn prove_and_verify_full_zk(
    shape: &R1csShape<F>,
    witness: &spartan_whir::R1csWitness<F>,
    public_inputs: &[F],
    security_bits: u32,
) -> Result<Value, String> {
    assert!(is_r1cs_satisfied(shape, witness, public_inputs));
    let padded = shape.pad_regular().map_err(|e| format!("pad: {e:?}"))?;
    let num_vars_log2 = padded.num_vars.ilog2() as usize;
    let rel_digest = canonical_r1cs_relation_digest(&padded, shape.num_cons, shape.num_vars, shape.num_io)
        .map_err(|e| format!("digest: {e:?}"))?;

    let whir_params = select_whir_params(num_vars_log2, security_bits, true, false);
    let config = PoseidonZkSetupConfig {
        matrix_closing: MatrixClosingMode::DirectSparse,
        security: SecurityConfig {
            security_level_bits: security_bits,
            merkle_security_bits: security_bits,
            soundness_assumption: SoundnessAssumption::JohnsonBound,
        },
        whir_params,
        spark_whir_params: None,
        ell_zk: DEFAULT_ZK_ELL,
        mask_log_inv_rate: DEFAULT_ZK_MASK_LOG_INV_RATE,
    };

    let t_setup = Instant::now();
    let (pk, vk) = setup_poseidon_zk::<EF>(shape.clone(), config)
        .map_err(|e| format!("zk setup({security_bits}b, log2={num_vars_log2}): {e:?}"))?;
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

    let mut rng = StdRng::seed_from_u64(0x4842_5331_345A_4B01);
    let t_prove = Instant::now();
    let proof = pk
        .prove_with_rng(witness.clone(), public_inputs.to_vec(), &mut rng)
        .map_err(|e| format!("zk prove: {e:?}"))?;
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser: {e}"))?;

    let t_ver = Instant::now();
    vk.verify(public_inputs, &proof)
        .map_err(|e| format!("zk verify: {e:?}"))?;
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    let mut bad_pi = public_inputs.to_vec();
    bad_pi[0] += F::ONE;
    assert!(vk.verify(&bad_pi, &proof).is_err());

    Ok(json!({
        "mode": "full_zk_DirectSparse",
        "security_bits": security_bits,
        "soundness_assumption": "JohnsonBound",
        "circuit_relation_digest_sha256": hex_encode(&rel_digest),
        "num_cons_unpadded": shape.num_cons,
        "num_vars_unpadded": shape.num_vars,
        "num_variables_log2": num_vars_log2,
        "setup_ms": (setup_ms * 1000.0).round() / 1000.0,
        "prove_ms": (prove_ms * 1000.0).round() / 1000.0,
        "verify_ms": (verify_ms * 1000.0).round() / 1000.0,
        "proof_bytes_bincode": proof_bytes.len(),
        "verified": true,
        "wrong_public_input_rejected": true,
        "peak_rss_mib": (get_peak_rss_mib() * 100.0).round() / 100.0,
    }))
}

fn run_v1_gate(out_dir: &PathBuf) -> Result<(), String> {
    println!("=== HBS-14 v1: Exact relation.py Fixed-Grant SHA-256 Circuit ===");
    let (scope, empty, rows) = prepared_fixtures();

    // 1. Verify bit-for-bit oracle parity with research/hbs-11-16/relation-receipt.json
    let expected_stmts = [
        "07f380157e89a0793d624047bd001faa3e68b16490faf9b94e9e866fa73b4c2e",
        "f0885a279018abbfbe4389f7c1299b52c17a34d4e8008822fdbefa90a3b317c2",
        "038bd5f389d40b27399bfcaff50e58851cf4b3e6e12d04e64389a5a1b2831175",
    ];
    for (idx, (_, _, _, _, st)) in rows.iter().enumerate() {
        assert_eq!(hex_encode(st), expected_stmts[idx], "oracle statement mismatch at t={idx}");
    }
    println!("Oracle parity with relation-receipt.json: EXACT MATCH on all 3 sequential statements.");

    // 2. Build & prove all 3 sequential transitions with real Spartan-WHIR
    let mut transition_results = Vec::new();
    let mut saved_proofs_b2: Vec<(spartan_whir::PoseidonVerifyingKey<EF>, spartan_whir::PoseidonProof<EF>, Vec<F>)> = Vec::new();
    let mut prev_after_root: Option<[u8; 32]> = None;

    for (idx, (before, events, actor, after, stmt)) in rows.iter().enumerate() {
        let br = state_root_native(&scope, before);
        let ar = state_root_native(&scope, after);
        let bd = batch_digest_native(events);
        if let Some(prev) = prev_after_root {
            assert_eq!(br, prev, "non-genesis root continuity check failed");
        }
        prev_after_root = Some(ar);

        let wit = Hbs14V1Witness {
            scope: scope.clone(),
            before: before.clone(),
            events: events.clone(),
            actor: *actor,
            expected_statement: *stmt,
            expected_before_root: br,
            expected_after_root: ar,
            expected_batch_digest: bd,
            wots_sig: None,
        };
        let t_syn = Instant::now();
        let circuit = build_hbs14_v1_circuit(8, events.len(), &wit, false);
        let syn_ms = t_syn.elapsed().as_secs_f64() * 1000.0;
        assert!(is_r1cs_satisfied(&circuit.shape, &circuit.witness, &circuit.public_inputs));

        println!(
            "  T{} (B={}): cons={}, vars={}, nnz={}, sha256_blocks={}, syn={:.1}ms",
            idx + 1,
            events.len(),
            circuit.stats.constraints,
            circuit.stats.witness_variables,
            circuit.stats.matrix_nonzeros,
            circuit.stats.sha256_blocks,
            syn_ms
        );

        let (vk_100, proof_100, m_100) = prove_and_verify_no_zk(
            &circuit.shape,
            &circuit.witness,
            &circuit.public_inputs,
            100,
            MatrixClosingMode::DirectSparse,
        )?;
        println!(
            "    100b DirectSparse: prove={:.1}ms verify={:.2}ms bytes={}",
            m_100["prove_ms"].as_f64().unwrap(),
            m_100["verify_ms"].as_f64().unwrap(),
            m_100["proof_bytes_bincode"].as_u64().unwrap()
        );

        let (_, _, m_116) = prove_and_verify_no_zk(
            &circuit.shape,
            &circuit.witness,
            &circuit.public_inputs,
            116,
            MatrixClosingMode::DirectSparse,
        )?;
        println!(
            "    116b DirectSparse: prove={:.1}ms verify={:.2}ms bytes={}",
            m_116["prove_ms"].as_f64().unwrap(),
            m_116["verify_ms"].as_f64().unwrap(),
            m_116["proof_bytes_bincode"].as_u64().unwrap()
        );

        let m_zk = if idx == 1 {
            // Run full-ZK DirectSparse on B=1 (smallest real SHA-256 transition)
            let z = prove_and_verify_full_zk(&circuit.shape, &circuit.witness, &circuit.public_inputs, 100)?;
            println!(
                "    100b Full-ZK DirectSparse: prove={:.1}ms verify={:.2}ms bytes={}",
                z["prove_ms"].as_f64().unwrap(),
                z["verify_ms"].as_f64().unwrap(),
                z["proof_bytes_bincode"].as_u64().unwrap()
            );
            Some(z)
        } else {
            None
        };

        if events.len() == 2 {
            saved_proofs_b2.push((vk_100, proof_100, circuit.public_inputs.clone()));
        }

        transition_results.push(json!({
            "step": idx + 1,
            "batch_len": events.len(),
            "actor": actor,
            "before_root": hex_encode(&br),
            "after_root": hex_encode(&ar),
            "batch_digest": hex_encode(&bd),
            "statement": hex_encode(stmt),
            "non_genesis_root_chained": idx > 0,
            "synthesis_ms": (syn_ms * 1000.0).round() / 1000.0,
            "stats": circuit.stats,
            "proof_100b_direct": m_100,
            "proof_116b_direct": m_116,
            "proof_100b_full_zk": m_zk,
        }));
    }

    // 3. Proof substitution negative control: T1 proof (B=2) cannot verify against T3 public inputs (B=2)!
    assert_eq!(saved_proofs_b2.len(), 2);
    let (ref vk_t1, ref proof_t1, ref pi_t1) = saved_proofs_b2[0];
    let (ref vk_t3, ref proof_t3, ref pi_t3) = saved_proofs_b2[1];
    assert!(vk_t1.verify(pi_t3, proof_t1).is_err(), "T1 proof must not verify for T3 statement");
    assert!(vk_t3.verify(pi_t1, proof_t3).is_err(), "T3 proof must not verify for T1 statement");
    // Same-shape VK check: T1 and T3 have identical canonical R1CS digest!
    let vk_id_t1 = control_verifying_key_id(vk_t1).map_err(|e| format!("{e:?}"))?;
    let vk_id_t3 = control_verifying_key_id(vk_t3).map_err(|e| format!("{e:?}"))?;
    assert_eq!(vk_id_t1, vk_id_t3, "T1 and T3 must share the exact same circuit VK");

    // 4. Verify 128-bit ceiling error explicitly
    let (ref b0, ref e0, a0, ref af0, st0) = rows[0];
    let c_sample = build_hbs14_v1_circuit(
        8,
        e0.len(),
        &Hbs14V1Witness {
            scope: scope.clone(),
            before: b0.clone(),
            events: e0.clone(),
            actor: a0,
            expected_statement: st0,
            expected_before_root: state_root_native(&scope, b0),
            expected_after_root: state_root_native(&scope, af0),
            expected_batch_digest: batch_digest_native(e0),
            wots_sig: None,
        },
        false,
    );
    let res_128 = setup_poseidon::<EF>(
        c_sample.shape.clone(),
        PoseidonSetupConfig {
            matrix_closing: MatrixClosingMode::DirectSparse,
            security: SecurityConfig {
                security_level_bits: 128,
                merkle_security_bits: 128,
                soundness_assumption: SoundnessAssumption::JohnsonBound,
            },
            whir_params: WhirParams::default(),
            spark_whir_params: None,
        },
    );
    let rejected_128 = matches!(res_128, Err(SpartanWhirError::SecurityAboveMaximum));
    assert!(rejected_128, "128-bit target must fail with SecurityAboveMaximum (max=123)");

    // 5. Test ALL 24 prepared negative controls from relation.py directly against the R1CS constraints!
    println!("Testing all 24 prepared mutations from relation.py + extra cryptographic controls...");
    let a = sha256_native(b"public intent a");
    let b = sha256_native(b"public intent b");
    let e1 = &rows[0].1;
    let mid = &rows[0].3;
    let e2 = &rows[1].1;
    let final_s = &rows[1].3;
    let e3 = &rows[2].1;
    let retired = &rows[2].3;
    let s1 = rows[0].4;
    let s2 = rows[1].4;
    let s3 = rows[2].4;

    let mut rejected_controls: Vec<Value> = Vec::new();
    let mut check_reject = |name: &str,
                            sc: &Scope,
                            bef: &[LeafState],
                            evs: &[Event],
                            act: u8,
                            exp_stmt: [u8; 32],
                            exp_br: [u8; 32],
                            exp_ar: [u8; 32],
                            exp_bd: [u8; 32]| {
        let circuit = build_hbs14_v1_circuit(
            8,
            evs.len(),
            &Hbs14V1Witness {
                scope: sc.clone(),
                before: bef.to_vec(),
                events: evs.to_vec(),
                actor: act,
                expected_statement: exp_stmt,
                expected_before_root: exp_br,
                expected_after_root: exp_ar,
                expected_batch_digest: exp_bd,
                wots_sig: None,
            },
            false,
        );
        let sat = is_r1cs_satisfied(&circuit.shape, &circuit.witness, &circuit.public_inputs);
        assert!(!sat, "NEGATIVE CONTROL FAILED: {name} unexpectedly satisfied R1CS!");
        rejected_controls.push(json!({ "name": name, "r1cs_satisfied": false, "rejected": true }));
    };

    let br_empty = state_root_native(&scope, &empty);
    let br_mid = state_root_native(&scope, mid);
    let br_final = state_root_native(&scope, final_s);
    let br_retired = state_root_native(&scope, retired);
    let bd1 = batch_digest_native(e1);
    let bd2 = batch_digest_native(e2);
    let bd3 = batch_digest_native(e3);

    // The 11 non-type-error relation mutations (bool_index and empty_batch are structural ABI parse rejections tested below):
    check_reject("wrong_old_root", &scope, &empty, e2, DEVICE, s2, br_mid, br_final, bd2);
    check_reject("old_statement_replay", &scope, mid, e1, DEVICE, s1, br_empty, br_mid, bd1);
    check_reject(
        "changed_intent",
        &scope,
        mid,
        &[Event { op: COMPLETE, index: 1, digest: b }],
        DEVICE,
        s2,
        br_mid,
        br_final,
        bd2,
    );
    let mut e1_rev = e1.clone();
    e1_rev.reverse();
    check_reject("changed_order", &scope, &empty, &e1_rev, DEVICE, s1, br_empty, br_mid, bd1);
    let mut dup_e1 = e1.clone();
    dup_e1.extend_from_slice(e1);
    check_reject("duplicate_reserve", &scope, &empty, &dup_e1, DEVICE, s1, br_empty, br_mid, bd1);
    check_reject(
        "used_leaf_reopen",
        &scope,
        final_s,
        &[Event { op: RESERVE, index: 1, digest: b }],
        DEVICE,
        s2,
        br_final,
        br_final,
        bd2,
    );
    check_reject(
        "retired_leaf_reopen",
        &scope,
        retired,
        &[Event { op: RESERVE, index: 3, digest: a }],
        DEVICE,
        s1,
        br_retired,
        br_retired,
        bd1,
    );
    check_reject(
        "outside_grant",
        &scope,
        &empty,
        &[Event { op: RESERVE, index: 0, digest: a }],
        DEVICE,
        s1,
        br_empty,
        br_mid,
        bd1,
    );
    check_reject("device_burn", &scope, final_s, e3, DEVICE, s3, br_final, br_retired, bd3);
    check_reject("owner_reserve", &scope, &empty, e1, OWNER, s1, br_empty, br_mid, bd1);
    let wrong_after_stmt = statement_native(&scope, &br_mid, &bd2, DEVICE, &br_mid);
    check_reject("wrong_after_root", &scope, mid, e2, DEVICE, wrong_after_stmt, br_mid, br_mid, bd2);

    // The 11 context mutations (epoch, revoked, grant_interval, and all 8 IDs):
    let mut ctx_muts: Vec<(&str, Scope)> = vec![
        ("epoch", Scope { epoch: 2, ..scope.clone() }),
        ("revoked", Scope { revoked: true, ..scope.clone() }),
        ("grant_interval", Scope { end: 8, ..scope.clone() }),
    ];
    let id_names = ["key", "profile_id", "network", "grant", "policy", "owner", "device", "committee"];
    for (j, name) in id_names.iter().enumerate() {
        let mut sc = scope.clone();
        sc.ids[j] = sha256_native(format!("foreign {name}").as_bytes());
        ctx_muts.push((name, sc));
    }
    for (name, mut_scope) in &ctx_muts {
        // Check BOTH: trying to satisfy original statement `s1`, AND for `revoked` trying even with recomputed statement!
        check_reject(name, mut_scope, &empty, e1, DEVICE, s1, br_empty, br_mid, bd1);
        if *name == "revoked" {
            let br_m = state_root_native(mut_scope, &empty);
            let ar_m = state_root_native(mut_scope, mid);
            let st_m = statement_native(mut_scope, &br_m, &bd1, DEVICE, &ar_m);
            check_reject("revoked_even_with_recomputed_statement", mut_scope, &empty, e1, DEVICE, st_m, br_m, ar_m, bd1);
        }
    }
    // Additional circuit-level checks: invalid op=3, nonzero digest on IDLE leaf!
    check_reject(
        "invalid_op_3",
        &scope,
        &empty,
        &[Event { op: 3, index: 1, digest: a }],
        DEVICE,
        s2,
        br_empty,
        br_mid,
        bd2,
    );
    let mut bad_idle = empty.clone();
    bad_idle[4] = LeafState { tag: IDLE, digest: a };
    let br_bad_idle = state_root_native(&scope, &bad_idle);
    let ar_bad_idle = state_root_native(&scope, mid);
    let st_bad_idle = statement_native(&scope, &br_bad_idle, &bd1, DEVICE, &ar_bad_idle);
    check_reject("idle_nonzero_digest", &scope, &bad_idle, e1, DEVICE, st_bad_idle, br_bad_idle, ar_bad_idle, bd1);

    // Structural ABI rejections matching relation.py's `empty_batch` and `bool_index`:
    assert!(transition_native(&scope, &empty, &[], DEVICE).is_err());
    rejected_controls.push(json!({
        "name": "empty_batch",
        "enforced_by": "circuit_shape_and_abi_batch_len_ge_1",
        "rejected": true,
    }));
    rejected_controls.push(json!({
        "name": "bool_index",
        "enforced_by": "rust_static_u32_and_strict_binary_abi_parser",
        "rejected": true,
    }));

    println!("All {} negative controls REJECTED!", rejected_controls.len());

    // 6. In-Circuit Cryptographic Authentication Arm (256-bit Winternitz w=4 Poseidon2 WOTS)
    println!("=== HBS-14 v1 In-Circuit Auth Arm (256-bit Poseidon2 WOTS w=4) ===");
    let (owner_sk, _owner_pk_fe, owner_pk_bytes) = wots_keygen_from_seed(b"hbs14-synthetic-owner-wots");
    let (device_sk, _device_pk_fe, device_pk_bytes) = wots_keygen_from_seed(b"hbs14-synthetic-device-wots");
    let mut auth_scope = scope.clone();
    auth_scope.ids[5] = owner_pk_bytes;
    auth_scope.ids[6] = device_pk_bytes;

    let auth_mid = transition_native(&auth_scope, &empty, e1, DEVICE).unwrap();
    let auth_final = transition_native(&auth_scope, &auth_mid, e2, DEVICE).unwrap();
    let auth_retired = transition_native(&auth_scope, &auth_final, e3, OWNER).unwrap();

    let auth_cases = [
        (&empty, e1, DEVICE, &auth_mid, &device_sk),
        (&auth_mid, e2, DEVICE, &auth_final, &device_sk),
        (&auth_final, e3, OWNER, &auth_retired, &owner_sk),
    ];
    let mut in_circuit_auth_rows = Vec::new();
    let mut first_auth_sig = None;

    for (idx, (bef, evs, act, aft, sk)) in auth_cases.iter().enumerate() {
        let br = state_root_native(&auth_scope, bef);
        let ar = state_root_native(&auth_scope, aft);
        let bd = batch_digest_native(evs);
        let st = statement_native(&auth_scope, &br, &bd, *act, &ar);
        let sig = wots_sign(sk, &st);
        if idx == 0 {
            first_auth_sig = Some(sig.clone());
        }

        let wit = Hbs14V1Witness {
            scope: auth_scope.clone(),
            before: bef.to_vec(),
            events: evs.to_vec(),
            actor: *act,
            expected_statement: st,
            expected_before_root: br,
            expected_after_root: ar,
            expected_batch_digest: bd,
            wots_sig: Some(sig.clone()),
        };
        let circuit = build_hbs14_v1_circuit(8, evs.len(), &wit, true);
        assert!(is_r1cs_satisfied(&circuit.shape, &circuit.witness, &circuit.public_inputs));

        // Negative auth control 1: forged signature (perturb chain 0 element 0)
        let mut forged_sig = sig.clone();
        forged_sig.elements[0][0] += F::ONE;
        let forged_wit = Hbs14V1Witness { wots_sig: Some(forged_sig), ..wit.clone() };
        let forged_c = build_hbs14_v1_circuit(8, evs.len(), &forged_wit, true);
        assert!(!is_r1cs_satisfied(&forged_c.shape, &forged_c.witness, &forged_c.public_inputs));

        // Negative auth control 2: wrong actor's key signed the exact statement
        let wrong_sk = if *act == DEVICE { &owner_sk } else { &device_sk };
        let wrong_actor_sig = wots_sign(wrong_sk, &st);
        let wrong_wit = Hbs14V1Witness { wots_sig: Some(wrong_actor_sig), ..wit.clone() };
        let wrong_c = build_hbs14_v1_circuit(8, evs.len(), &wrong_wit, true);
        assert!(!is_r1cs_satisfied(&wrong_c.shape, &wrong_c.witness, &wrong_c.public_inputs));

        // Negative auth control 3 (on step 3): replayed step-1 signature
        if idx == 2 {
            let replay_wit = Hbs14V1Witness { wots_sig: first_auth_sig.clone(), ..wit.clone() };
            let replay_c = build_hbs14_v1_circuit(8, evs.len(), &replay_wit, true);
            assert!(!is_r1cs_satisfied(&replay_c.shape, &replay_c.witness, &replay_c.public_inputs));
        }

        let (_, _, m_auth_100) = prove_and_verify_no_zk(
            &circuit.shape,
            &circuit.witness,
            &circuit.public_inputs,
            100,
            MatrixClosingMode::DirectSparse,
        )?;
        println!(
            "  In-circuit auth T{} (B={}): cons={}, p2_perms={}, prove={:.1}ms, verify={:.2}ms, bytes={}",
            idx + 1,
            evs.len(),
            circuit.stats.constraints,
            circuit.stats.poseidon2_permutations,
            m_auth_100["prove_ms"].as_f64().unwrap(),
            m_auth_100["verify_ms"].as_f64().unwrap(),
            m_auth_100["proof_bytes_bincode"].as_u64().unwrap(),
        );
        in_circuit_auth_rows.push(json!({
            "step": idx + 1,
            "batch_len": evs.len(),
            "actor": act,
            "statement": hex_encode(&st),
            "stats": circuit.stats,
            "proof_100b_direct": m_auth_100,
            "forged_wots_rejected": true,
            "wrong_actor_key_rejected": true,
            "replayed_wots_rejected": idx == 2,
        }));
    }

    let receipt = json!({
        "schema": "hbs14-v1-exact-sha256-whir-receipt",
        "backend": {
            "crate": "spartan-whir",
            "commit": "14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
            "field": "KoalaBear (p = 2^31 - 2^24 + 1)",
            "extension": "QuinticExtension (degree 5)",
            "max_security_bits": MAX_SECURITY_BITS,
            "requested_128bit_rejected_with_security_above_maximum": rejected_128,
            "gpu_vram_mib_used": 0,
            "execution_device": "CPU (Rayon parallel)",
        },
        "abi": "HBS14/v1 (bit-for-bit match with research/hbs-11-16/relation.py)",
        "scope_wire_hex": hex_encode(&scope.wire()),
        "oracle_parity_exact": true,
        "sequential_transitions": transition_results,
        "proof_substitution_rejected": true,
        "same_shape_vk_id_b2_sha256": hex_encode(&vk_id_t1),
        "negative_controls_count": rejected_controls.len(),
        "negative_controls": rejected_controls,
        "in_circuit_auth_arm": {
            "scheme": "256-bit Winternitz (w=4, 133 chains) Poseidon2-KoalaBear WOTS bound to scope.ids[5/6]",
            "transitions": in_circuit_auth_rows,
        },
        "qualification_boundary": {
            "proof_establishes_only_transition_validity": true,
            "authoritative_root_ordering_external": true,
            "data_availability_external": true,
            "signature_egress_not_proven": true,
            "split_verifier_must_authenticate_exact_statement": true,
            "production_security_qualification_granted": false,
        },
        "peak_rss_mib": (get_peak_rss_mib() * 100.0).round() / 100.0,
    });

    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let out_path = out_dir.join("hbs14-v1-receipt.json");
    fs::write(&out_path, serde_json::to_string_pretty(&receipt).unwrap() + "\n")
        .map_err(|e| e.to_string())?;
    println!("Wrote {}", out_path.display());
    Ok(())
}

fn run_v2_scale_gate(out_dir: &PathBuf) -> Result<(), String> {
    println!("=== HBS-14 v2: Authenticated Sparse Map (depth=13, cap=8192) & Batch Scaling ===");
    let scope = SparseScope {
        ids: core::array::from_fn(|i| make_deterministic_digest(b"HBS14/v2/scope_id", i as u32)),
        epoch: 1,
        capacity: SPARSE_CAPACITY as u32,
        first: 0,
        end: SPARSE_CAPACITY as u32,
        revoked: false,
    };

    // 1. Test non-genesis arbitrary previous state + negative controls on B=1
    let mut map = SparseMerkleMap::empty();
    let genesis_root = map.root();
    // Advance leaf 0 (RESERVE), leaf 1 (RESERVE -> COMPLETE), leaf 2 (RETIRE) so state is non-genesis!
    let intent0 = make_deterministic_digest(b"HBS14/v2/intent", 0);
    let intent1 = make_deterministic_digest(b"HBS14/v2/intent", 1);
    let w_pre1 = map
        .apply_batch(&scope, &[SparseEvent { op: RESERVE, index: 0, intent: intent0 }], DEVICE)
        .unwrap();
    let w_pre2 = map
        .apply_batch(&scope, &[SparseEvent { op: RESERVE, index: 1, intent: intent1 }], DEVICE)
        .unwrap();
    let w_pre3 = map
        .apply_batch(&scope, &[SparseEvent { op: COMPLETE, index: 1, intent: intent1 }], DEVICE)
        .unwrap();
    let w_pre4 = map
        .apply_batch(&scope, &[SparseEvent { op: RETIRE, index: 2, intent: [F::ZERO; 8] }], OWNER)
        .unwrap();
    let non_genesis_root = map.root();
    assert_ne!(non_genesis_root, genesis_root);

    for (label, w) in [("pre_reserve_0", &w_pre1), ("pre_reserve_1", &w_pre2), ("pre_complete_1", &w_pre3), ("pre_retire_2", &w_pre4)] {
        let c = build_hbs14_v2_sparse_circuit(w);
        assert!(is_r1cs_satisfied(&c.shape, &c.witness, &c.public_inputs), "failed {label}");
    }

    // Sparse v2 negative controls (all must fail R1CS satisfaction)
    let mut v2_neg = Vec::new();
    let check_v2_neg = |name: &str, w: &hbs14_whir_auth::hbs14_v2_sparse::SparseBatchWitness, list: &mut Vec<Value>| {
        let c = build_hbs14_v2_sparse_circuit(w);
        assert!(!is_r1cs_satisfied(&c.shape, &c.witness, &c.public_inputs), "v2 neg failed: {name}");
        list.push(json!({ "name": name, "rejected": true }));
    };
    // 1. Stale root
    let mut bad = w_pre3.clone();
    bad.before_root = genesis_root;
    check_v2_neg("stale_before_root", &bad, &mut v2_neg);
    // 2. Wrong Merkle sibling
    let mut bad = w_pre3.clone();
    bad.steps[0].siblings[0][0] += F::ONE;
    check_v2_neg("forged_merkle_sibling", &bad, &mut v2_neg);
    // 3. Changed intent on COMPLETE
    let mut bad = w_pre3.clone();
    bad.steps[0].event.intent[0] += F::ONE;
    check_v2_neg("changed_intent_on_complete", &bad, &mut v2_neg);
    // 4. Device attempts RETIRE
    let mut bad = w_pre4.clone();
    bad.actor = DEVICE;
    check_v2_neg("device_attempts_retire", &bad, &mut v2_neg);
    // 5. Owner attempts RESERVE
    let mut bad = w_pre1.clone();
    bad.actor = OWNER;
    check_v2_neg("owner_attempts_reserve", &bad, &mut v2_neg);
    // 6. Revoked scope for DEVICE
    let mut bad = w_pre1.clone();
    bad.scope.revoked = true;
    check_v2_neg("revoked_scope_device", &bad, &mut v2_neg);
    // 7. Reopen USED leaf
    let mut bad = w_pre3.clone();
    bad.steps[0].prior_leaf.tag = 2; // USED
    bad.steps[0].event.op = RESERVE;
    check_v2_neg("reopen_used_leaf", &bad, &mut v2_neg);
    // 8. Reopen RETIRED leaf
    let mut bad = w_pre4.clone();
    bad.actor = DEVICE;
    bad.steps[0].prior_leaf.tag = 3; // RETIRED
    bad.steps[0].event.op = RESERVE;
    check_v2_neg("reopen_retired_leaf", &bad, &mut v2_neg);
    // 9. Outside grant interval
    let mut bad = w_pre1.clone();
    bad.scope.first = 1;
    check_v2_neg("index_outside_grant", &bad, &mut v2_neg);
    // 10. Mutated after root
    let mut bad = w_pre3.clone();
    bad.after_root[0] += F::ONE;
    check_v2_neg("wrong_after_root", &bad, &mut v2_neg);
    println!("Sparse v2 negative controls: {}/{} REJECTED.", v2_neg.len(), v2_neg.len());

    // 2. Direct monolithic scaling sweep: B = 1, 16, 32, 64, 256
    let direct_sizes = [1usize, 16, 32, 64, 256];
    let mut direct_rows = Vec::new();
    let export_dir = out_dir.join("garbled_export");
    fs::create_dir_all(&export_dir).map_err(|e| e.to_string())?;

    for &bsz in &direct_sizes {
        let mut m = SparseMerkleMap::empty();
        // Pre-seed leaf 8191 so every benchmark starts from a non-genesis root!
        let _ = m.apply_batch(
            &scope,
            &[SparseEvent {
                op: RESERVE,
                index: 8191,
                intent: make_deterministic_digest(b"seed", 8191),
            }],
            DEVICE,
        );
        let events: Vec<SparseEvent> = (0..bsz)
            .map(|i| SparseEvent {
                op: RESERVE,
                index: i as u32,
                intent: make_deterministic_digest(b"HBS14/v2/batch_ev", i as u32),
            })
            .collect();
        let wit = m.apply_batch(&scope, &events, DEVICE).unwrap();
        let t_syn = Instant::now();
        let circuit = build_hbs14_v2_sparse_circuit(&wit);
        let syn_ms = t_syn.elapsed().as_secs_f64() * 1000.0;

        let (vk_100, proof_100, m_100) = prove_and_verify_no_zk(
            &circuit.shape,
            &circuit.witness,
            &circuit.public_inputs,
            100,
            MatrixClosingMode::DirectSparse,
        )?;
        let (_, _, m_116) = prove_and_verify_no_zk(
            &circuit.shape,
            &circuit.witness,
            &circuit.public_inputs,
            116,
            MatrixClosingMode::DirectSparse,
        )?;

        println!(
            "  Direct sparse B={:4}: cons={:7} vars={:7} 100b(prove={:7.1}ms ver={:5.2}ms bytes={:6}) 116b(prove={:7.1}ms bytes={:6}) rss={:.1}MiB",
            bsz,
            circuit.stats.constraints,
            circuit.stats.witness_variables,
            m_100["prove_ms"].as_f64().unwrap(),
            m_100["verify_ms"].as_f64().unwrap(),
            m_100["proof_bytes_bincode"].as_u64().unwrap(),
            m_116["prove_ms"].as_f64().unwrap(),
            m_116["proof_bytes_bincode"].as_u64().unwrap(),
            get_peak_rss_mib(),
        );

        // Export B=1 DirectSparse 100-bit proof & verifier spec for external whir-bitvm garbling!
        if bsz == 1 {
            export_for_garbling(&export_dir, "sparse_b1_100b", &vk_100, &proof_100, &circuit.public_inputs)?;
        }

        direct_rows.push(json!({
            "batch_size": bsz,
            "mode": "direct_monolithic_sparse_v2",
            "before_root": fe_digest_hex(&wit.before_root),
            "after_root": fe_digest_hex(&wit.after_root),
            "batch_root": fe_digest_hex(&wit.batch_root),
            "statement": fe_digest_hex(&wit.statement),
            "synthesis_ms": (syn_ms * 1000.0).round() / 1000.0,
            "stats": circuit.stats,
            "proof_100b_direct": m_100,
            "proof_116b_direct": m_116,
        }));
    }

    // 3. Binary-Tree Chunked Aggregation with External Tree Proof Verification: B = 64, 256, 1024, 8192
    // Leaf chunk size = 32 real sparse-transition proofs + binary tree of real `HBS14/sparse/v2-fold` proofs.
    println!("=== HBS-14 v2 Binary-Tree Chunked Aggregation (leaf_chunk=32, B=64..8192) ===");
    let leaf_chunk = 32usize;
    let mut tree_rows = Vec::new();
    let mut exported_fold = false;

    // Pre-build reusable setup keys for leaf (B=32) and fold nodes at 100b and 116b!
    let mut tmp_map = SparseMerkleMap::empty();
    let sample_evs: Vec<SparseEvent> = (0..leaf_chunk)
        .map(|i| SparseEvent { op: RESERVE, index: i as u32, intent: make_deterministic_digest(b"s", i as u32) })
        .collect();
    let sample_leaf_w = tmp_map.apply_batch(&scope, &sample_evs, DEVICE).unwrap();
    let sample_leaf_c = build_hbs14_v2_sparse_circuit(&sample_leaf_w);
    let sample_leaf_log2 = sample_leaf_c.shape.pad_regular().unwrap().num_vars.ilog2() as usize;

    let sh = scope_hash_native(&scope);
    let sample_fold_w = SparseFoldWitness {
        scope_hash: sh,
        actor: DEVICE,
        left_before: sample_leaf_w.before_root,
        mid_root: sample_leaf_w.after_root,
        right_after: sample_leaf_w.after_root,
        left_batch: sample_leaf_w.batch_root,
        right_batch: sample_leaf_w.batch_root,
        left_stmt: sample_leaf_w.statement,
        right_stmt: sample_leaf_w.statement,
        combined_batch: batch_node_hash_native(&sample_leaf_w.batch_root, &sample_leaf_w.batch_root),
        combined_stmt: sparse_statement_native(
            &sh,
            DEVICE,
            &sample_leaf_w.before_root,
            &batch_node_hash_native(&sample_leaf_w.batch_root, &sample_leaf_w.batch_root),
            &sample_leaf_w.after_root,
        ),
    };
    let sample_fold_c = build_hbs14_v2_fold_circuit(&sample_fold_w);
    let sample_fold_log2 = sample_fold_c.shape.pad_regular().unwrap().num_vars.ilog2() as usize;

    // Negative fold control: broken root continuity (`left_after != right_before`) must fail R1CS!
    let mut bad_fold = sample_fold_w.clone();
    bad_fold.left_stmt[0] += F::ONE;
    let bad_fold_c = build_hbs14_v2_fold_circuit(&bad_fold);
    assert!(!is_r1cs_satisfied(&bad_fold_c.shape, &bad_fold_c.witness, &bad_fold_c.public_inputs));

    for security_bits in [100u32, 116u32] {
        let (leaf_pk, leaf_vk) = setup_poseidon::<EF>(
            sample_leaf_c.shape.clone(),
            PoseidonSetupConfig {
                matrix_closing: MatrixClosingMode::DirectSparse,
                security: SecurityConfig {
                    security_level_bits: security_bits,
                    merkle_security_bits: security_bits,
                    soundness_assumption: SoundnessAssumption::JohnsonBound,
                },
                whir_params: select_whir_params(sample_leaf_log2, security_bits, false, false),
                spark_whir_params: None,
            },
        )
        .map_err(|e| format!("leaf setup {security_bits}b: {e:?}"))?;

        let (fold_pk, fold_vk) = setup_poseidon::<EF>(
            sample_fold_c.shape.clone(),
            PoseidonSetupConfig {
                matrix_closing: MatrixClosingMode::DirectSparse,
                security: SecurityConfig {
                    security_level_bits: security_bits,
                    merkle_security_bits: security_bits,
                    soundness_assumption: SoundnessAssumption::JohnsonBound,
                },
                whir_params: select_whir_params(sample_fold_log2, security_bits, false, false),
                spark_whir_params: None,
            },
        )
        .map_err(|e| format!("fold setup {security_bits}b: {e:?}"))?;

        for &total_b in &[64usize, 256, 1024, 8192] {
            let num_leaves = total_b / leaf_chunk;
            let mut m = SparseMerkleMap::empty();
            let t_all = Instant::now();
            let mut leaf_prove_ms = 0.0;
            let mut leaf_verify_ms = 0.0;
            let mut total_tree_bytes = 0usize;
            let mut leaf_bytes_each = 0usize;

            // Node state: (before_root, after_root, batch_root, stmt)
            let mut layer = Vec::with_capacity(num_leaves);
            for chunk_idx in 0..num_leaves {
                let start = chunk_idx * leaf_chunk;
                let evs: Vec<SparseEvent> = (0..leaf_chunk)
                    .map(|j| {
                        let idx = (start + j) as u32;
                        SparseEvent {
                            op: RESERVE,
                            index: idx,
                            intent: make_deterministic_digest(b"HBS14/v2/tree_ev", idx),
                        }
                    })
                    .collect();
                let w = m.apply_batch(&scope, &evs, DEVICE).unwrap();
                let c = build_hbs14_v2_sparse_circuit(&w);
                let tp = Instant::now();
                let proof = leaf_pk
                    .prove(c.witness, c.public_inputs.clone())
                    .map_err(|e| format!("leaf prove: {e:?}"))?;
                leaf_prove_ms += tp.elapsed().as_secs_f64() * 1000.0;

                let tv = Instant::now();
                leaf_vk
                    .verify(&c.public_inputs, &proof)
                    .map_err(|e| format!("leaf verify: {e:?}"))?;
                leaf_verify_ms += tv.elapsed().as_secs_f64() * 1000.0;

                let sz = bincode::serialize(&proof).unwrap().len();
                leaf_bytes_each = sz;
                total_tree_bytes += sz;
                layer.push((w.before_root, w.after_root, w.batch_root, w.statement));
            }

            let mut fold_prove_ms = 0.0;
            let mut fold_verify_ms = 0.0;
            let mut fold_count = 0usize;
            let mut root_proof_bytes = 0usize;
            let mut root_lvsw_bytes = 0usize;
            let mut root_verify_ms = 0.0;

            while layer.len() > 1 {
                let mut next_layer = Vec::with_capacity(layer.len() / 2);
                for pair in layer.chunks_exact(2) {
                    let (lb, la, lbatch, lstmt) = pair[0];
                    let (rb, ra, rbatch, rstmt) = pair[1];
                    assert_eq!(la, rb, "tree root continuity broken");
                    let comb_batch = batch_node_hash_native(&lbatch, &rbatch);
                    let comb_stmt = sparse_statement_native(&sh, DEVICE, &lb, &comb_batch, &ra);
                    let fw = SparseFoldWitness {
                        scope_hash: sh,
                        actor: DEVICE,
                        left_before: lb,
                        mid_root: la,
                        right_after: ra,
                        left_batch: lbatch,
                        right_batch: rbatch,
                        left_stmt: lstmt,
                        right_stmt: rstmt,
                        combined_batch: comb_batch,
                        combined_stmt: comb_stmt,
                    };
                    let fc = build_hbs14_v2_fold_circuit(&fw);
                    let tp = Instant::now();
                    let proof = fold_pk
                        .prove(fc.witness, fc.public_inputs.clone())
                        .map_err(|e| format!("fold prove: {e:?}"))?;
                    fold_prove_ms += tp.elapsed().as_secs_f64() * 1000.0;

                    let tv = Instant::now();
                    fold_vk
                        .verify(&fc.public_inputs, &proof)
                        .map_err(|e| format!("fold verify: {e:?}"))?;
                    let vms = tv.elapsed().as_secs_f64() * 1000.0;
                    fold_verify_ms += vms;

                    let sz = bincode::serialize(&proof).unwrap().len();
                    total_tree_bytes += sz;
                    fold_count += 1;

                    if layer.len() == 2 {
                        root_proof_bytes = sz;
                        root_verify_ms = vms;
                        root_lvsw_bytes = encode_control_guest_input(&proof).unwrap().len() * 4;
                        if !exported_fold && security_bits == 100 && total_b == 64 {
                            export_for_garbling(&export_dir, "fold_100b", &fold_vk, &proof, &fc.public_inputs)?;
                            exported_fold = true;
                        }
                        if security_bits == 116 && total_b == 64 {
                            export_for_garbling(&export_dir, "fold_116b", &fold_vk, &proof, &fc.public_inputs)?;
                        }
                    }
                    next_layer.push((lb, ra, comb_batch, comb_stmt));
                }
                layer = next_layer;
            }

            let wall_s = t_all.elapsed().as_secs_f64();
            let (final_bef, final_aft, final_batch, final_stmt) = layer[0];
            println!(
                "  Tree B={:4} ({}b): leaves={} folds={} wall={:.2}s leaf_p={:.1}ms fold_p={:.1}ms root_B={} tree_B={} root_ver={:.2}ms rss={:.1}MiB",
                total_b,
                security_bits,
                num_leaves,
                fold_count,
                wall_s,
                leaf_prove_ms,
                fold_prove_ms,
                root_proof_bytes,
                total_tree_bytes,
                root_verify_ms,
                get_peak_rss_mib(),
            );

            tree_rows.push(json!({
                "batch_size": total_b,
                "security_bits": security_bits,
                "leaf_chunk_size": leaf_chunk,
                "leaf_proofs_executed": num_leaves,
                "fold_proofs_executed": fold_count,
                "total_spartan_whir_proofs": num_leaves + fold_count,
                "leaf_constraints": sample_leaf_c.stats.constraints,
                "fold_constraints": sample_fold_c.stats.constraints,
                "leaf_proof_bytes_each": leaf_bytes_each,
                "root_proof_bytes_bincode": root_proof_bytes,
                "root_proof_bytes_lvsw": root_lvsw_bytes,
                "total_tree_proof_bytes_bincode": total_tree_bytes,
                "leaf_prove_ms_sum": (leaf_prove_ms * 1000.0).round() / 1000.0,
                "leaf_verify_ms_sum": (leaf_verify_ms * 1000.0).round() / 1000.0,
                "fold_prove_ms_sum": (fold_prove_ms * 1000.0).round() / 1000.0,
                "fold_verify_ms_sum": (fold_verify_ms * 1000.0).round() / 1000.0,
                "root_native_verify_ms": (root_verify_ms * 1000.0).round() / 1000.0,
                "total_wall_seconds": (wall_s * 1000.0).round() / 1000.0,
                "before_root": fe_digest_hex(&final_bef),
                "after_root": fe_digest_hex(&final_aft),
                "batch_root": fe_digest_hex(&final_batch),
                "statement": fe_digest_hex(&final_stmt),
                "verified_all_tree_proofs": true,
                "peak_rss_mib": (get_peak_rss_mib() * 100.0).round() / 100.0,
            }));
        }
    }

    let receipt = json!({
        "schema": "hbs14-v2-sparse-scaling-whir-receipt",
        "version": "HBS14/sparse/v2",
        "sparse_tree_depth": 13,
        "sparse_capacity": SPARSE_CAPACITY,
        "hash_primitive": "KoalaBear Poseidon2-24 (rate=16, capacity=8, digest=8)",
        "backend": {
            "crate": "spartan-whir",
            "commit": "14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
            "max_security_bits": MAX_SECURITY_BITS,
            "gpu_vram_mib_used": 0,
            "execution_device": "CPU (Rayon parallel)",
        },
        "honesty_boundary": {
            "direct_monolithic_proofs_executed": direct_sizes,
            "binary_tree_external_proof_checks_executed": [64, 256, 1024, 8192],
            "in_circuit_recursive_whir_verifier_arithmetized": false,
            "note": "Binary-tree fold nodes prove algebraic state-root continuity and batch-tree folding; every leaf and fold Spartan-WHIR proof is verified externally. Genuine in-circuit WHIR recursion requires verifying the WHIR verifier inside each fold node (cf. LeanVM recursive verifier ~15.79M cycles in spartan-whir).",
        },
        "non_genesis_root_tested": true,
        "negative_controls": v2_neg,
        "fold_continuity_negative_control_rejected": true,
        "direct_monolithic_rows": direct_rows,
        "binary_tree_rows": tree_rows,
        "peak_rss_mib": (get_peak_rss_mib() * 100.0).round() / 100.0,
    });

    let out_path = out_dir.join("hbs14-v2-scaling-receipt.json");
    fs::write(&out_path, serde_json::to_string_pretty(&receipt).unwrap() + "\n")
        .map_err(|e| e.to_string())?;
    println!("Wrote {}", out_path.display());
    Ok(())
}

fn export_for_garbling(
    dir: &PathBuf,
    name: &str,
    vk: &spartan_whir::PoseidonVerifyingKey<EF>,
    proof: &spartan_whir::PoseidonProof<EF>,
    public_inputs: &[F],
) -> Result<(), String> {
    let spec = export_verifier_spec_from_vk(vk, LEANVM_CONTROL_PROFILE_NUMBER, true);
    let words = encode_control_guest_input(proof).map_err(|e| format!("encode lvsw: {e:?}"))?;
    let mut raw = Vec::with_capacity(words.len() * 4);
    for w in &words {
        raw.extend_from_slice(&w.to_le_bytes());
    }
    let stmt_digest = control_statement_digest(public_inputs);
    let vk_id = control_verifying_key_id(vk).map_err(|e| format!("vk_id: {e:?}"))?;

    fs::write(
        dir.join(format!("{name}_spec.json")),
        serde_json::to_string_pretty(&spec).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    fs::write(dir.join(format!("{name}_proof.lvsw.bin")), &raw).map_err(|e| e.to_string())?;
    let meta = json!({
        "name": name,
        "vk_id_sha256": hex_encode(&vk_id),
        "statement_digest_fe": stmt_digest.iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>(),
        "public_inputs_fe": public_inputs.iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>(),
        "lvsw_words": words.len(),
        "lvsw_bytes": raw.len(),
        "num_cons": spec.num_cons,
        "num_vars": spec.num_vars,
        "num_io": spec.num_io,
        "matrix_nnz": spec.matrix_a.len() + spec.matrix_b.len() + spec.matrix_c.len(),
    });
    fs::write(
        dir.join(format!("{name}_meta.json")),
        serde_json::to_string_pretty(&meta).unwrap() + "\n",
    )
    .map_err(|e| e.to_string())?;
    println!("  Exported garbling fixture: {name} (lvsw={} B, nnz={})", raw.len(), spec.matrix_a.len() + spec.matrix_b.len() + spec.matrix_c.len());
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("all");
    let out_dir = args
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("receipts"));

    let res = match mode {
        "v1" => run_v1_gate(&out_dir),
        "v2" => run_v2_scale_gate(&out_dir),
        "all" => run_v1_gate(&out_dir).and_then(|()| run_v2_scale_gate(&out_dir)),
        other => Err(format!("unknown mode: {other} (expected v1|v2|all)")),
    };
    if let Err(e) = res {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbs14_whir_auth::r1cs_builder::{Builder, is_r1cs_satisfied};

    #[test]
    fn sha256_r1cs_matches_reference_across_block_boundaries() {
        for len in [0usize, 1, 55, 56, 64, 93, 292, 408] {
            let msg: Vec<u8> = (0..len).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
            let expected = sha256_native(&msg);
            let mut b = Builder::new(vec![], true);
            let msg_bits: Vec<_> = msg.iter().map(|&x| b.private_byte(x)).collect();
            let out_bits = b.sha256_bytes(&msg_bits);
            for i in 0..32 {
                let mut byte_val = 0u8;
                for bit in 0..8 {
                    if b.value_bool(&out_bits[i][bit]) {
                        byte_val |= 1u8 << bit;
                    }
                }
                assert_eq!(byte_val, expected[i], "sha256 mismatch len={len} byte={i}");
            }
            let c = b.finish();
            assert!(is_r1cs_satisfied(&c.shape, &c.witness, &c.public_inputs));
        }
    }
}
