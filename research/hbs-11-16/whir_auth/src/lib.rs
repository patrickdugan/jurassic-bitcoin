pub mod hbs14_v1;
pub mod hbs14_v2_sparse;
pub mod r1cs_builder;

use p3_dft::Radix2DFTSmallBatch;
use p3_field::{Field, PrimeField32};
use p3_koala_bear::KoalaBear as KB;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_sumcheck::layout::PrefixProver;
use p3_whir::{
    fiat_shamir::domain_separator::DomainSeparator as WhirDomainSeparator,
    parameters::{
        FoldingFactor as P3FoldingFactor, ProtocolParameters, SecurityAssumption as P3Soundness,
        WhirConfig,
    },
    pcs::prover::WhirProver,
};
use serde::{Deserialize, Serialize};
use spartan_whir::{
    poseidon_challenger, poseidon_merkle_compress, poseidon_merkle_hash, PoseidonChallenger,
    PoseidonTranscriptEvent, PoseidonVerifyingKey, QuinticExtension as EF, SoundnessAssumption,
    WhirFoldingSchedule,
};

/// JSON-compatible verifier specification matching `whir-bitvm`'s `SpartanWhirVerifierSpec`
/// schema so our MIT crate can export proofs for external GPL-3.0 `whir-bitvm` garbling
/// without vendoring or linking GPL-3.0 code.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportSparseEntrySpec {
    pub row: usize,
    pub col: usize,
    pub val: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportWhirRoundSpec {
    pub num_variables: usize,
    pub ood_samples: usize,
    pub pow_bits: usize,
    pub domain_size: usize,
    pub folding_factor: usize,
    pub folded_domain_gen: u32,
    pub num_queries: usize,
    pub next_folding_factor: usize,
    pub folding_pow_bits: usize,
    pub max_query_draws: usize,
    pub max_pruned_siblings: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportWhirFinalRoundSpec {
    pub num_variables: usize,
    pub pow_bits: usize,
    pub domain_size: usize,
    pub folding_factor: usize,
    pub folded_domain_gen: u32,
    pub num_queries: usize,
    pub final_sumcheck_rounds: usize,
    pub final_folding_pow_bits: usize,
    pub max_query_draws: usize,
    pub max_pruned_siblings: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportVerifierSpec {
    pub profile_number: u32,
    pub num_cons: usize,
    pub num_vars: usize,
    pub num_io: usize,
    pub spartan_domain_separator_bytes: Vec<u8>,
    pub whir_domain_separator: Vec<u32>,
    pub matrix_a: Vec<ExportSparseEntrySpec>,
    pub matrix_b: Vec<ExportSparseEntrySpec>,
    pub matrix_c: Vec<ExportSparseEntrySpec>,
    pub num_variables: usize,
    pub commitment_ood_samples: usize,
    pub initial_folding_factor: usize,
    pub starting_folding_pow_bits: usize,
    pub rounds: Vec<ExportWhirRoundSpec>,
    pub final_round: ExportWhirFinalRoundSpec,
    pub check_statement_digest: bool,
}

fn default_round_bounds(folded_domain_size: usize, num_queries: usize) -> (usize, usize) {
    let target = num_queries.min(folded_domain_size);
    let depth = folded_domain_size.ilog2() as usize;
    let max_draws = if target == folded_domain_size {
        folded_domain_size * 4
    } else {
        (target * 2 + 16).min(folded_domain_size * 4)
    };
    let max_sibs = target.saturating_mul(depth).min(folded_domain_size);
    (max_draws, max_sibs)
}

fn map_folding(schedule: &WhirFoldingSchedule) -> P3FoldingFactor {
    match schedule {
        WhirFoldingSchedule::Constant(f) => P3FoldingFactor::Constant(*f),
        WhirFoldingSchedule::ConstantFromSecondRound { first, rest } => {
            P3FoldingFactor::ConstantFromSecondRound(*first, *rest)
        }
        WhirFoldingSchedule::PerRound(v) => P3FoldingFactor::PerRound(v.clone()),
    }
}

fn map_soundness(s: SoundnessAssumption) -> P3Soundness {
    match s {
        SoundnessAssumption::UniqueDecoding => P3Soundness::UniqueDecoding,
        SoundnessAssumption::JohnsonBound => P3Soundness::JohnsonBound,
        SoundnessAssumption::CapacityBound => P3Soundness::CapacityBound,
    }
}

fn derive_round_log_inv_rates(
    num_variables: usize,
    folding: &P3FoldingFactor,
    starting_log_inv_rate: usize,
    rs_domain_initial_reduction_factor: usize,
    explicit: &[usize],
) -> Vec<usize> {
    let (num_rounds, _) = folding.compute_number_of_rounds(num_variables).unwrap();
    if !explicit.is_empty() {
        assert_eq!(explicit.len(), num_rounds);
        return explicit.to_vec();
    }
    let mut rates = Vec::with_capacity(num_rounds);
    let mut rate = starting_log_inv_rate;
    for round in 0..num_rounds {
        let reduction = if round == 0 {
            rs_domain_initial_reduction_factor
        } else {
            1
        };
        let ff = folding.at_round(round);
        rate += ff - reduction;
        rates.push(rate);
    }
    rates
}

/// Derive a JSON-serializable verifier spec solely from an authenticated DirectSparse `PoseidonVerifyingKey`.
pub fn export_verifier_spec_from_vk(
    vk: &PoseidonVerifyingKey<EF>,
    profile_number: u32,
    check_statement_digest: bool,
) -> ExportVerifierSpec {
    let shape = vk.shape_canonical();
    let pcs_cfg = vk.pcs_config();
    let p3_folding = map_folding(&pcs_cfg.whir.effective_folding_schedule());
    let round_log_inv_rates = derive_round_log_inv_rates(
        pcs_cfg.num_variables,
        &p3_folding,
        pcs_cfg.whir.starting_log_inv_rate,
        pcs_cfg.whir.rs_domain_initial_reduction_factor,
        &pcs_cfg.whir.round_log_inv_rates,
    );
    let protocol_params = ProtocolParameters {
        starting_log_inv_rate: pcs_cfg.whir.starting_log_inv_rate,
        round_log_inv_rates,
        folding_factor: p3_folding,
        soundness_type: map_soundness(pcs_cfg.security.soundness_assumption),
        security_level: pcs_cfg.security.security_level_bits as usize,
        pow_bits: pcs_cfg.whir.pow_bits as usize,
    };
    let whir_cfg =
        WhirConfig::<EF, KB, PoseidonChallenger>::new(pcs_cfg.num_variables, protocol_params)
            .expect("valid WHIR config");

    let mmcs = MerkleTreeMmcs::<<KB as Field>::Packing, <KB as Field>::Packing, _, _, 2, 8>::new(
        poseidon_merkle_hash(),
        poseidon_merkle_compress(),
        0,
    );
    let prover = WhirProver::<
        EF,
        KB,
        Radix2DFTSmallBatch<KB>,
        _,
        PoseidonChallenger,
        PrefixProver<KB, EF>,
    >::new(whir_cfg.clone(), Radix2DFTSmallBatch::default(), mmcs);
    let mut ds = WhirDomainSeparator::<EF, KB>::new(Vec::new());
    prover.add_domain_separator::<8>(&mut ds);
    let mut trace_ch = poseidon_challenger().with_trace();
    ds.observe_domain_separator(&mut trace_ch);
    let whir_domain_separator = trace_ch
        .transcript_trace()
        .into_iter()
        .find_map(|ev| match ev {
            PoseidonTranscriptEvent::Observe { values } => Some(values),
            _ => None,
        })
        .expect("whir domain separator observed");

    let map_mat = |m: &spartan_whir::SparseMatrix<KB>| -> Vec<ExportSparseEntrySpec> {
        m.entries
            .iter()
            .map(|e| ExportSparseEntrySpec {
                row: e.row,
                col: e.col,
                val: e.val.as_canonical_u32(),
            })
            .collect()
    };

    let mut rounds = Vec::with_capacity(whir_cfg.round_parameters.len());
    for (idx, rp) in whir_cfg.round_parameters.iter().enumerate() {
        let folded_domain_size = rp.domain_size >> rp.folding_factor;
        let (max_query_draws, max_pruned_siblings) =
            default_round_bounds(folded_domain_size, rp.num_queries);
        rounds.push(ExportWhirRoundSpec {
            num_variables: rp.num_variables,
            ood_samples: rp.ood_samples,
            pow_bits: rp.pow_bits,
            domain_size: rp.domain_size,
            folding_factor: rp.folding_factor,
            folded_domain_gen: rp.folded_domain_gen.as_canonical_u32(),
            num_queries: rp.num_queries,
            next_folding_factor: whir_cfg.round_folding_factor(idx + 1),
            folding_pow_bits: rp.folding_pow_bits,
            max_query_draws,
            max_pruned_siblings,
        });
    }

    let fr = whir_cfg.final_round_config();
    let f_folded = fr.domain_size >> fr.folding_factor;
    let (f_max_draws, f_max_sibs) = default_round_bounds(f_folded, fr.num_queries);

    ExportVerifierSpec {
        profile_number,
        num_cons: shape.num_cons,
        num_vars: shape.num_vars,
        num_io: shape.num_io,
        spartan_domain_separator_bytes: vk.domain_separator().to_bytes(),
        whir_domain_separator,
        matrix_a: map_mat(&shape.a),
        matrix_b: map_mat(&shape.b),
        matrix_c: map_mat(&shape.c),
        num_variables: whir_cfg.num_variables,
        commitment_ood_samples: whir_cfg.commitment_ood_samples,
        initial_folding_factor: whir_cfg.round_folding_factor(0),
        starting_folding_pow_bits: whir_cfg.starting_folding_pow_bits,
        rounds,
        final_round: ExportWhirFinalRoundSpec {
            num_variables: fr.num_variables,
            pow_bits: fr.pow_bits,
            domain_size: fr.domain_size,
            folding_factor: fr.folding_factor,
            folded_domain_gen: fr.folded_domain_gen.as_canonical_u32(),
            num_queries: fr.num_queries,
            final_sumcheck_rounds: whir_cfg.final_sumcheck_rounds,
            final_folding_pow_bits: whir_cfg.final_folding_pow_bits,
            max_query_draws: f_max_draws,
            max_pruned_siblings: f_max_sibs,
        },
        check_statement_digest,
    }
}
