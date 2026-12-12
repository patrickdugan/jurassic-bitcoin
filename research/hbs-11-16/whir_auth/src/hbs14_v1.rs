//! HBS-14 v1: Exact `relation.py` fixed-grant authorization circuit over KoalaBear R1CS
//! plus an optional in-circuit 256-bit Poseidon2 Winternitz (w=4) authentication arm.
//!
//! Bit-for-bit faithful to `research/hbs-11-16/relation.py`:
//!   - Scope wire: `"HBS14/scope/v1\0" || 8*32B ids || u64_be(epoch) || u32_be(cap) || u32_be(first) || u32_be(end) || u8(revoked)`
//!   - State root: `SHA256("HBS14/state/v1\0" || scope.wire || concat_i(u8(tag_i) || digest_i))`
//!   - Batch digest: `SHA256("HBS14/batch/v1\0" || u32_be(len) || concat_t(u8(op_t) || u32_be(idx_t) || digest_t))`
//!   - Statement: `SHA256("HBS14/statement/v1\0" || scope.wire || u8(actor) || before_root || batch_digest || after_root)`
//!
//! No unconstrained host approval bits exist anywhere in the circuit.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use sha2::{Digest, Sha256};
use spartan_whir::engine::F;

use crate::r1cs_builder::{
    bytes32_to_limbs16_native, poseidon2_native, Builder, BuiltCircuit, ByteBits, Linear,
    PoseidonDigest,
};

pub const IDLE: u8 = 0;
pub const PENDING: u8 = 1;
pub const USED: u8 = 2;
pub const RETIRED: u8 = 3;

pub const RESERVE: u8 = 0;
pub const COMPLETE: u8 = 1;
pub const RETIRE: u8 = 2;

pub const DEVICE: u8 = 0;
pub const OWNER: u8 = 1;

pub const Z32: [u8; 32] = [0u8; 32];

pub const WOTS_CHAIN_STEP_DOMAIN: u32 = 0x1401_0001;
pub const WOTS_PK_COMMIT_DOMAIN: u32 = 0x1401_0002;
pub const WOTS_NUM_MSG_DIGITS: usize = 128; // 256 bits / 2 bits per w=4 digit
pub const WOTS_NUM_CSUM_DIGITS: usize = 5;  // max csum = 128 * 3 = 384 < 4^5 = 1024
pub const WOTS_NUM_CHAINS: usize = WOTS_NUM_MSG_DIGITS + WOTS_NUM_CSUM_DIGITS; // 133

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub ids: [[u8; 32]; 8], // key, profile, network, grant, policy, owner, device, committee
    pub epoch: u64,
    pub capacity: u32,
    pub first: u32,
    pub end: u32,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafState {
    pub tag: u8,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub op: u8,
    pub index: u32,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct WotsSignature {
    pub elements: [PoseidonDigest; WOTS_NUM_CHAINS],
}

pub fn sha256_native(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

impl Scope {
    pub fn wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(292);
        out.extend_from_slice(b"HBS14/scope/v1\0");
        for id in &self.ids {
            out.extend_from_slice(id);
        }
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.capacity.to_be_bytes());
        out.extend_from_slice(&self.first.to_be_bytes());
        out.extend_from_slice(&self.end.to_be_bytes());
        out.push(if self.revoked { 1 } else { 0 });
        assert_eq!(out.len(), 292);
        out
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=8192).contains(&self.capacity) {
            return Err("invalid capacity");
        }
        if !(self.first < self.end && self.end <= self.capacity) {
            return Err("invalid grant interval");
        }
        Ok(())
    }
}

pub fn state_root_native(scope: &Scope, state: &[LeafState]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(15 + 292 + 33 * state.len());
    buf.extend_from_slice(b"HBS14/state/v1\0");
    buf.extend_from_slice(&scope.wire());
    for s in state {
        buf.push(s.tag);
        buf.extend_from_slice(&s.digest);
    }
    sha256_native(&buf)
}

pub fn batch_digest_native(events: &[Event]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(15 + 4 + 37 * events.len());
    buf.extend_from_slice(b"HBS14/batch/v1\0");
    buf.extend_from_slice(&(events.len() as u32).to_be_bytes());
    for e in events {
        buf.push(e.op);
        buf.extend_from_slice(&e.index.to_be_bytes());
        buf.extend_from_slice(&e.digest);
    }
    sha256_native(&buf)
}

pub fn statement_native(
    scope: &Scope,
    before_root: &[u8; 32],
    batch_digest: &[u8; 32],
    actor: u8,
    after_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(19 + 292 + 1 + 96);
    buf.extend_from_slice(b"HBS14/statement/v1\0");
    buf.extend_from_slice(&scope.wire());
    buf.push(actor);
    buf.extend_from_slice(before_root);
    buf.extend_from_slice(batch_digest);
    buf.extend_from_slice(after_root);
    sha256_native(&buf)
}

/// Pure Rust reference transition matching `relation.py` identically.
pub fn transition_native(
    scope: &Scope,
    before: &[LeafState],
    events: &[Event],
    actor: u8,
) -> Result<Vec<LeafState>, &'static str> {
    scope.validate()?;
    if before.len() != scope.capacity as usize {
        return Err("state length mismatch");
    }
    for (i, s) in before.iter().enumerate() {
        if s.tag > RETIRED {
            return Err("invalid tag");
        }
        if s.tag == IDLE && s.digest != Z32 {
            return Err("idle nonzero digest");
        }
        if !((scope.first as usize <= i && i < scope.end as usize)
            || (s.tag == IDLE && s.digest == Z32))
        {
            return Err("state outside grant");
        }
    }
    if events.is_empty() || events.len() > 8192 {
        return Err("invalid batch length");
    }
    if actor != DEVICE && actor != OWNER {
        return Err("invalid actor");
    }
    if actor != OWNER && scope.revoked {
        return Err("revoked grant");
    }
    let mut out = before.to_vec();
    for ev in events {
        if ev.op > RETIRE {
            return Err("invalid op");
        }
        if !(scope.first <= ev.index && ev.index < scope.end) {
            return Err("index outside grant");
        }
        let slot = &mut out[ev.index as usize];
        match ev.op {
            RESERVE => {
                if actor != DEVICE || slot.tag != IDLE {
                    return Err("reserve rejected");
                }
                *slot = LeafState {
                    tag: PENDING,
                    digest: ev.digest,
                };
            }
            COMPLETE => {
                if actor != DEVICE || slot.tag != PENDING || ev.digest != slot.digest {
                    return Err("complete rejected");
                }
                *slot = LeafState {
                    tag: USED,
                    digest: ev.digest,
                };
            }
            RETIRE => {
                if actor != OWNER
                    || !(slot.tag == IDLE || slot.tag == PENDING)
                    || ev.digest != slot.digest
                {
                    return Err("retire rejected");
                }
                *slot = LeafState {
                    tag: RETIRED,
                    digest: ev.digest,
                };
            }
            _ => return Err("invalid op"),
        }
    }
    Ok(out)
}

/// Public inputs exposed by HBS14/v1 circuit (65 KoalaBear elements):
/// `[statement(16), before_root(16), after_root(16), batch_digest(16), actor(1)]`.
pub fn public_inputs_v1(
    statement: &[u8; 32],
    before_root: &[u8; 32],
    after_root: &[u8; 32],
    batch_digest: &[u8; 32],
    actor: u8,
) -> Vec<F> {
    let mut out = Vec::with_capacity(65);
    out.extend_from_slice(&bytes32_to_limbs16_native(statement));
    out.extend_from_slice(&bytes32_to_limbs16_native(before_root));
    out.extend_from_slice(&bytes32_to_limbs16_native(after_root));
    out.extend_from_slice(&bytes32_to_limbs16_native(batch_digest));
    out.push(F::from_u8(actor));
    out
}

// =============================================================================
// In-Circuit 256-bit Winternitz (w=4) Poseidon2 Authentication Helpers
// =============================================================================

pub fn digest_to_bytes32(d: &PoseidonDigest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&d[i].as_canonical_u32().to_be_bytes());
    }
    out
}

fn wots_chain_step_native(chain_idx: usize, step_idx: usize, val: PoseidonDigest) -> PoseidonDigest {
    let mut inp = Vec::with_capacity(10);
    inp.push(F::from_usize(chain_idx));
    inp.push(F::from_usize(step_idx));
    inp.extend_from_slice(&val);
    poseidon2_native(WOTS_CHAIN_STEP_DOMAIN, &inp)
}

pub fn wots_digits_from_bytes32(msg: &[u8; 32]) -> [u8; WOTS_NUM_CHAINS] {
    let mut digits = [0u8; WOTS_NUM_CHAINS];
    let mut csum: u32 = 0;
    for byte_idx in 0..32 {
        let byte = msg[byte_idx];
        for pair in 0..4 {
            let d = (byte >> (2 * pair)) & 3;
            digits[4 * byte_idx + pair] = d;
            csum += 3 - (d as u32);
        }
    }
    for k in 0..WOTS_NUM_CSUM_DIGITS {
        digits[WOTS_NUM_MSG_DIGITS + k] = ((csum >> (2 * k)) & 3) as u8;
    }
    digits
}

pub fn wots_keygen_from_seed(seed: &[u8]) -> ([PoseidonDigest; WOTS_NUM_CHAINS], PoseidonDigest, [u8; 32]) {
    let mut sk = [[F::ZERO; 8]; WOTS_NUM_CHAINS];
    let mut pk_flat = Vec::with_capacity(WOTS_NUM_CHAINS * 8);
    for j in 0..WOTS_NUM_CHAINS {
        let mut h_in = Vec::with_capacity(seed.len() + 8);
        h_in.extend_from_slice(b"HBS14/wots/");
        h_in.extend_from_slice(seed);
        h_in.extend_from_slice(&(j as u32).to_be_bytes());
        let h = sha256_native(&h_in);
        for k in 0..8 {
            let word = u32::from_be_bytes(h[4 * k..4 * k + 4].try_into().unwrap());
            sk[j][k] = F::from_u32(word % (F::ORDER_U32 - 1));
        }
        let mut cur = sk[j];
        for step in 0..3 {
            cur = wots_chain_step_native(j, step, cur);
        }
        pk_flat.extend_from_slice(&cur);
    }
    let pk_commit = poseidon2_native(WOTS_PK_COMMIT_DOMAIN, &pk_flat);
    (sk, pk_commit, digest_to_bytes32(&pk_commit))
}

pub fn wots_sign(sk: &[PoseidonDigest; WOTS_NUM_CHAINS], msg: &[u8; 32]) -> WotsSignature {
    let digits = wots_digits_from_bytes32(msg);
    let mut elements = [[F::ZERO; 8]; WOTS_NUM_CHAINS];
    for j in 0..WOTS_NUM_CHAINS {
        let mut cur = sk[j];
        for step in 0..(digits[j] as usize) {
            cur = wots_chain_step_native(j, step, cur);
        }
        elements[j] = cur;
    }
    WotsSignature { elements }
}

// =============================================================================
// Circuit Synthesis: Exact HBS14/v1 Fixed-Grant Relation (+ Optional In-Circuit Auth)
// =============================================================================

#[derive(Clone, Debug)]
pub struct Hbs14V1Witness {
    pub scope: Scope,
    pub before: Vec<LeafState>,
    pub events: Vec<Event>,
    pub actor: u8,
    pub expected_statement: [u8; 32],
    pub expected_before_root: [u8; 32],
    pub expected_after_root: [u8; 32],
    pub expected_batch_digest: [u8; 32],
    pub wots_sig: Option<WotsSignature>,
}

/// Synthesize the exact HBS14/v1 R1CS circuit for fixed `(capacity, batch_len)`.
///
/// Notice: even if `witness` violates the transition rules or carries mutated roots/scope,
/// the R1CS shape stays IDENTICAL and fixed for `(capacity, batch_len, with_in_circuit_auth)` —
/// the malformed witness simply fails R1CS satisfaction!
pub fn build_hbs14_v1_circuit(
    capacity: usize,
    batch_len: usize,
    wit: &Hbs14V1Witness,
    with_in_circuit_auth: bool,
) -> BuiltCircuit {
    assert!((1..=8192).contains(&capacity));
    assert!((1..=8192).contains(&batch_len));
    assert_eq!(wit.before.len(), capacity);
    assert_eq!(wit.events.len(), batch_len);

    let public = public_inputs_v1(
        &wit.expected_statement,
        &wit.expected_before_root,
        &wit.expected_after_root,
        &wit.expected_batch_digest,
        wit.actor,
    );
    let mut b = Builder::new(public, true);

    // 1. Scope witness variables (bit-decomposed for exact SHA-256 wire serialization)
    let id_bytes: Vec<[ByteBits; 32]> = (0..8)
        .map(|j| b.private_bytes32(&wit.scope.ids[j]))
        .collect();

    let epoch_be = wit.scope.epoch.to_be_bytes();
    let epoch_bytes: [ByteBits; 8] = core::array::from_fn(|i| b.private_byte(epoch_be[i]));

    let cap_be = wit.scope.capacity.to_be_bytes();
    let cap_bytes: [ByteBits; 4] = core::array::from_fn(|i| b.private_byte(cap_be[i]));

    let first_be = wit.scope.first.to_be_bytes();
    let first_bytes: [ByteBits; 4] = core::array::from_fn(|i| b.private_byte(first_be[i]));

    let end_be = wit.scope.end.to_be_bytes();
    let end_bytes: [ByteBits; 4] = core::array::from_fn(|i| b.private_byte(end_be[i]));

    let revoked_bit = b.boolean(wit.scope.revoked);
    let revoked_byte: ByteBits = core::array::from_fn(|k| {
        if k == 0 {
            revoked_bit.clone()
        } else {
            Linear::zero()
        }
    });

    // Enforce upper bytes of capacity, first, end are 0 (all <= 8192 < 2^14)
    for bytes4 in [&cap_bytes, &first_bytes, &end_bytes] {
        for hi_byte in [&bytes4[0], &bytes4[1]] {
            for bit in hi_byte {
                b.enforce_zero(bit.clone());
            }
        }
    }
    let pack_u16_be = |builder: &Builder, bytes4: &[ByteBits; 4]| -> Linear {
        let hi = builder.pack_bits(&bytes4[2]);
        let lo = builder.pack_bits(&bytes4[3]);
        lo.add(&hi.scale(F::from_u32(256)))
    };
    let cap_val = pack_u16_be(&b, &cap_bytes);
    let first_val = pack_u16_be(&b, &first_bytes);
    let end_val = pack_u16_be(&b, &end_bytes);

    // Enforce capacity == circuit capacity (1 <= capacity <= 8192)
    b.equal(cap_val.clone(), Linear::constant(F::from_usize(capacity)));
    // Enforce 0 <= first < end <= capacity via exact 14-bit unsigned range checks
    let _ = b.range_bits(end_val.sub(&first_val).sub(&Linear::one()), 14);
    let _ = b.range_bits(cap_val.sub(&end_val), 14);

    // Assemble scope.wire bytes (292 bytes)
    let mut scope_wire: Vec<ByteBits> = Vec::with_capacity(292);
    for &c in b"HBS14/scope/v1\0" {
        scope_wire.push(Builder::const_byte(c));
    }
    for id in &id_bytes {
        scope_wire.extend(id.iter().cloned());
    }
    scope_wire.extend(epoch_bytes.iter().cloned());
    scope_wire.extend(cap_bytes.iter().cloned());
    scope_wire.extend(first_bytes.iter().cloned());
    scope_wire.extend(end_bytes.iter().cloned());
    scope_wire.push(revoked_byte);
    assert_eq!(scope_wire.len(), 292);

    // 2. Actor role and revocation rule
    let actor_bit = b.boolean(wit.actor != 0);
    // Bind actor_bit to public input [64]
    b.equal(actor_bit.clone(), b.public_var(64));
    // actor == OWNER || !revoked  <=>  (1 - actor) * revoked == 0
    b.enforce(actor_bit.not_bit(), revoked_bit.clone(), Linear::zero());

    let actor_byte: ByteBits = core::array::from_fn(|k| {
        if k == 0 {
            actor_bit.clone()
        } else {
            Linear::zero()
        }
    });

    // 3. Before state vector and invariants
    // Precompute `in_grant[i] = (first <= i) && (i < end)` for each slot i in 0..capacity
    let mut in_grant = Vec::with_capacity(capacity);
    for i in 0..capacity {
        let i_lin = Linear::constant(F::from_usize(i));
        let ge_first = b.lt_u16(&i_lin, &first_val, 14).not_bit();
        let lt_end = b.lt_u16(&i_lin, &end_val, 14);
        in_grant.push(b.and_bit(&ge_first, &lt_end));
    }

    let mut before_bytes_flat: Vec<ByteBits> = Vec::with_capacity(33 * capacity);
    // Track working state as `(tag_val, [limb16; 16])` for compact transition muxing
    let mut cur_tags: Vec<Linear> = Vec::with_capacity(capacity);
    let mut cur_limbs: Vec<[Linear; 16]> = Vec::with_capacity(capacity);

    for i in 0..capacity {
        let leaf = &wit.before[i];
        let t0 = b.boolean((leaf.tag & 1) != 0);
        let t1 = b.boolean(((leaf.tag >> 1) & 1) != 0);
        let tag_val = t0.add(&t1.scale(F::TWO));
        let tag_byte: ByteBits = core::array::from_fn(|k| match k {
            0 => t0.clone(),
            1 => t1.clone(),
            _ => Linear::zero(),
        });
        let dig_bytes = b.private_bytes32(&leaf.digest);
        let dig_limbs = b.bytes32_to_limbs16(&dig_bytes);

        let is_idle = b.and_bit(&t0.not_bit(), &t1.not_bit());
        // Invariant 1: tag == IDLE => digest == 0
        for limb in &dig_limbs {
            b.enforce(is_idle.clone(), limb.clone(), Linear::zero());
        }
        // Invariant 2: !in_grant[i] => tag == IDLE (which together with Inv 1 forces digest == 0)
        b.enforce(in_grant[i].not_bit(), is_idle.not_bit(), Linear::zero());

        before_bytes_flat.push(tag_byte);
        before_bytes_flat.extend(dig_bytes.iter().cloned());
        cur_tags.push(tag_val);
        cur_limbs.push(dig_limbs);
    }

    // 4. Ordered event vector & exact state transition semantics
    let mut batch_wire: Vec<ByteBits> = Vec::with_capacity(15 + 4 + 37 * batch_len);
    for &c in b"HBS14/batch/v1\0" {
        batch_wire.push(Builder::const_byte(c));
    }
    for byte in (batch_len as u32).to_be_bytes() {
        batch_wire.push(Builder::const_byte(byte));
    }

    for ev in &wit.events {
        // op in {0 (RESERVE), 1 (COMPLETE), 2 (RETIRE)}
        let op0 = b.boolean((ev.op & 1) != 0);
        let op1 = b.boolean(((ev.op >> 1) & 1) != 0);
        // Forbid op == 3 (both bits 1)
        b.enforce(op0.clone(), op1.clone(), Linear::zero());
        let is_reserve = b.and_bit(&op0.not_bit(), &op1.not_bit());
        let is_complete = op0.clone(); // since op0 * op1 == 0
        let is_retire = op1.clone();   // since op0 * op1 == 0
        let op_byte: ByteBits = core::array::from_fn(|k| match k {
            0 => op0.clone(),
            1 => op1.clone(),
            _ => Linear::zero(),
        });

        let idx_be = ev.index.to_be_bytes();
        let idx_bytes: [ByteBits; 4] = core::array::from_fn(|k| b.private_byte(idx_be[k]));
        for hi in [&idx_bytes[0], &idx_bytes[1]] {
            for bit in hi {
                b.enforce_zero(bit.clone());
            }
        }
        let idx_val = pack_u16_be(&b, &idx_bytes);

        // Enforce first <= idx < end
        let _ = b.range_bits(idx_val.sub(&first_val), 14);
        let _ = b.range_bits(end_val.sub(&idx_val).sub(&Linear::one()), 14);

        let ev_dig_bytes = b.private_bytes32(&ev.digest);
        let ev_dig_limbs = b.bytes32_to_limbs16(&ev_dig_bytes);

        // Append exact wire bytes for batch_digest
        batch_wire.push(op_byte);
        batch_wire.extend(idx_bytes.iter().cloned());
        batch_wire.extend(ev_dig_bytes.iter().cloned());

        // One-hot selector over 0..capacity
        let mut sel = Vec::with_capacity(capacity);
        let mut sel_sum = Linear::zero();
        let mut sel_idx_sum = Linear::zero();
        let ev_idx_u32 = ev.index;
        for i in 0..capacity {
            let s = b.boolean(ev_idx_u32 == i as u32);
            sel_sum = sel_sum.add(&s);
            sel_idx_sum = sel_idx_sum.add(&s.scale(F::from_usize(i)));
            sel.push(s);
        }
        b.equal(sel_sum, Linear::one());
        b.equal(sel_idx_sum, idx_val);

        // Read prior_tag and prior_limbs at idx
        let mut prior_tag = Linear::zero();
        let mut prior_limbs: [Linear; 16] = core::array::from_fn(|_| Linear::zero());
        for i in 0..capacity {
            let pt = b.mul(sel[i].clone(), cur_tags[i].clone());
            prior_tag = prior_tag.add(&pt);
            for k in 0..16 {
                let pl = b.mul(sel[i].clone(), cur_limbs[i][k].clone());
                prior_limbs[k] = prior_limbs[k].add(&pl);
            }
        }

        // Decompose prior_tag into 2 bits for exact state-machine checks
        let prior_tag_bits = b.range_bits(prior_tag.clone(), 2);
        let p_is_idle = b.and_bit(&prior_tag_bits[0].not_bit(), &prior_tag_bits[1].not_bit());
        let p_is_pending = b.and_bit(&prior_tag_bits[0], &prior_tag_bits[1].not_bit());
        let p_is_used_or_retired = prior_tag_bits[1].clone(); // tag in {2, 3} iff bit1 == 1!

        // Transition preconditions:
        // RESERVE: actor == DEVICE (actor == 0) AND prior == IDLE
        b.enforce(is_reserve.clone(), actor_bit.clone(), Linear::zero());
        b.enforce(is_reserve.clone(), p_is_idle.not_bit(), Linear::zero());

        // COMPLETE: actor == DEVICE (actor == 0) AND prior == PENDING AND ev_digest == prior_digest
        b.enforce(is_complete.clone(), actor_bit.clone(), Linear::zero());
        b.enforce(is_complete.clone(), p_is_pending.not_bit(), Linear::zero());

        // RETIRE: actor == OWNER (actor == 1) AND prior in {IDLE, PENDING} AND ev_digest == prior_digest
        b.enforce(is_retire.clone(), actor_bit.not_bit(), Linear::zero());
        b.enforce(is_retire.clone(), p_is_used_or_retired, Linear::zero());

        // Shared digest-match check for COMPLETE or RETIRE (`1 - is_reserve`)
        let need_digest_match = is_reserve.not_bit();
        for k in 0..16 {
            b.enforce(
                need_digest_match.clone(),
                ev_dig_limbs[k].sub(&prior_limbs[k]),
                Linear::zero(),
            );
        }

        // Next tag = 1*is_reserve + 2*is_complete + 3*is_retire
        let next_tag = is_reserve
            .add(&is_complete.scale(F::TWO))
            .add(&is_retire.scale(F::from_u32(3)));

        // Update state vector
        for i in 0..capacity {
            cur_tags[i] = b.select(&sel[i], &next_tag, &cur_tags[i]);
            for k in 0..16 {
                cur_limbs[i][k] = b.select(&sel[i], &ev_dig_limbs[k], &cur_limbs[i][k]);
            }
        }
    }

    // 5. Serialize `after` state vector back into bit-decomposed bytes for SHA-256
    let mut after_bytes_flat: Vec<ByteBits> = Vec::with_capacity(33 * capacity);
    for i in 0..capacity {
        let tb = b.range_bits(cur_tags[i].clone(), 2);
        let tag_byte: ByteBits = core::array::from_fn(|k| match k {
            0 => tb[0].clone(),
            1 => tb[1].clone(),
            _ => Linear::zero(),
        });
        let dig_bytes = b.limbs16_to_bytes32(&cur_limbs[i]);
        after_bytes_flat.push(tag_byte);
        after_bytes_flat.extend(dig_bytes.iter().cloned());
    }

    // 6. Compute exact FIPS 180-4 SHA-256 roots with shared prefix (`b"HBS14/state/v1\0" || scope.wire`)
    let mut state_prefix: Vec<ByteBits> = Vec::with_capacity(15 + 292);
    for &c in b"HBS14/state/v1\0" {
        state_prefix.push(Builder::const_byte(c));
    }
    state_prefix.extend(scope_wire.iter().cloned());
    assert_eq!(state_prefix.len(), 307);

    // First 256 bytes (4 blocks) are identical for `before` and `after`
    let shared_iv = b.sha256_update_blocks(Builder::sha256_init_state(), &state_prefix[..256]);
    let prefix_tail = &state_prefix[256..]; // 51 bytes

    let mut before_rem = Vec::with_capacity(prefix_tail.len() + before_bytes_flat.len());
    before_rem.extend_from_slice(prefix_tail);
    before_rem.extend(before_bytes_flat);
    let before_root_bytes = b.sha256_finalize_from_state(
        shared_iv.clone(),
        &before_rem,
        307 + 33 * capacity,
    );

    let mut after_rem = Vec::with_capacity(prefix_tail.len() + after_bytes_flat.len());
    after_rem.extend_from_slice(prefix_tail);
    after_rem.extend(after_bytes_flat);
    let after_root_bytes = b.sha256_finalize_from_state(
        shared_iv,
        &after_rem,
        307 + 33 * capacity,
    );

    // Batch digest
    let batch_dig_bytes = b.sha256_bytes(&batch_wire);

    // Statement digest: `"HBS14/statement/v1\0" || scope.wire || actor || before_root || batch_digest || after_root`
    let mut stmt_wire: Vec<ByteBits> = Vec::with_capacity(19 + 292 + 1 + 96);
    for &c in b"HBS14/statement/v1\0" {
        stmt_wire.push(Builder::const_byte(c));
    }
    stmt_wire.extend(scope_wire.iter().cloned());
    stmt_wire.push(actor_byte);
    stmt_wire.extend(before_root_bytes.iter().cloned());
    stmt_wire.extend(batch_dig_bytes.iter().cloned());
    stmt_wire.extend(after_root_bytes.iter().cloned());
    assert_eq!(stmt_wire.len(), 408);

    let stmt_dig_bytes = b.sha256_bytes(&stmt_wire);

    // 7. Bind digests to public inputs
    let stmt_limbs = b.bytes32_to_limbs16(&stmt_dig_bytes);
    let before_limbs = b.bytes32_to_limbs16(&before_root_bytes);
    let after_limbs = b.bytes32_to_limbs16(&after_root_bytes);
    let batch_limbs = b.bytes32_to_limbs16(&batch_dig_bytes);

    for k in 0..16 {
        b.equal(stmt_limbs[k].clone(), b.public_var(k));
        b.equal(before_limbs[k].clone(), b.public_var(16 + k));
        b.equal(after_limbs[k].clone(), b.public_var(32 + k));
        b.equal(batch_limbs[k].clone(), b.public_var(48 + k));
    }

    // 8. Optional In-Circuit Cryptographic Authentication Arm:
    // Full 256-bit Winternitz (w=4, 133 chains) Poseidon2-KoalaBear WOTS verification
    // over `stmt_dig_bytes` bound directly to `active_pk = select(actor, scope.ids[5], scope.ids[6])`.
    if with_in_circuit_auth {
        let sig_vals = wit
            .wots_sig
            .as_ref()
            .expect("wots_sig required when with_in_circuit_auth is true");

        // Extract 128 2-bit message digits from `stmt_dig_bytes` + compute checksum
        let mut msg_b0 = Vec::with_capacity(WOTS_NUM_CHAINS);
        let mut msg_b1 = Vec::with_capacity(WOTS_NUM_CHAINS);
        let mut csum_lin = Linear::zero();
        for byte_idx in 0..32 {
            for pair in 0..4 {
                let d0 = stmt_dig_bytes[byte_idx][2 * pair].clone();
                let d1 = stmt_dig_bytes[byte_idx][2 * pair + 1].clone();
                let d_val = d0.add(&d1.scale(F::TWO));
                csum_lin = csum_lin.add(&Linear::constant(F::from_u32(3)).sub(&d_val));
                msg_b0.push(d0);
                msg_b1.push(d1);
            }
        }
        // Checksum fits in 10 bits (max 384 < 1024) -> 5 base-4 digits
        let csum_bits = b.range_bits(csum_lin, 2 * WOTS_NUM_CSUM_DIGITS);
        for k in 0..WOTS_NUM_CSUM_DIGITS {
            msg_b0.push(csum_bits[2 * k].clone());
            msg_b1.push(csum_bits[2 * k + 1].clone());
        }

        let mut pk_flat: Vec<Linear> = Vec::with_capacity(WOTS_NUM_CHAINS * 8);
        for j in 0..WOTS_NUM_CHAINS {
            let mut cur: [Linear; 8] = core::array::from_fn(|k| b.private(sig_vals.elements[j][k]));
            let d0 = &msg_b0[j];
            let d1 = &msg_b1[j];
            let d_eq_0 = b.and_bit(&d0.not_bit(), &d1.not_bit());
            let d_le_1 = d1.not_bit();
            let d_eq_3 = b.and_bit(d0, d1);
            let d_le_2 = d_eq_3.not_bit();

            let conds = [d_eq_0, d_le_1, d_le_2];
            for step in 0..3 {
                let mut inp = Vec::with_capacity(10);
                inp.push(Linear::constant(F::from_usize(j)));
                inp.push(Linear::constant(F::from_usize(step)));
                inp.extend(cur.iter().cloned());
                let stepped = b.poseidon2_hash(WOTS_CHAIN_STEP_DOMAIN, &inp);
                for k in 0..8 {
                    cur[k] = b.select(&conds[step], &stepped[k], &cur[k]);
                }
            }
            pk_flat.extend(cur);
        }

        let computed_pk = b.poseidon2_hash(WOTS_PK_COMMIT_DOMAIN, &pk_flat);

        // Bind computed_pk (8 KoalaBear u32s encoded big-endian as 32 bytes = 16 u16 limbs)
        // to active actor's ID inside `scope.ids` (`ids[5]` = owner, `ids[6]` = device)
        let owner_limbs = b.bytes32_to_limbs16(&id_bytes[5]);
        let device_limbs = b.bytes32_to_limbs16(&id_bytes[6]);
        for i in 0..8 {
            let expected_hi = b.select(&actor_bit, &owner_limbs[2 * i], &device_limbs[2 * i]);
            let expected_lo = b.select(&actor_bit, &owner_limbs[2 * i + 1], &device_limbs[2 * i + 1]);
            // Enforce canonical KoalaBear representation `< p = 0x7f000001`:
            // 1. `expected_hi <= 0x7f00` (`0x7f00 - expected_hi` fits in 15 bits)
            let _ = b.range_bits(Linear::constant(F::from_u32(0x7f00)).sub(&expected_hi), 15);
            // 2. If `expected_hi == 0x7f00`, then `expected_lo == 0`
            let hi_at_max = b.is_zero(&Linear::constant(F::from_u32(0x7f00)).sub(&expected_hi));
            b.enforce(hi_at_max, expected_lo.clone(), Linear::zero());
            // Now `expected_hi * 65536 + expected_lo < p` is exact and wrap-free.
            let expected_fe = expected_lo.add(&expected_hi.scale(F::from_u32(65536)));
            b.equal(computed_pk[i].clone(), expected_fe);
        }
    }

    b.finish()
}

/// Exact prepared fixtures from `research/hbs-11-16/relation.py`.
pub fn prepared_fixtures() -> (Scope, Vec<LeafState>, Vec<(Vec<LeafState>, Vec<Event>, u8, Vec<LeafState>, [u8; 32])>) {
    let ids: [[u8; 32]; 8] = core::array::from_fn(|i| sha256_native(&[i as u8]));
    let scope = Scope {
        ids,
        epoch: 1,
        capacity: 8,
        first: 1,
        end: 7,
        revoked: false,
    };
    let empty = vec![LeafState { tag: IDLE, digest: Z32 }; 8];
    let a = sha256_native(b"public intent a");
    let b = sha256_native(b"public intent b");

    let e1 = vec![
        Event { op: RESERVE, index: 1, digest: a },
        Event { op: RESERVE, index: 2, digest: b },
    ];
    let mid = transition_native(&scope, &empty, &e1, DEVICE).unwrap();

    let e2 = vec![Event { op: COMPLETE, index: 1, digest: a }];
    let final_s = transition_native(&scope, &mid, &e2, DEVICE).unwrap();

    let e3 = vec![
        Event { op: RETIRE, index: 2, digest: b },
        Event { op: RETIRE, index: 3, digest: Z32 },
    ];
    let retired = transition_native(&scope, &final_s, &e3, OWNER).unwrap();

    let mk = |before: &[LeafState], evs: &[Event], actor: u8, after: &[LeafState]| {
        let br = state_root_native(&scope, before);
        let ar = state_root_native(&scope, after);
        let bd = batch_digest_native(evs);
        let st = statement_native(&scope, &br, &bd, actor, &ar);
        (before.to_vec(), evs.to_vec(), actor, after.to_vec(), st)
    };

    let rows = vec![
        mk(&empty, &e1, DEVICE, &mid),
        mk(&mid, &e2, DEVICE, &final_s),
        mk(&final_s, &e3, OWNER, &retired),
    ];
    (scope, empty, rows)
}
