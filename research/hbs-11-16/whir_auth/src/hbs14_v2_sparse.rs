//! HBS-14 v2: Authenticated Sparse-Map Authorization Circuit (`HBS14/sparse/v2`)
//! over KoalaBear Poseidon2-24 with depth-13 sparse Merkle map (capacity 8,192),
//! arbitrary non-genesis previous roots, binary Merkle batch roots, and algebraic fold node.
//!
//! Versioned separately from `HBS14/v1` (which implements `relation.py`'s exact SHA-256 dense ABI).
//! Matched bit-for-bit by an independent Python semantic oracle (`relation_v2_sparse.py`).

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use spartan_whir::engine::F;

use crate::hbs14_v1::{COMPLETE, DEVICE, IDLE, OWNER, PENDING, RESERVE, RETIRE, RETIRED, USED};
use crate::r1cs_builder::{poseidon2_native, Builder, BuiltCircuit, Linear, PoseidonDigest};

pub const SPARSE_DEPTH: usize = 13; // 2^13 = 8,192 leaves
pub const SPARSE_CAPACITY: usize = 1 << SPARSE_DEPTH;

pub const DOM_LEAF: u32 = 0x1402_0001;
pub const DOM_NODE: u32 = 0x1402_0002;
pub const DOM_SCOPE: u32 = 0x1402_0003;
pub const DOM_EVENT: u32 = 0x1402_0004;
pub const DOM_BATCH_NODE: u32 = 0x1402_0005;
pub const DOM_STMT: u32 = 0x1402_0006;

pub const ZERO_DIGEST: PoseidonDigest = [F::ZERO; 8];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparseScope {
    pub ids: [PoseidonDigest; 8], // key, profile, network, grant, policy, owner, device, committee
    pub epoch: u64,
    pub capacity: u32,
    pub first: u32,
    pub end: u32,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SparseLeaf {
    pub tag: u8,
    pub intent: PoseidonDigest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SparseEvent {
    pub op: u8,
    pub index: u32,
    pub intent: PoseidonDigest,
}

#[derive(Clone, Debug)]
pub struct SparseStepWitness {
    pub event: SparseEvent,
    pub prior_leaf: SparseLeaf,
    pub siblings: [PoseidonDigest; SPARSE_DEPTH],
}

#[derive(Clone, Debug)]
pub struct SparseBatchWitness {
    pub scope: SparseScope,
    pub actor: u8,
    pub before_root: PoseidonDigest,
    pub after_root: PoseidonDigest,
    pub batch_root: PoseidonDigest,
    pub statement: PoseidonDigest,
    pub steps: Vec<SparseStepWitness>,
}

pub fn leaf_hash_native(leaf: &SparseLeaf) -> PoseidonDigest {
    let mut inp = Vec::with_capacity(9);
    inp.push(F::from_u8(leaf.tag));
    inp.extend_from_slice(&leaf.intent);
    poseidon2_native(DOM_LEAF, &inp)
}

pub fn node_hash_native(left: &PoseidonDigest, right: &PoseidonDigest) -> PoseidonDigest {
    let mut inp = Vec::with_capacity(16);
    inp.extend_from_slice(left);
    inp.extend_from_slice(right);
    poseidon2_native(DOM_NODE, &inp)
}

pub fn event_hash_native(ev: &SparseEvent) -> PoseidonDigest {
    let mut inp = Vec::with_capacity(10);
    inp.push(F::from_u8(ev.op));
    inp.push(F::from_u32(ev.index));
    inp.extend_from_slice(&ev.intent);
    poseidon2_native(DOM_EVENT, &inp)
}

pub fn batch_node_hash_native(left: &PoseidonDigest, right: &PoseidonDigest) -> PoseidonDigest {
    let mut inp = Vec::with_capacity(16);
    inp.extend_from_slice(left);
    inp.extend_from_slice(right);
    poseidon2_native(DOM_BATCH_NODE, &inp)
}

pub fn batch_root_native(events: &[SparseEvent]) -> PoseidonDigest {
    assert!(!events.is_empty() && events.len().is_power_of_two());
    let mut layer: Vec<PoseidonDigest> = events.iter().map(event_hash_native).collect();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.chunks_exact(2) {
            next.push(batch_node_hash_native(&pair[0], &pair[1]));
        }
        layer = next;
    }
    layer[0]
}

pub fn scope_hash_native(scope: &SparseScope) -> PoseidonDigest {
    let mut inp = Vec::with_capacity(64 + 6);
    for id in &scope.ids {
        inp.extend_from_slice(id);
    }
    inp.push(F::from_u32((scope.epoch & 0x3fff_ffff) as u32));
    inp.push(F::from_u32(((scope.epoch >> 30) & 0x3fff_ffff) as u32));
    inp.push(F::from_u32(scope.capacity));
    inp.push(F::from_u32(scope.first));
    inp.push(F::from_u32(scope.end));
    inp.push(F::from_bool(scope.revoked));
    poseidon2_native(DOM_SCOPE, &inp)
}

pub fn sparse_statement_native(
    scope_hash: &PoseidonDigest,
    actor: u8,
    before_root: &PoseidonDigest,
    batch_root: &PoseidonDigest,
    after_root: &PoseidonDigest,
) -> PoseidonDigest {
    let mut inp = Vec::with_capacity(33);
    inp.extend_from_slice(scope_hash);
    inp.push(F::from_u8(actor));
    inp.extend_from_slice(before_root);
    inp.extend_from_slice(batch_root);
    inp.extend_from_slice(after_root);
    poseidon2_native(DOM_STMT, &inp)
}

pub fn public_inputs_v2(
    statement: &PoseidonDigest,
    scope_hash: &PoseidonDigest,
    before_root: &PoseidonDigest,
    after_root: &PoseidonDigest,
    batch_root: &PoseidonDigest,
    actor: u8,
) -> Vec<F> {
    let mut out = Vec::with_capacity(41);
    out.extend_from_slice(statement);
    out.extend_from_slice(scope_hash);
    out.extend_from_slice(before_root);
    out.extend_from_slice(after_root);
    out.extend_from_slice(batch_root);
    out.push(F::from_u8(actor));
    out
}

/// Dense in-memory sparse Merkle tree (8,192 leaves) for witness generation & independent replay.
#[derive(Clone)]
pub struct SparseMerkleMap {
    pub leaves: Vec<SparseLeaf>,
    pub tree: Vec<Vec<PoseidonDigest>>, // tree[0] = 8192 leaf hashes, tree[13] = [root]
}

impl SparseMerkleMap {
    pub fn empty() -> Self {
        let empty_leaf = SparseLeaf {
            tag: IDLE,
            intent: ZERO_DIGEST,
        };
        let leaves = vec![empty_leaf; SPARSE_CAPACITY];
        let mut tree = Vec::with_capacity(SPARSE_DEPTH + 1);
        let h0 = leaf_hash_native(&empty_leaf);
        let mut cur = vec![h0; SPARSE_CAPACITY];
        tree.push(cur.clone());
        for _ in 0..SPARSE_DEPTH {
            let parent = node_hash_native(&cur[0], &cur[1]);
            cur = vec![parent; cur.len() / 2];
            tree.push(cur.clone());
        }
        Self { leaves, tree }
    }

    pub fn root(&self) -> PoseidonDigest {
        self.tree[SPARSE_DEPTH][0]
    }

    pub fn siblings(&self, index: usize) -> [PoseidonDigest; SPARSE_DEPTH] {
        core::array::from_fn(|d| self.tree[d][(index >> d) ^ 1])
    }

    pub fn update(&mut self, index: usize, new_leaf: SparseLeaf) {
        self.leaves[index] = new_leaf;
        self.tree[0][index] = leaf_hash_native(&new_leaf);
        let mut idx = index;
        for d in 0..SPARSE_DEPTH {
            let p = idx >> 1;
            let l = self.tree[d][2 * p];
            let r = self.tree[d][2 * p + 1];
            self.tree[d + 1][p] = node_hash_native(&l, &r);
            idx = p;
        }
    }

    /// Apply a batch of events natively, returning the full `SparseBatchWitness` for circuit proving.
    pub fn apply_batch(
        &mut self,
        scope: &SparseScope,
        events: &[SparseEvent],
        actor: u8,
    ) -> Result<SparseBatchWitness, &'static str> {
        if scope.capacity as usize != SPARSE_CAPACITY {
            return Err("capacity must be 8192");
        }
        if !(scope.first < scope.end && scope.end <= scope.capacity) {
            return Err("invalid grant interval");
        }
        if actor != DEVICE && actor != OWNER {
            return Err("invalid actor");
        }
        if actor != OWNER && scope.revoked {
            return Err("revoked grant");
        }
        if events.is_empty() || !events.len().is_power_of_two() || events.len() > SPARSE_CAPACITY {
            return Err("batch len must be power of two in 1..=8192");
        }

        let before_root = self.root();
        let mut steps = Vec::with_capacity(events.len());

        for &ev in events {
            if !(scope.first <= ev.index && ev.index < scope.end) {
                return Err("index outside grant");
            }
            let idx = ev.index as usize;
            let prior = self.leaves[idx];
            let sibs = self.siblings(idx);
            let next_leaf = match ev.op {
                RESERVE => {
                    if actor != DEVICE || prior.tag != IDLE {
                        return Err("reserve rejected");
                    }
                    SparseLeaf {
                        tag: PENDING,
                        intent: ev.intent,
                    }
                }
                COMPLETE => {
                    if actor != DEVICE || prior.tag != PENDING || ev.intent != prior.intent {
                        return Err("complete rejected");
                    }
                    SparseLeaf {
                        tag: USED,
                        intent: ev.intent,
                    }
                }
                RETIRE => {
                    if actor != OWNER
                        || !(prior.tag == IDLE || prior.tag == PENDING)
                        || ev.intent != prior.intent
                    {
                        return Err("retire rejected");
                    }
                    SparseLeaf {
                        tag: RETIRED,
                        intent: ev.intent,
                    }
                }
                _ => return Err("invalid op"),
            };
            self.update(idx, next_leaf);
            steps.push(SparseStepWitness {
                event: ev,
                prior_leaf: prior,
                siblings: sibs,
            });
        }

        let after_root = self.root();
        let b_root = batch_root_native(events);
        let sh = scope_hash_native(scope);
        let stmt = sparse_statement_native(&sh, actor, &before_root, &b_root, &after_root);
        Ok(SparseBatchWitness {
            scope: scope.clone(),
            actor,
            before_root,
            after_root,
            batch_root: b_root,
            statement: stmt,
            steps,
        })
    }
}

fn merkle_root_in_circuit(
    b: &mut Builder,
    leaf_hash: [Linear; 8],
    siblings: &[[Linear; 8]; SPARSE_DEPTH],
    idx_bits: &[Linear],
) -> [Linear; 8] {
    let mut cur = leaf_hash;
    for d in 0..SPARSE_DEPTH {
        let bit = &idx_bits[d];
        let mut inp = Vec::with_capacity(16);
        let mut right = Vec::with_capacity(8);
        for k in 0..8 {
            let diff = b.mul(bit.clone(), siblings[d][k].sub(&cur[k]));
            inp.push(cur[k].add(&diff));
            right.push(siblings[d][k].sub(&diff));
        }
        inp.extend(right);
        cur = b.poseidon2_hash(DOM_NODE, &inp);
    }
    cur
}

/// Build the `HBS14/sparse/v2` R1CS circuit for a power-of-two batch size `B ∈ {1, 16, 32, 64, 256, ...}`.
pub fn build_hbs14_v2_sparse_circuit(wit: &SparseBatchWitness) -> BuiltCircuit {
    let batch_len = wit.steps.len();
    assert!(batch_len >= 1 && batch_len.is_power_of_two());

    let sh_native = scope_hash_native(&wit.scope);
    let public = public_inputs_v2(
        &wit.statement,
        &sh_native,
        &wit.before_root,
        &wit.after_root,
        &wit.batch_root,
        wit.actor,
    );
    let mut b = Builder::new(public, true);

    // Public wire slices
    let pub_stmt: [Linear; 8] = core::array::from_fn(|k| b.public_var(k));
    let pub_scope: [Linear; 8] = core::array::from_fn(|k| b.public_var(8 + k));
    let pub_before: [Linear; 8] = core::array::from_fn(|k| b.public_var(16 + k));
    let pub_after: [Linear; 8] = core::array::from_fn(|k| b.public_var(24 + k));
    let pub_batch: [Linear; 8] = core::array::from_fn(|k| b.public_var(32 + k));
    let pub_actor = b.public_var(40);

    // 1. Scope preimage & invariants
    let mut scope_in = Vec::with_capacity(70);
    for id in &wit.scope.ids {
        for &fe in id {
            scope_in.push(b.private(fe));
        }
    }
    let epoch_lo = b.private(F::from_u32((wit.scope.epoch & 0x3fff_ffff) as u32));
    let epoch_hi = b.private(F::from_u32(((wit.scope.epoch >> 30) & 0x3fff_ffff) as u32));
    let cap_lin = b.private(F::from_u32(wit.scope.capacity));
    let first_lin = b.private(F::from_u32(wit.scope.first));
    let end_lin = b.private(F::from_u32(wit.scope.end));
    let revoked_bit = b.boolean(wit.scope.revoked);

    b.equal(cap_lin.clone(), Linear::constant(F::from_usize(SPARSE_CAPACITY)));
    let _ = b.range_bits(first_lin.clone(), 14);
    let _ = b.range_bits(end_lin.clone(), 14);
    let _ = b.range_bits(end_lin.sub(&first_lin).sub(&Linear::one()), 14);
    let _ = b.range_bits(cap_lin.sub(&end_lin), 14);

    scope_in.push(epoch_lo);
    scope_in.push(epoch_hi);
    scope_in.push(cap_lin);
    scope_in.push(first_lin.clone());
    scope_in.push(end_lin.clone());
    scope_in.push(revoked_bit.clone());

    let computed_scope = b.poseidon2_hash(DOM_SCOPE, &scope_in);
    for k in 0..8 {
        b.equal(computed_scope[k].clone(), pub_scope[k].clone());
    }

    // 2. Actor & revocation invariant
    let actor_bit = b.boolean(wit.actor != 0);
    b.equal(actor_bit.clone(), pub_actor);
    b.enforce(actor_bit.not_bit(), revoked_bit, Linear::zero());

    // 3. Apply all `B` events against the depth-13 sparse Merkle root
    let mut cur_root = pub_before.clone();
    let mut ev_hashes: Vec<[Linear; 8]> = Vec::with_capacity(batch_len);

    for step in &wit.steps {
        let ev = &step.event;
        // op in {0, 1, 2}
        let op0 = b.boolean((ev.op & 1) != 0);
        let op1 = b.boolean(((ev.op >> 1) & 1) != 0);
        b.enforce(op0.clone(), op1.clone(), Linear::zero());
        let is_reserve = b.and_bit(&op0.not_bit(), &op1.not_bit());
        let is_complete = op0.clone();
        let is_retire = op1.clone();
        let op_val = op0.add(&op1.scale(F::TWO));

        // index in [first, end) subset of [0, 8192)
        let idx_val = b.private(F::from_u32(ev.index));
        let idx_bits = b.range_bits(idx_val.clone(), SPARSE_DEPTH);
        let _ = b.range_bits(idx_val.sub(&first_lin), 14);
        let _ = b.range_bits(end_lin.sub(&idx_val).sub(&Linear::one()), 14);

        let ev_intent: [Linear; 8] = core::array::from_fn(|k| b.private(ev.intent[k]));

        // Event hash for binary Merkle batch root
        let mut ev_in = Vec::with_capacity(10);
        ev_in.push(op_val);
        ev_in.push(idx_val);
        ev_in.extend(ev_intent.iter().cloned());
        ev_hashes.push(b.poseidon2_hash(DOM_EVENT, &ev_in));

        // Prior leaf witness & invariants
        let pt0 = b.boolean((step.prior_leaf.tag & 1) != 0);
        let pt1 = b.boolean(((step.prior_leaf.tag >> 1) & 1) != 0);
        let prior_tag = pt0.add(&pt1.scale(F::TWO));
        let prior_intent: [Linear; 8] = core::array::from_fn(|k| b.private(step.prior_leaf.intent[k]));

        let p_is_idle = b.and_bit(&pt0.not_bit(), &pt1.not_bit());
        let p_is_pending = b.and_bit(&pt0, &pt1.not_bit());
        let p_is_used_or_retired = pt1.clone();
        // Prior IDLE => prior intent == 0
        for k in 0..8 {
            b.enforce(p_is_idle.clone(), prior_intent[k].clone(), Linear::zero());
        }

        // Merkle inclusion of prior_leaf under `cur_root`
        let siblings: [[Linear; 8]; SPARSE_DEPTH] = core::array::from_fn(|d| {
            core::array::from_fn(|k| b.private(step.siblings[d][k]))
        });
        let mut prior_in = Vec::with_capacity(9);
        prior_in.push(prior_tag);
        prior_in.extend(prior_intent.iter().cloned());
        let prior_leaf_h = b.poseidon2_hash(DOM_LEAF, &prior_in);
        let checked_root = merkle_root_in_circuit(&mut b, prior_leaf_h, &siblings, &idx_bits);
        for k in 0..8 {
            b.equal(checked_root[k].clone(), cur_root[k].clone());
        }

        // Exact transition preconditions
        b.enforce(is_reserve.clone(), actor_bit.clone(), Linear::zero());
        b.enforce(is_reserve.clone(), p_is_idle.not_bit(), Linear::zero());

        b.enforce(is_complete.clone(), actor_bit.clone(), Linear::zero());
        b.enforce(is_complete.clone(), p_is_pending.not_bit(), Linear::zero());

        b.enforce(is_retire.clone(), actor_bit.not_bit(), Linear::zero());
        b.enforce(is_retire.clone(), p_is_used_or_retired, Linear::zero());

        let need_match = is_reserve.not_bit();
        for k in 0..8 {
            b.enforce(need_match.clone(), ev_intent[k].sub(&prior_intent[k]), Linear::zero());
        }

        // Compute next leaf hash and advance root using the SAME siblings
        let next_tag = is_reserve
            .add(&is_complete.scale(F::TWO))
            .add(&is_retire.scale(F::from_u32(3)));
        let mut next_in = Vec::with_capacity(9);
        next_in.push(next_tag);
        next_in.extend(ev_intent.iter().cloned());
        let next_leaf_h = b.poseidon2_hash(DOM_LEAF, &next_in);
        cur_root = merkle_root_in_circuit(&mut b, next_leaf_h, &siblings, &idx_bits);
    }

    // Bind final root
    for k in 0..8 {
        b.equal(cur_root[k].clone(), pub_after[k].clone());
    }

    // 4. Binary Merkle tree over event hashes -> batch_root
    let mut layer = ev_hashes;
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.chunks_exact(2) {
            let mut inp = Vec::with_capacity(16);
            inp.extend(pair[0].iter().cloned());
            inp.extend(pair[1].iter().cloned());
            next.push(b.poseidon2_hash(DOM_BATCH_NODE, &inp));
        }
        layer = next;
    }
    for k in 0..8 {
        b.equal(layer[0][k].clone(), pub_batch[k].clone());
    }

    // 5. Statement binding
    let mut stmt_in = Vec::with_capacity(33);
    stmt_in.extend(pub_scope.iter().cloned());
    stmt_in.push(actor_bit);
    stmt_in.extend(pub_before.iter().cloned());
    stmt_in.extend(pub_batch.iter().cloned());
    stmt_in.extend(pub_after.iter().cloned());
    let computed_stmt = b.poseidon2_hash(DOM_STMT, &stmt_in);
    for k in 0..8 {
        b.equal(computed_stmt[k].clone(), pub_stmt[k].clone());
    }

    b.finish()
}

// =============================================================================
// Algebraic Binary-Tree Fold Node Circuit (`HBS14/sparse/v2-fold`)
// (Explicitly proves root continuity & batch-tree folding; constituent WHIR
// proofs are checked externally — NOT in-circuit recursive WHIR verification.)
// =============================================================================

#[derive(Clone, Debug)]
pub struct SparseFoldWitness {
    pub scope_hash: PoseidonDigest,
    pub actor: u8,
    pub left_before: PoseidonDigest,
    pub mid_root: PoseidonDigest, // == left_after == right_before
    pub right_after: PoseidonDigest,
    pub left_batch: PoseidonDigest,
    pub right_batch: PoseidonDigest,
    pub left_stmt: PoseidonDigest,
    pub right_stmt: PoseidonDigest,
    pub combined_batch: PoseidonDigest,
    pub combined_stmt: PoseidonDigest,
}

pub fn build_hbs14_v2_fold_circuit(wit: &SparseFoldWitness) -> BuiltCircuit {
    let mut public = public_inputs_v2(
        &wit.combined_stmt,
        &wit.scope_hash,
        &wit.left_before,
        &wit.right_after,
        &wit.combined_batch,
        wit.actor,
    );
    // Also expose left_stmt and right_stmt as public inputs so the external tree verifier
    // can match child proofs' statements directly against the fold proof!
    public.extend_from_slice(&wit.left_stmt);
    public.extend_from_slice(&wit.right_stmt);

    let mut b = Builder::new(public, true);
    let pub_stmt: [Linear; 8] = core::array::from_fn(|k| b.public_var(k));
    let pub_scope: [Linear; 8] = core::array::from_fn(|k| b.public_var(8 + k));
    let pub_before: [Linear; 8] = core::array::from_fn(|k| b.public_var(16 + k));
    let pub_after: [Linear; 8] = core::array::from_fn(|k| b.public_var(24 + k));
    let pub_batch: [Linear; 8] = core::array::from_fn(|k| b.public_var(32 + k));
    let pub_actor = b.public_var(40);
    let pub_left_stmt: [Linear; 8] = core::array::from_fn(|k| b.public_var(41 + k));
    let pub_right_stmt: [Linear; 8] = core::array::from_fn(|k| b.public_var(49 + k));

    let actor_bit = b.boolean(wit.actor != 0);
    b.equal(actor_bit.clone(), pub_actor);

    let mid: [Linear; 8] = core::array::from_fn(|k| b.private(wit.mid_root[k]));
    let left_batch: [Linear; 8] = core::array::from_fn(|k| b.private(wit.left_batch[k]));
    let right_batch: [Linear; 8] = core::array::from_fn(|k| b.private(wit.right_batch[k]));

    // 1. Check left statement commits `(scope, actor, left_before, left_batch, mid)`
    let mut l_in = Vec::with_capacity(33);
    l_in.extend(pub_scope.iter().cloned());
    l_in.push(actor_bit.clone());
    l_in.extend(pub_before.iter().cloned());
    l_in.extend(left_batch.iter().cloned());
    l_in.extend(mid.iter().cloned());
    let l_stmt = b.poseidon2_hash(DOM_STMT, &l_in);
    for k in 0..8 {
        b.equal(l_stmt[k].clone(), pub_left_stmt[k].clone());
    }

    // 2. Check right statement commits `(scope, actor, mid, right_batch, right_after)`
    // Note `mid` is shared -> enforces `left_after == right_before`!
    let mut r_in = Vec::with_capacity(33);
    r_in.extend(pub_scope.iter().cloned());
    r_in.push(actor_bit.clone());
    r_in.extend(mid.iter().cloned());
    r_in.extend(right_batch.iter().cloned());
    r_in.extend(pub_after.iter().cloned());
    let r_stmt = b.poseidon2_hash(DOM_STMT, &r_in);
    for k in 0..8 {
        b.equal(r_stmt[k].clone(), pub_right_stmt[k].clone());
    }

    // 3. Combined batch root = H(left_batch, right_batch)
    let mut b_in = Vec::with_capacity(16);
    b_in.extend(left_batch.iter().cloned());
    b_in.extend(right_batch.iter().cloned());
    let comb_b = b.poseidon2_hash(DOM_BATCH_NODE, &b_in);
    for k in 0..8 {
        b.equal(comb_b[k].clone(), pub_batch[k].clone());
    }

    // 4. Combined statement = H(scope, actor, left_before, combined_batch, right_after)
    let mut c_in = Vec::with_capacity(33);
    c_in.extend(pub_scope.iter().cloned());
    c_in.push(actor_bit);
    c_in.extend(pub_before.iter().cloned());
    c_in.extend(pub_batch.iter().cloned());
    c_in.extend(pub_after.iter().cloned());
    let comb_s = b.poseidon2_hash(DOM_STMT, &c_in);
    for k in 0..8 {
        b.equal(comb_s[k].clone(), pub_stmt[k].clone());
    }

    b.finish()
}

pub fn fe_digest_hex(d: &PoseidonDigest) -> String {
    let mut out = String::with_capacity(64);
    for fe in d {
        out.push_str(&format!("{:08x}", fe.as_canonical_u32()));
    }
    out
}

pub fn make_deterministic_digest(tag: &[u8], idx: u32) -> PoseidonDigest {
    let mut inp = Vec::with_capacity(tag.len() + 2);
    for &c in tag {
        inp.push(F::from_u8(c));
    }
    inp.push(F::from_u32(idx));
    poseidon2_native(0x1402_9999, &inp)
}
