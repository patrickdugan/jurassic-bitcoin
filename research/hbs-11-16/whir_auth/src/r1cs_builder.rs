//! KoalaBear R1CS circuit builder with exact FIPS 180-4 SHA-256 and Poseidon2-24 gadgets.
//!
//! Uses `spartan-whir`'s canonical column layout:
//!   `[witness_0 .. witness_{num_vars-1}, 1, public_0 .. public_{num_io-1}]`.
//!
//! All arithmetic stays well below the KoalaBear prime `p = 2^31 - 2^24 + 1 = 2_130_706_433`.
//! In particular, 32-bit SHA-256 words are added as two 16-bit limbs (`lo16`, `hi16`),
//! where summing up to 6 operands yields `< 6 * 65536 < 2^19 << p`, completely preventing
//! field wraparound.

use std::collections::BTreeMap;

use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{
    default_koalabear_poseidon2_24, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL,
};
use p3_symmetric::Permutation;
use spartan_whir::{engine::F, R1csShape, R1csWitness, SparseMatEntry, SparseMatrix};

pub const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub type PoseidonDigest = [F; 8];
pub type Bit = Linear;
/// LSB-first 8-bit byte: `b[0]` is bit 0 (LSB), `b[7]` is bit 7 (MSB).
pub type ByteBits = [Bit; 8];
/// LSB-first 32-bit word: `w[0]` is bit 0 (LSB), `w[31]` is bit 31 (MSB).
pub type Word32 = [Bit; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Wire {
    One,
    Public(usize),
    Witness(usize),
}

#[derive(Clone, Debug)]
pub struct Linear(pub Vec<(Wire, F)>);

impl Linear {
    pub fn zero() -> Self {
        Self(Vec::new())
    }

    pub fn one() -> Self {
        Self(vec![(Wire::One, F::ONE)])
    }

    pub fn constant(value: F) -> Self {
        if value == F::ZERO {
            Self(Vec::new())
        } else {
            Self(vec![(Wire::One, value)])
        }
    }

    pub fn from_bool(v: bool) -> Self {
        if v { Self::one() } else { Self::zero() }
    }

    pub fn wire(wire: Wire) -> Self {
        Self(vec![(wire, F::ONE)])
    }

    pub fn as_const(&self) -> Option<F> {
        if self.0.is_empty() {
            Some(F::ZERO)
        } else if self.0.len() == 1 && self.0[0].0 == Wire::One {
            Some(self.0[0].1)
        } else {
            None
        }
    }

    pub fn as_const_bool(&self) -> Option<bool> {
        let c = self.as_const()?;
        if c == F::ZERO {
            Some(false)
        } else if c == F::ONE {
            Some(true)
        } else {
            None
        }
    }

    pub fn add(&self, rhs: &Self) -> Self {
        if self.0.is_empty() {
            return rhs.clone();
        }
        if rhs.0.is_empty() {
            return self.clone();
        }
        let mut entries = BTreeMap::new();
        for &(wire, value) in self.0.iter().chain(&rhs.0) {
            *entries.entry(wire).or_insert(F::ZERO) += value;
        }
        Self(
            entries
                .into_iter()
                .filter(|(_, value)| *value != F::ZERO)
                .collect(),
        )
    }

    pub fn scale(&self, scalar: F) -> Self {
        if scalar == F::ZERO || self.0.is_empty() {
            return Self::zero();
        }
        if scalar == F::ONE {
            return self.clone();
        }
        Self(
            self.0
                .iter()
                .map(|&(wire, value)| (wire, value * scalar))
                .filter(|(_, value)| *value != F::ZERO)
                .collect(),
        )
    }

    pub fn sub(&self, rhs: &Self) -> Self {
        self.add(&rhs.scale(-F::ONE))
    }

    pub fn not_bit(&self) -> Self {
        Self::one().sub(self)
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CircuitStats {
    pub constraints: usize,
    pub witness_variables: usize,
    pub public_inputs: usize,
    pub matrix_nonzeros: usize,
    pub sha256_blocks: usize,
    pub poseidon2_permutations: usize,
}

#[derive(Clone, Debug)]
pub struct BuiltCircuit {
    pub shape: R1csShape<F>,
    pub witness: R1csWitness<F>,
    pub public_inputs: Vec<F>,
    pub stats: CircuitStats,
}

pub struct Builder {
    pub public: Vec<F>,
    pub witness: Vec<F>,
    pub constraints: Vec<[Linear; 3]>,
    pub sha256_blocks: usize,
    pub poseidon2_permutations: usize,
    pub record_constraints: bool,
}

impl Builder {
    pub fn new(public: Vec<F>, record_constraints: bool) -> Self {
        Self {
            public,
            witness: Vec::new(),
            constraints: Vec::new(),
            sha256_blocks: 0,
            poseidon2_permutations: 0,
            record_constraints,
        }
    }

    pub fn public_var(&self, idx: usize) -> Linear {
        assert!(idx < self.public.len());
        Linear::wire(Wire::Public(idx))
    }

    pub fn value(&self, linear: &Linear) -> F {
        linear
            .0
            .iter()
            .map(|&(wire, coeff)| {
                coeff
                    * match wire {
                        Wire::One => F::ONE,
                        Wire::Public(i) => self.public[i],
                        Wire::Witness(i) => self.witness[i],
                    }
            })
            .sum()
    }

    pub fn value_u32(&self, linear: &Linear) -> u32 {
        self.value(linear).as_canonical_u32()
    }

    pub fn value_bool(&self, linear: &Linear) -> bool {
        self.value_u32(linear) != 0
    }

    pub fn private(&mut self, value: F) -> Linear {
        let result = Linear::wire(Wire::Witness(self.witness.len()));
        self.witness.push(value);
        result
    }

    pub fn enforce(&mut self, a: Linear, b: Linear, c: Linear) {
        if self.record_constraints {
            self.constraints.push([a, b, c]);
        }
    }

    pub fn equal(&mut self, left: Linear, right: Linear) {
        self.enforce(left, Linear::one(), right);
    }

    pub fn enforce_zero(&mut self, x: Linear) {
        self.enforce(x, Linear::one(), Linear::zero());
    }

    pub fn mul(&mut self, left: Linear, right: Linear) -> Linear {
        if let Some(lc) = left.as_const() {
            return right.scale(lc);
        }
        if let Some(rc) = right.as_const() {
            return left.scale(rc);
        }
        let out = self.private(self.value(&left) * self.value(&right));
        self.enforce(left, right, out.clone());
        out
    }

    pub fn compact(&mut self, expression: Linear) -> Linear {
        if expression.0.len() <= 4 {
            expression
        } else {
            let out = self.private(self.value(&expression));
            self.equal(expression, out.clone());
            out
        }
    }

    pub fn boolean(&mut self, value: bool) -> Bit {
        let bit = self.private(F::from_bool(value));
        self.enforce(bit.clone(), bit.sub(&Linear::one()), Linear::zero());
        bit
    }

    pub fn enforce_boolean(&mut self, bit: &Bit) {
        if bit.as_const_bool().is_some() {
            return;
        }
        self.enforce(bit.clone(), bit.sub(&Linear::one()), Linear::zero());
    }

    /// Constrain `input` to lie in `[0, 2^bits)` and return its LSB-first bits.
    pub fn range_bits(&mut self, input: Linear, bits: usize) -> Vec<Bit> {
        assert!(bits <= 30);
        let val = self.value_u32(&input);
        let mut out = Vec::with_capacity(bits);
        let mut recon = Linear::zero();
        for b in 0..bits {
            let wire = self.boolean(((val >> b) & 1) != 0);
            recon = recon.add(&wire.scale(F::from_u32(1u32 << b)));
            out.push(wire);
        }
        self.equal(input, recon);
        out
    }

    /// Pack LSB-first bits into a single field element (caller ensures `bits.len() <= 30`).
    pub fn pack_bits(&self, bits: &[Bit]) -> Linear {
        assert!(bits.len() <= 30);
        let mut acc = Linear::zero();
        for (i, b) in bits.iter().enumerate() {
            acc = acc.add(&b.scale(F::from_u32(1u32 << i)));
        }
        acc
    }

    /// Allocate a witness byte as 8 boolean bits (LSB-first).
    pub fn private_byte(&mut self, v: u8) -> ByteBits {
        core::array::from_fn(|b| self.boolean(((v >> b) & 1) != 0))
    }

    pub fn const_byte(v: u8) -> ByteBits {
        core::array::from_fn(|b| Linear::from_bool(((v >> b) & 1) != 0))
    }

    pub fn const_word32(v: u32) -> Word32 {
        core::array::from_fn(|b| Linear::from_bool(((v >> b) & 1) != 0))
    }

    /// Allocate a 32-byte digest as 32 bit-decomposed bytes.
    pub fn private_bytes32(&mut self, bytes: &[u8; 32]) -> [ByteBits; 32] {
        core::array::from_fn(|i| self.private_byte(bytes[i]))
    }

    /// Convert a 32-byte array of bit-decomposed bytes into 16 big-endian 16-bit limbs.
    pub fn bytes32_to_limbs16(&self, bytes: &[ByteBits; 32]) -> [Linear; 16] {
        core::array::from_fn(|i| {
            let hi = self.pack_bits(&bytes[2 * i]);
            let lo = self.pack_bits(&bytes[2 * i + 1]);
            lo.add(&hi.scale(F::from_u32(256)))
        })
    }

    /// Decompose 16 big-endian 16-bit limbs (e.g. from mux output) back into 32 bit-decomposed bytes.
    pub fn limbs16_to_bytes32(&mut self, limbs: &[Linear; 16]) -> [ByteBits; 32] {
        let mut out = Vec::with_capacity(32);
        for limb in limbs {
            let bits = self.range_bits(limb.clone(), 16);
            let lo: ByteBits = core::array::from_fn(|k| bits[k].clone());
            let hi: ByteBits = core::array::from_fn(|k| bits[8 + k].clone());
            out.push(hi);
            out.push(lo);
        }
        out.try_into().unwrap()
    }

    /// Compute `if cond { a } else { b } = b + cond * (a - b)`.
    pub fn select(&mut self, cond: &Bit, when_true: &Linear, when_false: &Linear) -> Linear {
        let diff = when_true.sub(when_false);
        let prod = self.mul(cond.clone(), diff);
        when_false.add(&prod)
    }

    /// Bitwise XOR with constant folding: `a + b - 2*a*b`.
    pub fn xor_bit(&mut self, a: &Bit, b: &Bit) -> Bit {
        if let Some(ca) = a.as_const_bool() {
            return if ca { b.not_bit() } else { b.clone() };
        }
        if let Some(cb) = b.as_const_bool() {
            return if cb { a.not_bit() } else { a.clone() };
        }
        let ab = self.mul(a.clone(), b.clone());
        a.add(b).sub(&ab.scale(F::TWO))
    }

    /// Bitwise AND with constant folding.
    pub fn and_bit(&mut self, a: &Bit, b: &Bit) -> Bit {
        if let Some(ca) = a.as_const_bool() {
            return if ca { b.clone() } else { Linear::zero() };
        }
        if let Some(cb) = b.as_const_bool() {
            return if cb { a.clone() } else { Linear::zero() };
        }
        self.mul(a.clone(), b.clone())
    }

    /// Exact `is_zero(x)`: returns boolean `z` constrained so `z == 1` iff `x == 0`.
    pub fn is_zero(&mut self, x: &Linear) -> Bit {
        let xv = self.value(x);
        let (zv, inv_v) = if xv == F::ZERO {
            (F::ONE, F::ZERO)
        } else {
            (F::ZERO, xv.inverse())
        };
        let z = self.private(zv);
        let inv = self.private(inv_v);
        // x * inv = 1 - z
        self.enforce(x.clone(), inv, Linear::one().sub(&z));
        // x * z = 0
        self.enforce(x.clone(), z.clone(), Linear::zero());
        z
    }

    /// Exact unsigned `<` for `bits`-bit values (`bits <= 16`).
    /// Returns boolean `lt` = `(a < b)`.
    /// Since `0 <= a, b < 2^bits`, `a - b + 2^bits` lies in `[1, 2^{bits+1} - 1]`,
    /// and its bit `bits` is `0` iff `a < b`, `1` iff `a >= b`!
    pub fn lt_u16(&mut self, a: &Linear, b: &Linear, bits: usize) -> Bit {
        assert!(bits <= 16);
        let shifted = a.sub(b).add(&Linear::constant(F::from_u32(1u32 << bits)));
        let decomposed = self.range_bits(shifted, bits + 1);
        decomposed[bits].not_bit()
    }

    // =========================================================================
    // Exact FIPS 180-4 SHA-256 in KoalaBear R1CS
    // =========================================================================

    fn rotr32(w: &Word32, n: usize) -> Word32 {
        core::array::from_fn(|i| w[(i + n) % 32].clone())
    }

    fn shr32(w: &Word32, n: usize) -> Word32 {
        core::array::from_fn(|i| {
            if i + n < 32 {
                w[i + n].clone()
            } else {
                Linear::zero()
            }
        })
    }

    fn xor3_32(&mut self, a: &Word32, b: &Word32, c: &Word32) -> Word32 {
        core::array::from_fn(|i| {
            let ab = self.xor_bit(&a[i], &b[i]);
            self.xor_bit(&ab, &c[i])
        })
    }

    /// `Ch(x, y, z) = z + x * (y - z)` — 1 constraint per bit!
    fn ch32(&mut self, x: &Word32, y: &Word32, z: &Word32) -> Word32 {
        core::array::from_fn(|i| {
            let yz = y[i].sub(&z[i]);
            let prod = self.mul(x[i].clone(), yz);
            z[i].add(&prod)
        })
    }

    /// `Maj(x, y, z)`: `x + y + z = 2 * maj + parity` with `maj, parity ∈ {0, 1}`.
    /// Only 2 boolean constraints + 1 linear equality (actually 2 mul constraints if parity = x + y + z - 2*maj)!
    /// Even better: `xy = x*y`, `maj = xy + z*(x + y - 2*xy)` -> 2 constraints per bit (0 if constant)!
    fn maj32(&mut self, x: &Word32, y: &Word32, z: &Word32) -> Word32 {
        core::array::from_fn(|i| {
            let xy = self.and_bit(&x[i], &y[i]);
            let x_xor_y = x[i].add(&y[i]).sub(&xy.scale(F::TWO));
            let z_and = self.mul(z[i].clone(), x_xor_y);
            xy.add(&z_and)
        })
    }

    /// Exact modular 32-bit addition of `words` (plus optional constant `k`) using two 16-bit limbs.
    /// `words.len()` must be `<= 5`.
    fn add32_many(&mut self, words: &[&Word32], k: u32) -> Word32 {
        assert!(!words.is_empty() && words.len() <= 5);
        // Fast path if all words are compile-time constants:
        if let Some(const_sum) = words.iter().try_fold(k, |acc, w| {
            let mut v = 0u32;
            for b in 0..32 {
                let bit = w[b].as_const_bool()?;
                if bit {
                    v |= 1u32 << b;
                }
            }
            Some(acc.wrapping_add(v))
        }) {
            return Self::const_word32(const_sum);
        }

        let max_terms = words.len() + if k != 0 { 1 } else { 0 };
        let carry_bits = if max_terms <= 2 {
            1
        } else if max_terms <= 4 {
            2
        } else {
            3
        };

        // Low 16 bits sum
        let mut lo_expr = Linear::constant(F::from_u32(k & 0xffff));
        for w in words {
            for b in 0..16 {
                lo_expr = lo_expr.add(&w[b].scale(F::from_u32(1u32 << b)));
            }
        }
        let lo_val = self.value_u32(&lo_expr);
        let lo_out = lo_val & 0xffff;
        let carry_lo_val = lo_val >> 16;

        let mut lo_bits = Vec::with_capacity(16);
        let mut lo_recon = Linear::zero();
        for b in 0..16 {
            let bit = self.boolean(((lo_out >> b) & 1) != 0);
            lo_recon = lo_recon.add(&bit.scale(F::from_u32(1u32 << b)));
            lo_bits.push(bit);
        }
        let mut carry_lo_lin = Linear::zero();
        for b in 0..carry_bits {
            let bit = self.boolean(((carry_lo_val >> b) & 1) != 0);
            carry_lo_lin = carry_lo_lin.add(&bit.scale(F::from_u32(1u32 << b)));
        }
        self.equal(
            lo_expr,
            lo_recon.add(&carry_lo_lin.scale(F::from_u32(1u32 << 16))),
        );

        // High 16 bits sum + carry_lo
        let mut hi_expr = Linear::constant(F::from_u32(k >> 16)).add(&carry_lo_lin);
        for w in words {
            for b in 0..16 {
                hi_expr = hi_expr.add(&w[16 + b].scale(F::from_u32(1u32 << b)));
            }
        }
        let hi_val = self.value_u32(&hi_expr);
        let hi_out = hi_val & 0xffff;
        let carry_hi_val = hi_val >> 16;

        let mut hi_bits = Vec::with_capacity(16);
        let mut hi_recon = Linear::zero();
        for b in 0..16 {
            let bit = self.boolean(((hi_out >> b) & 1) != 0);
            hi_recon = hi_recon.add(&bit.scale(F::from_u32(1u32 << b)));
            hi_bits.push(bit);
        }
        let mut carry_hi_lin = Linear::zero();
        for b in 0..carry_bits {
            let bit = self.boolean(((carry_hi_val >> b) & 1) != 0);
            carry_hi_lin = carry_hi_lin.add(&bit.scale(F::from_u32(1u32 << b)));
        }
        self.equal(
            hi_expr,
            hi_recon.add(&carry_hi_lin.scale(F::from_u32(1u32 << 16))),
        );

        let mut all = lo_bits;
        all.extend(hi_bits);
        all.try_into().unwrap()
    }

    pub fn sha256_init_state() -> [Word32; 8] {
        core::array::from_fn(|i| Self::const_word32(SHA256_IV[i]))
    }

    pub fn bytes_be_to_word32(b0: &ByteBits, b1: &ByteBits, b2: &ByteBits, b3: &ByteBits) -> Word32 {
        core::array::from_fn(|i| {
            if i < 8 {
                b3[i].clone()
            } else if i < 16 {
                b2[i - 8].clone()
            } else if i < 24 {
                b1[i - 16].clone()
            } else {
                b0[i - 24].clone()
            }
        })
    }

    pub fn word32_to_bytes_be(w: &Word32) -> [ByteBits; 4] {
        let b3: ByteBits = core::array::from_fn(|i| w[i].clone());
        let b2: ByteBits = core::array::from_fn(|i| w[8 + i].clone());
        let b1: ByteBits = core::array::from_fn(|i| w[16 + i].clone());
        let b0: ByteBits = core::array::from_fn(|i| w[24 + i].clone());
        [b0, b1, b2, b3]
    }

    pub fn sha256_compress(&mut self, iv: &[Word32; 8], block: &[Word32; 16]) -> [Word32; 8] {
        self.sha256_blocks += 1;
        let mut w: Vec<Word32> = Vec::with_capacity(64);
        w.extend(block.iter().cloned());
        for i in 16..64 {
            let s0 = self.xor3_32(
                &Self::rotr32(&w[i - 15], 7),
                &Self::rotr32(&w[i - 15], 18),
                &Self::shr32(&w[i - 15], 3),
            );
            let s1 = self.xor3_32(
                &Self::rotr32(&w[i - 2], 17),
                &Self::rotr32(&w[i - 2], 19),
                &Self::shr32(&w[i - 2], 10),
            );
            let wi = self.add32_many(&[&w[i - 16], &s0, &w[i - 7], &s1], 0);
            w.push(wi);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = iv.clone();
        for i in 0..64 {
            let big_s1 = self.xor3_32(
                &Self::rotr32(&e, 6),
                &Self::rotr32(&e, 11),
                &Self::rotr32(&e, 25),
            );
            let ch = self.ch32(&e, &f, &g);
            let temp1 = self.add32_many(&[&h, &big_s1, &ch, &w[i]], SHA256_K[i]);

            let big_s0 = self.xor3_32(
                &Self::rotr32(&a, 2),
                &Self::rotr32(&a, 13),
                &Self::rotr32(&a, 22),
            );
            let maj = self.maj32(&a, &b, &c);
            let temp2 = self.add32_many(&[&big_s0, &maj], 0);

            h = g;
            g = f;
            f = e;
            e = self.add32_many(&[&d, &temp1], 0);
            d = c;
            c = b;
            b = a;
            a = self.add32_many(&[&temp1, &temp2], 0);
        }

        let out_raw = [a, b, c, d, e, f, g, h];
        core::array::from_fn(|i| self.add32_many(&[&iv[i], &out_raw[i]], 0))
    }

    /// Compress `chunks` of exact 64-byte blocks starting from `state`.
    pub fn sha256_update_blocks(&mut self, mut state: [Word32; 8], full_blocks: &[ByteBits]) -> [Word32; 8] {
        assert_eq!(full_blocks.len() % 64, 0);
        for chunk in full_blocks.chunks_exact(64) {
            let words: [Word32; 16] = core::array::from_fn(|j| {
                Self::bytes_be_to_word32(
                    &chunk[4 * j],
                    &chunk[4 * j + 1],
                    &chunk[4 * j + 2],
                    &chunk[4 * j + 3],
                )
            });
            state = self.sha256_compress(&state, &words);
        }
        state
    }

    /// Finish FIPS 180-4 SHA-256 given intermediate `state`, `remaining_bytes`, and `total_msg_len_bytes`.
    pub fn sha256_finalize_from_state(
        &mut self,
        state: [Word32; 8],
        remaining_bytes: &[ByteBits],
        total_msg_len_bytes: usize,
    ) -> [ByteBits; 32] {
        let mut padded: Vec<ByteBits> = remaining_bytes.to_vec();
        padded.push(Self::const_byte(0x80));
        while (padded.len() % 64) != 56 {
            padded.push(Self::const_byte(0x00));
        }
        let bit_len = (total_msg_len_bytes as u64) * 8;
        for byte in bit_len.to_be_bytes() {
            padded.push(Self::const_byte(byte));
        }
        let final_state = self.sha256_update_blocks(state, &padded);
        let mut digest = Vec::with_capacity(32);
        for w in &final_state {
            digest.extend(Self::word32_to_bytes_be(w));
        }
        digest.try_into().unwrap()
    }

    /// Full FIPS 180-4 SHA-256 over arbitrary fixed-length byte array.
    pub fn sha256_bytes(&mut self, msg: &[ByteBits]) -> [ByteBits; 32] {
        self.sha256_finalize_from_state(Self::sha256_init_state(), msg, msg.len())
    }

    // =========================================================================
    // Exact KoalaBear Poseidon2-24 (matches p3_koala_bear::default_koalabear_poseidon2_24)
    // =========================================================================

    fn cube(&mut self, value: Linear) -> Linear {
        let sq = self.mul(value.clone(), value.clone());
        self.mul(sq, value)
    }

    fn p2_external_layer(&mut self, state: &mut [Linear; 24]) {
        let matrix = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
        for chunk in state.chunks_exact_mut(4) {
            let prev = chunk.to_vec();
            for row in 0..4 {
                let expr = (0..4).fold(Linear::zero(), |acc, col| {
                    acc.add(&prev[col].scale(F::from_u32(matrix[row][col])))
                });
                chunk[row] = self.compact(expr);
            }
        }
        let sums: [Linear; 4] = core::array::from_fn(|col| {
            let sum = (0..24)
                .step_by(4)
                .fold(Linear::zero(), |acc, row| acc.add(&state[row + col]));
            self.compact(sum)
        });
        for i in 0..24 {
            state[i] = self.compact(state[i].add(&sums[i % 4]));
        }
    }

    pub fn poseidon2_permute(&mut self, state: &mut [Linear; 24]) {
        self.poseidon2_permutations += 1;
        self.p2_external_layer(state);
        for constants in KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL {
            for i in 0..24 {
                state[i] = self.cube(state[i].add(&Linear::constant(constants[i])));
            }
            self.p2_external_layer(state);
        }
        let half = F::TWO.inverse();
        let diagonal = [
            -F::TWO,
            F::ONE,
            F::TWO,
            half,
            F::from_u32(3),
            F::from_u32(4),
            -half,
            -F::from_u32(3),
            -F::from_u32(4),
            half.exp_u64(8),
            half.exp_u64(2),
            half.exp_u64(3),
            half.exp_u64(4),
            half.exp_u64(5),
            half.exp_u64(6),
            half.exp_u64(24),
            -half.exp_u64(8),
            -half.exp_u64(3),
            -half.exp_u64(4),
            -half.exp_u64(5),
            -half.exp_u64(6),
            -half.exp_u64(7),
            -half.exp_u64(9),
            -half.exp_u64(24),
        ];
        for constant in KOALABEAR_POSEIDON2_RC_24_INTERNAL {
            state[0] = self.cube(state[0].add(&Linear::constant(constant)));
            let sum = self.compact(
                state
                    .iter()
                    .fold(Linear::zero(), |acc, value| acc.add(value)),
            );
            for i in 0..24 {
                state[i] = self.compact(sum.add(&state[i].scale(diagonal[i])));
            }
        }
        for constants in KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL {
            for i in 0..24 {
                state[i] = self.cube(state[i].add(&Linear::constant(constants[i])));
            }
            self.p2_external_layer(state);
        }
    }

    pub fn poseidon2_hash(&mut self, domain: u32, input: &[Linear]) -> [Linear; 8] {
        let mut state: [Linear; 24] = core::array::from_fn(|_| Linear::zero());
        state[16] = Linear::constant(F::from_u32(domain));
        state[17] = Linear::constant(F::from_usize(input.len()));
        state[18] = Linear::one();
        for block in input.chunks(16) {
            for (target, value) in state.iter_mut().zip(block) {
                *target = target.add(value);
            }
            self.poseidon2_permute(&mut state);
        }
        if input.is_empty() {
            self.poseidon2_permute(&mut state);
        }
        core::array::from_fn(|i| state[i].clone())
    }

    pub fn finish(self) -> BuiltCircuit {
        let num_vars = self.witness.len();
        let num_io = self.public.len();
        let num_cons = self.constraints.len();
        let mut matrices: [SparseMatrix<F>; 3] = core::array::from_fn(|_| SparseMatrix {
            num_rows: num_cons,
            num_cols: num_vars + 1 + num_io,
            entries: Vec::new(),
        });
        for (row, constraint) in self.constraints.into_iter().enumerate() {
            for (matrix, expression) in matrices.iter_mut().zip(constraint) {
                matrix
                    .entries
                    .extend(expression.0.into_iter().map(|(wire, val)| SparseMatEntry {
                        row,
                        col: match wire {
                            Wire::One => num_vars,
                            Wire::Public(i) => num_vars + 1 + i,
                            Wire::Witness(i) => i,
                        },
                        val,
                    }));
            }
        }
        let stats = CircuitStats {
            constraints: num_cons,
            witness_variables: num_vars,
            public_inputs: num_io,
            matrix_nonzeros: matrices.iter().map(SparseMatrix::nnz).sum(),
            sha256_blocks: self.sha256_blocks,
            poseidon2_permutations: self.poseidon2_permutations,
        };
        let [a, b, c] = matrices;
        BuiltCircuit {
            shape: R1csShape {
                num_cons,
                num_vars,
                num_io,
                a,
                b,
                c,
            },
            witness: R1csWitness { w: self.witness },
            public_inputs: self.public,
            stats,
        }
    }
}

/// Native reference Poseidon2-24 sponge matching `Builder::poseidon2_hash` bit-for-bit.
pub fn poseidon2_native(domain: u32, input: &[F]) -> PoseidonDigest {
    let mut state = [F::ZERO; 24];
    state[16] = F::from_u32(domain);
    state[17] = F::from_usize(input.len());
    state[18] = F::ONE;
    let perm = default_koalabear_poseidon2_24();
    for block in input.chunks(16) {
        for (t, v) in state.iter_mut().zip(block) {
            *t += *v;
        }
        perm.permute_mut(&mut state);
    }
    if input.is_empty() {
        perm.permute_mut(&mut state);
    }
    state[..8].try_into().unwrap()
}

/// Fast local R1CS satisfaction check (`A z ∘ B z == C z`).
pub fn is_r1cs_satisfied(shape: &R1csShape<F>, witness: &R1csWitness<F>, public_inputs: &[F]) -> bool {
    if witness.w.len() != shape.num_vars || public_inputs.len() != shape.num_io {
        return false;
    }
    let mut z = Vec::with_capacity(shape.num_vars + 1 + shape.num_io);
    z.extend_from_slice(&witness.w);
    z.push(F::ONE);
    z.extend_from_slice(public_inputs);
    let eval = |m: &SparseMatrix<F>| -> Vec<F> {
        let mut out = vec![F::ZERO; m.num_rows];
        for e in &m.entries {
            out[e.row] += e.val * z[e.col];
        }
        out
    };
    let az = eval(&shape.a);
    let bz = eval(&shape.b);
    let cz = eval(&shape.c);
    (0..shape.num_cons).all(|r| az[r] * bz[r] == cz[r])
}

pub fn bytes32_to_limbs16_native(bytes: &[u8; 32]) -> [F; 16] {
    core::array::from_fn(|i| {
        let v = u16::from_be_bytes([bytes[2 * i], bytes[2 * i + 1]]);
        F::from_u16(v)
    })
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
