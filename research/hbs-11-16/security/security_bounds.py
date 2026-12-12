#!/usr/bin/env python3
"""Explicit classical ROM and adaptive multi-user QROM security bounds for HBS-12.

Evaluates direct-rank and grinding stateful hash-based signature profiles
(SHRINCS WOTS+C / FXMSS stateful branch and optional SLH-DSA stateless fallback)
using exact integer arithmetic and 120-digit Decimal bounds (no float handwaving
for tail bounds or security advantages).

Key mathematical conventions (revised after independent cryptanalytic audit):
  - Game 1 (Classical ROM):
      * Tight direct-ROM WOTS+C chain bound 2*(q_h+1)/N_B via chronological
        distinct-tweak first-hit induction; conservative modular black-box WOTS+
        bound (L_max+1)*(q_h+1)/N_B.
      * Multi-user PK.seed collision strict bound U(U-1)/(2*N_seed) vs
        multiplicity-2 refined bound C(U,3)/N_seed^2 with mu=2 tweak factor.
      * Stateless hybrid ITSR bound using multi-user FORS expectation upper bound
        min(U, Q_sl_tot/Q_sl) * eps_FORS_1(Q_sl) with (q_h+1) queries, distinct-(u,M)
        deterministic PRF_msg_sl pre-query term (separately logging the hedged
        repeat-message Q_sl*q_h/N_R obstacle), and 256-bit H_msg_sl inner collision.
  - Game 2 (Adaptive Multi-User QROM):
      * Exact squared-amplitude O2H / compressed-oracle bound:
          Adv(q_h) <= eps_kg + (alpha * q_h + beta * sqrt(q_h) + gamma)^2
        preserving ALL O2H multiplicative factors and cross terms (never dropping
        the factor of 2 on P_4 or cross terms between P_4, PRF, R, and chain hops).
      * Tight adaptive direct-QROM includes adaptive compressed-oracle chain
        suffix-reprogramming amplitude Delta_chain = 2*sqrt(mu*Q_tot*q_h/N_B).
      * Conservative modular WOTS+ chain-hybrid QROM uses the provable sequential
        one-sided search O2H bound Delta_chain_mod = 2*(L_max-1)*q_h*sqrt(mu/N_B),
        which squares to O(mu * L_max^2 * q_h^2 / N_B) (quadratic in L_max).
  - NIST MAXDEPTH (Zalka parallel-Grover model):
      * Solves the FULL depth-capped amplitude equation including eps_kg and the
        unattenuated linear adaptive-reprogramming term beta*sqrt(q_tot):
          eps_kg + (alpha*sqrt(q_tot*min(q_tot, q_ser)) + beta*sqrt(q_tot) + gamma)^2 = 1.
      * Separately reports pure single-target SHA-256 parallel-Grover attack cost
        (apples-to-apples vs AES-128 Jaques et al. 2020) alongside the Theorem 2
        proof-bound ceilings.

Scope notice:
  - Analytical reduction bounds under explicit ROM/QROM assumptions and the
    at-most-once leaf-use invariant.
  - Strictly separates functional checks, combinatorial capacity, availability,
    classical ROM security, QROM query security, and NIST MAXDEPTH gate models.
  - Does NOT grant production security qualification.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from decimal import Decimal, ROUND_CEILING, ROUND_FLOOR, getcontext
from functools import lru_cache
from math import comb
from pathlib import Path
from typing import Any

# High-precision Decimal arithmetic (120 significant digits) for exact tail and
# advantage bounds without float64 underflow.
getcontext().prec = 120
LN2 = Decimal(2).ln()
ZERO = Decimal(0)
ONE = Decimal(1)
HALF = Decimal("0.5")


def ceildiv(a: int, b: int) -> int:
    assert a >= 0 and b > 0
    return (a + b - 1) // b


def dec_pow2(exp: int) -> Decimal:
    """Exact Decimal representation of 2**exp for integer exp (positive or negative)."""
    if exp >= 0:
        return Decimal(1 << exp)
    return ONE / Decimal(1 << (-exp))


def dec_log2(x: Decimal) -> Decimal:
    """High-precision log2(x) for positive Decimal x."""
    assert x > ZERO
    return x.ln() / LN2


def dec_neg_log2_capped(x: Decimal, cap: Decimal = Decimal("999.0")) -> float:
    """Return -log2(x) as a rounded float (5 decimals), capped at `cap` if x == 0."""
    if x <= ZERO:
        return float(cap)
    if x >= ONE:
        return 0.0
    val = -dec_log2(x)
    if val > cap:
        return float(cap)
    return float(round(val, 5))


def dec_sci(x: Decimal) -> str:
    """Deterministic scientific notation string for Decimal values."""
    if x == ZERO:
        return "0"
    return f"{x:.6e}"


# ---------------------------------------------------------------------------
# 1. Exact Combinatorial Capacity Engine (scd.py DP + study.py inclusion-excl)
# ---------------------------------------------------------------------------


def balanced_caps(n: int, total: int) -> tuple[int, ...]:
    """Balanced chain caps a_i (maximum chain index, radix r_i = a_i + 1)."""
    assert n >= 1 and total >= 0
    q, r = divmod(total, n)
    return (q,) * (n - r) + (q + 1,) * r


def scd_coefficient(caps: tuple[int, ...], rank: int) -> int:
    """Exact sliding-window DP from scd.py; cap is maximum index, not radix."""
    if rank < 0 or rank > sum(caps):
        return 0
    row = [1] + [0] * rank
    for cap in caps:
        nxt = []
        window = 0
        for j in range(rank + 1):
            window += row[j]
            if j > cap:
                window -= row[j - cap - 1]
            nxt.append(window)
        row = nxt
    return row[rank]


@lru_cache(maxsize=65536)
def joint_capacity(n: int, sign: int, verify: int) -> int:
    """Exact A(n, S, V) via grouped inclusion-exclusion (O(n^2), independent of S, V)."""
    assert n >= 1 and sign >= 0 and verify >= 0
    a, k = divmod(sign + verify, n)
    m = min(sign, verify)
    return sum(
        ((-1) ** (i + j))
        * comb(n - k, i)
        * comb(k, j)
        * comb(m - i * (a + 1) - j * (a + 2) + n - 1, n - 1)
        for i in range(min(n - k, m // (a + 1)) + 1)
        for j in range(min(k, (m - i * (a + 1)) // (a + 2)) + 1)
    )


def uniform_coeff(n: int, radix: int, rank: int) -> int:
    """Exact [z^rank] (1 + ... + z^(radix-1))^n."""
    if rank < 0 or rank > n * (radix - 1):
        return 0
    if n == 0:
        return int(rank == 0)
    return sum(
        ((-1) ** j) * comb(n, j) * comb(rank - j * radix + n - 1, n - 1)
        for j in range(min(n, rank // radix) + 1)
    )


def padded_codebook(width_bits: int, label_bits: int = 128) -> dict[str, int]:
    """Exact padded constant-sum codebook parameters (matching frontier.py)."""
    r = 1 << width_bits
    n = ceildiv(label_bits, width_bits)
    step = 1 << (n * width_bits - label_bits)
    cap = n * (r - 1)
    sign = (cap + 2 - step) // 2
    verify = cap - sign
    count = sum(
        uniform_coeff(n - 1, r, sign - d) for d in range(0, r, step)
    )
    return {
        "width_bits": width_bits,
        "chains": n,
        "radix": r,
        "step": step,
        "links": cap,
        "sign": sign,
        "verify": verify,
        "l_max": r - 1,
        "count": count,
    }


def min_sign_for_target(n: int, verify: int, target: int) -> int | None:
    """Exact minimum signing budget S such that A(n, S, verify) >= target."""
    if comb(n - 1 + verify, n - 1) < target:
        return None
    lo, hi = -1, n * verify
    while joint_capacity(n, hi, verify) < target:
        lo = hi
        hi *= 2
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if joint_capacity(n, mid, verify) >= target:
            hi = mid
        else:
            lo = mid
    assert joint_capacity(n, hi, verify) >= target
    assert hi == 0 or joint_capacity(n, hi - 1, verify) < target
    return hi


def min_symmetric_for_target(n: int, target: int) -> tuple[int, int, int, int, int]:
    """Minimum total links T = S + V (with V = T//2, S = T - V) attaining A >= target.

    Returns (T, S, V, L_max, capacity).
    """
    lo, hi = 0, 1
    while joint_capacity(n, hi - hi // 2, hi // 2) < target:
        lo = hi
        hi *= 2
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if joint_capacity(n, mid - mid // 2, mid // 2) >= target:
            hi = mid
        else:
            lo = mid
    v = hi // 2
    s = hi - v
    caps = balanced_caps(n, hi)
    cap_val = joint_capacity(n, s, v)
    assert cap_val >= target
    prev_v = (hi - 1) // 2
    prev_s = (hi - 1) - prev_v
    assert hi == 0 or joint_capacity(n, prev_s, prev_v) < target
    return hi, s, v, max(caps), cap_val


# ---------------------------------------------------------------------------
# 2. Exact Availability / Grinding Failure Bounds (strictly separate from security)
# ---------------------------------------------------------------------------


def failure_upper_scaled_int(accepted: int, domain: int, counter_bits: int, scale_bits: int = 256) -> int:
    """Directed upward-rounded integer upper bound on (1 - accepted/domain)^(2^counter_bits) * 2^scale_bits.

    For domain = 2^128 and scale_bits = 256, matches frontier.py's tail(valid, counter_bits) exactly.
    """
    assert 0 <= accepted <= domain and domain > 0
    if accepted == domain:
        return 0
    if counter_bits == 0:
        scale = 1 << scale_bits
        return ((domain - accepted) * scale + domain - 1) // domain
    scale = 1 << scale_bits
    a = ((domain - accepted) * scale + domain - 1) // domain
    for _ in range(counter_bits):
        a = (a * a + scale - 1) // scale
    return a


def failure_prob_exact_upper(accepted: int, domain: int, counter_bits: int) -> dict[str, Any]:
    """Exact availability analysis for single signature and 2^40 lifetime requests."""
    if accepted >= domain:
        return {
            "p_accept": "1",
            "mean_trials": "1",
            "counter_bits": counter_bits,
            "single_sig_fail_upper": "0",
            "single_sig_fail_neg_log2": None,
            "scaled_2pow256_upper": 0,
            "lifetime_2pow40_fail_upper": "0",
            "lifetime_2pow40_ok_2pow_neg128": True,
        }
    p_acc = Decimal(accepted) / Decimal(domain)
    mean_trials = Decimal(domain) / Decimal(accepted)
    trials = 1 << counter_bits

    # Exact binary squaring of (domain - accepted) / domain with directed ROUND_CEILING.
    ctx_up = getcontext().copy()
    ctx_up.prec = 120
    ctx_up.rounding = ROUND_CEILING
    q_fail = ctx_up.divide(Decimal(domain - accepted), Decimal(domain))
    fail_1 = q_fail
    for _ in range(counter_bits):
        fail_1 = ctx_up.multiply(fail_1, fail_1)

    # Conservative lower bound on -log2((1 - p)^L) using directed ROUND_FLOOR.
    ctx_dn = getcontext().copy()
    ctx_dn.prec = 120
    ctx_dn.rounding = ROUND_FLOOR
    neg_log2_raw = -Decimal(trials) * (ONE - p_acc).ln() / LN2
    neg_log2_floor = neg_log2_raw.quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)

    scaled_256 = failure_upper_scaled_int(accepted, domain, counter_bits, 256)
    life_40 = ctx_up.multiply(Decimal(1 << 40), fail_1)
    return {
        "p_accept": dec_sci(p_acc),
        "mean_trials": str(round(mean_trials, 6)),
        "counter_bits": counter_bits,
        "single_sig_fail_upper": dec_sci(fail_1),
        "single_sig_fail_neg_log2": float(neg_log2_floor),
        "scaled_2pow256_upper": scaled_256,
        "lifetime_2pow40_fail_upper": dec_sci(life_40),
        "lifetime_2pow40_ok_2pow_neg128": scaled_256 <= (1 << 88),
    }


# ---------------------------------------------------------------------------
# 3. Exact Stateless FORS Hit Probability (Single-User & Multi-User Max Bound)
# ---------------------------------------------------------------------------


@lru_cache(maxsize=256)
def fors_per_query_hit_upper(q_sl: int, h_sl: int = 45, k_fors: int = 10, a_fors: int = 13, r_max: int = 96) -> Decimal:
    """Exact upper bound on E_{r ~ Bin(q_sl, 2^-h_sl)}[(1 - (1 - 2^-a)^r)^k].

    Uses exact iterative binomial terms up to eff_rmax plus a provable geometric-series
    upper bound on the r > eff_rmax tail (valid whenever next_ratio < 1).
    """
    if q_sl <= 0:
        return ZERO
    p = dec_pow2(-h_sl)
    one_minus_p = ONE - p
    q_leaf = dec_pow2(-a_fors)
    one_minus_q = ONE - q_leaf
    ratio_base = p / one_minus_p

    mean_r = int(Decimal(q_sl) * p)
    eff_rmax = max(r_max, 2 * mean_r + 64)
    limit = min(q_sl, eff_rmax)

    prob = one_minus_p ** q_sl
    total = ZERO
    for r in range(1, limit + 1):
        prob = prob * Decimal(q_sl - r + 1) / Decimal(r) * ratio_base
        leaf_hit = (ONE - (one_minus_q ** r)) ** k_fors
        total += prob * leaf_hit

    tail = ZERO
    if limit < q_sl:
        next_ratio = Decimal(q_sl - limit) / Decimal(limit + 1) * ratio_base
        assert next_ratio < ONE, "r_max too small for geometric tail bound"
        tail = prob * next_ratio / (ONE - next_ratio)

    return total + tail


def fors_multi_user_max_upper(
    users: int,
    q_sl_per_user: int,
    q_sl_tot: int,
    h_sl: int = 45,
    k_fors: int = 10,
    a_fors: int = 13,
) -> tuple[Decimal, Decimal, Decimal]:
    """Provable upper bound on E[max_{u <= U} eps_hat_u] across U users with q_u <= Q_sl, sum q_u <= Q_sl_tot.

    Proof:
      E[max_u eps_hat_u] <= E[sum_u eps_hat_u] = sum_u eps_FORS_1(q_u)
                         <= min(U, Q_sl_tot / Q_sl) * eps_FORS_1(Q_sl),
    using convexity of eps_FORS_1(q) with eps_FORS_1(0) = 0 on 0 <= q <= Q_sl <= 2^40.
    Returns (eps_single, active_user_factor, eps_multi_user_max).
    """
    if q_sl_per_user <= 0 or q_sl_tot <= 0 or users <= 0:
        return ZERO, ZERO, ZERO
    eps_single = fors_per_query_hit_upper(q_sl_per_user, h_sl, k_fors, a_fors)
    active_factor = min(Decimal(users), Decimal(q_sl_tot) / Decimal(q_sl_per_user))
    assert active_factor >= ONE
    return eps_single, active_factor, active_factor * eps_single


# ---------------------------------------------------------------------------
# 4. Profile & Exposure Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProfileSpec:
    name: str
    mode: str  # "direct" | "threshold" | "padded"
    chains: int
    sign_links: int
    verify_links: int
    l_max: int
    codebook_size: int
    label_bits: int
    counter_bytes: int
    node_bytes: int
    pk_seed_bytes: int
    sk_bytes: int
    rand_bytes: int
    md_bytes: int = 32
    default_depth: int = 4
    # Stateless SHRINCS fallback branch parameters (when hybrid verifier enabled)
    sl_node_bytes: int = 16
    sl_layers: int = 5
    sl_h_total: int = 45
    sl_k_fors: int = 10
    sl_a_fors: int = 13
    sl_l_max: int = 15

    @property
    def domain_size(self) -> int:
        return 1 << self.label_bits

    @property
    def accepted_size(self) -> int:
        return min(self.domain_size, self.codebook_size)

    def wire_bytes(self, depth: int | None = None) -> int:
        h = self.default_depth if depth is None else depth
        idx_bytes = ceildiv(min(h, 64), 8)
        return 1 + self.rand_bytes + idx_bytes + self.counter_bytes + self.node_bytes * (self.chains + h)

    def pk_bytes(self, hybrid: bool = True) -> int:
        return self.pk_seed_bytes + (self.node_bytes + self.sl_node_bytes if hybrid else self.node_bytes)

    def expected_valid_counters(self) -> Decimal:
        if self.mode == "direct":
            return ONE
        return Decimal(1 << (8 * self.counter_bytes)) * Decimal(self.accepted_size) / Decimal(self.domain_size)


@dataclass(frozen=True)
class ExposureRegime:
    name: str
    users: int
    q_s_per_user: int
    q_tot: int
    tree_depth: int
    q_sl_per_user: int  # Stateless fallback signatures per user (when hybrid active)
    q_sl_tot: int


# ---------------------------------------------------------------------------
# 5. Keygen Hygiene & Exact Effective-Bit Solvers
# ---------------------------------------------------------------------------


def pk_seed_collision_upper(users: int, pk_seed_bytes: int) -> Decimal:
    """Exact birthday upper bound U(U-1) / (2 * 2^(8*n_seed))."""
    if users <= 1:
        return ZERO
    return Decimal(users * (users - 1)) / dec_pow2(8 * pk_seed_bytes + 1)


def pk_seed_mu3_upper(users: int, pk_seed_bytes: int) -> Decimal:
    """Upper bound C(U, 3) / 2^(16*n_seed) on any 3-way PK.seed collision."""
    if users < 3:
        return ZERO
    return Decimal(users * (users - 1) * (users - 2)) / (Decimal(6) * dec_pow2(16 * pk_seed_bytes))


def pk_seed_domain_overlap_upper(users: int, pk_seed_bytes: int, rand_bytes: int, node_bytes: int) -> Decimal:
    """Upper bound on honest (pk_seed, sf_root/sl_root) colliding with any of the 5 constant
    block-0 pads (0x00, 0x36, 0x5C, 0xC9, 0xA3) in H_msg_sf/H_msg_sl inner hashes.

    Uses SHA-256 block size (64 B) for native SHA-256 tiers (<= 32 B) and SHA-512/SHAKE256
    block size (128 B) for >32 B XOF/wide-hash parameter sets.
    In H_msg_sf inner: bytes [0, n_R) = R, [n_R, n_R+n_seed) = pk_seed, [n_R+n_seed, n_R+n_seed+n_B) = sf_root.
    The constant pad occupies bytes [n_seed, block_bytes) of block 0, so the random (pk_seed, sf_root)
    bytes constrained by the constant pad span [max(n_seed, n_R), min(block_bytes, n_R + n_seed + n_B)).
    """
    block_bytes = 64 if max(pk_seed_bytes, rand_bytes, node_bytes) <= 32 else 128
    overlap_bytes = max(0, min(block_bytes, rand_bytes + pk_seed_bytes + node_bytes) - max(pk_seed_bytes, rand_bytes))
    assert overlap_bytes >= 32, f"unexpected small domain overlap window: {overlap_bytes} B"
    return Decimal(5 * users) * dec_pow2(-8 * overlap_bytes)


def solve_effective_bits_linear(c0: Decimal, c1: Decimal, target_adv: Decimal = HALF) -> dict[str, float]:
    """For Adv(q) = c0 + c1 * q (classical ROM), compute exact lambda_break and lambda_bit.

    - lambda_break_half = log2(q*) where Adv(q*) = target_adv (0.0 if c0 >= target_adv).
    - lambda_bit_mw     = inf_{q >= 1} log2(q / (c0 + c1*q)) = -log2(c0 + c1).
    - lambda_query_slope = -log2(c1) (pure per-query slope, removing the q=1 constant offset).
    """
    if c0 >= target_adv:
        lam_break = 0.0
    elif c1 <= ZERO:
        lam_break = 999.0
    else:
        q_star = (target_adv - c0) / c1
        lam_break = float(round(dec_log2(q_star), 4)) if q_star >= ONE else 0.0

    adv_at_1 = c0 + c1
    lam_bit = dec_neg_log2_capped(adv_at_1)
    lam_query_only = dec_neg_log2_capped(c1)
    return {
        "lambda_break_half": lam_break,
        "lambda_bit_mw": lam_bit,
        "lambda_query_slope": lam_query_only,
    }


def solve_effective_bits_amplitude(
    eps_kg: Decimal,
    alpha: Decimal,
    beta: Decimal,
    gamma: Decimal,
    target_adv: Decimal = HALF,
) -> dict[str, float]:
    """For the exact QROM squared-amplitude bound
        F(q) = eps_kg + (alpha * q + beta * sqrt(q) + gamma)^2,
    compute exact closed-form lambda_break_half, lambda_break_one, and Micciancio-Walter lambda_bit_mw.

    Setting u = sqrt(q) >= 1:
      - F(u^2) = tau  <=>  alpha * u^2 + beta * u + (gamma - sqrt(tau - eps_kg)) = 0.
      - F(u^2) / u^2 = eps_kg / u^2 + (alpha * u + beta + gamma / u)^2 is strictly convex
        on u > 0, so its maximum on [1, u_1] (hence minimum of log2(q / F(q))) ALWAYS occurs
        at an endpoint: u = 1 (q = 1) or u = u_1 (F(q_1) = 1).
    """
    def solve_q(rhs: Decimal) -> Decimal:
        if eps_kg >= rhs:
            return ZERO
        rem = (rhs - eps_kg).sqrt()
        if gamma >= rem:
            return ZERO
        rhs_u = rem - gamma
        if alpha <= ZERO:
            return (rhs_u / beta) ** 2 if beta > ZERO else dec_pow2(999)
        disc = beta * beta + Decimal(4) * alpha * rhs_u
        u = (-beta + disc.sqrt()) / (Decimal(2) * alpha)
        return u * u if u > ZERO else ZERO

    q_half = solve_q(target_adv)
    q_one = solve_q(ONE)

    lam_break = float(round(dec_log2(q_half), 4)) if q_half >= ONE else 0.0
    lam_one = float(round(dec_log2(q_one), 4)) if q_one >= ONE else 0.0

    adv_at_1 = eps_kg + (alpha + beta + gamma) ** 2
    bit_at_1 = dec_neg_log2_capped(adv_at_1)
    lam_bit = min(bit_at_1, lam_one) if q_one >= ONE else bit_at_1
    lam_grover_slope = float(round(-dec_log2(alpha), 4)) if alpha > ZERO else 999.0
    return {
        "lambda_break_half": lam_break,
        "lambda_break_one": lam_one,
        "lambda_bit_mw": float(round(lam_bit, 4)),
        "lambda_grover_slope": lam_grover_slope,
    }


def eval_amplitude_bound(eps_kg: Decimal, alpha: Decimal, beta: Decimal, gamma: Decimal, q_h: int) -> Decimal:
    """Evaluate min(1, eps_kg + (alpha * q_h + beta * sqrt(q_h) + gamma)^2)."""
    qh_d = Decimal(q_h)
    amp = alpha * qh_d + beta * qh_d.sqrt() + gamma
    return min(ONE, eps_kg + amp * amp)


# ---------------------------------------------------------------------------
# 6. Game 1 (Classical ROM) & Game 2 (Adaptive Multi-User QROM) Evaluators
# ---------------------------------------------------------------------------


def evaluate_classical_rom(
    prof: ProfileSpec,
    exp: ExposureRegime,
    q_h: int,
    *,
    hybrid_stateless: bool = False,
) -> dict[str, Any]:
    """Game 1: Exact classical ROM multi-user adaptive EUF-CMA & SUF-CMA bounds."""
    n_sk_inv = dec_pow2(-8 * prof.sk_bytes)
    n_r_inv = dec_pow2(-8 * prof.rand_bytes)
    n_node_inv = dec_pow2(-8 * prof.node_bytes)
    n_md_inv = dec_pow2(-8 * prof.md_bytes)
    n_label_inv = dec_pow2(-prof.label_bits)
    a_inv = ONE / Decimal(prof.accepted_size)
    sha256_inv = dec_pow2(-256)

    qh_d = Decimal(q_h)
    qh1_d = Decimal(q_h + 1)

    # Constant (q_h-independent) multi-user keygen terms
    t_pkseed_strict = pk_seed_collision_upper(exp.users, prof.pk_seed_bytes)
    t_pkseed_domain = pk_seed_domain_overlap_upper(exp.users, prof.pk_seed_bytes, prof.rand_bytes, prof.node_bytes)
    t_pkseed_mu3 = pk_seed_mu3_upper(exp.users, prof.pk_seed_bytes)

    # [M1] Outer HMAC inner-digest separation term (PRF_msg_sf outer lacks pk_seed_u)
    t_prf_outer_sep = Decimal(exp.q_tot) * n_sk_inv * sha256_inv

    # Linear-in-q_h terms (distinct tweaks across users/leaves/nodes)
    t_prf_sk = qh_d * n_sk_inv
    t_prf_msg = qh_d * n_sk_inv
    t_rand_tight = qh_d * n_r_inv
    t_rand_cons = Decimal(exp.q_tot) * qh_d * n_r_inv

    t_f_tight = Decimal(2) * qh1_d * n_node_inv  # Chronological direct-ROM DM-PRE + DM-SPR
    t_f_modular = Decimal(prof.l_max + 1) * qh1_d * n_node_inv  # Modular black-box WOTS+
    t_tsf = qh1_d * n_node_inv
    t_h_merkle = qh1_d * n_node_inv
    t_h_msg_sf = qh1_d * n_md_inv
    t_h_grind_raw = qh1_d * n_label_inv
    t_h_grind_codebook = qh1_d * a_inv  # Codebook-only / modulo-biased comparison

    # [C4] Optional stateless fallback branch: ITSR with multi-user FORS max bound,
    # (q_h + 1) verifier query, deterministic PRF_msg_sl distinct-(u,M) pre-query term,
    # 256-bit H_msg_sl inner collision, and separate hedged repeat-message obstacle.
    if hybrid_stateless:
        eps_fors_1, fors_mu_factor, eps_fors_mu = fors_multi_user_max_upper(
            exp.users, exp.q_sl_per_user, exp.q_sl_tot, prof.sl_h_total, prof.sl_k_fors, prof.sl_a_fors
        )
        n_sl_inv = dec_pow2(-8 * prof.sl_node_bytes)
        t_sl_fors = qh1_d * eps_fors_mu  # Fixed [C4]: includes +1 verifier query
        t_sl_itsr_det_r = qh_d * n_r_inv  # Deterministic mode: distinct (u, M_ctx) partition
        t_sl_itsr_hedged_obs = Decimal(exp.q_sl_per_user) * qh_d * n_r_inv  # Hedged repeat-M obstacle
        t_sl_inner_coll = Decimal(q_h + exp.q_sl_tot) ** 2 * dec_pow2(-257)
        t_sl_tight = Decimal(5) * qh1_d * n_sl_inv + t_sl_itsr_det_r + t_sl_inner_coll
        t_sl_modular = Decimal(prof.sl_l_max + 4) * qh1_d * n_sl_inv + t_sl_itsr_det_r + t_sl_inner_coll
    else:
        eps_fors_1 = ZERO
        fors_mu_factor = ZERO
        eps_fors_mu = ZERO
        t_sl_fors = ZERO
        t_sl_itsr_det_r = ZERO
        t_sl_itsr_hedged_obs = ZERO
        t_sl_inner_coll = ZERO
        t_sl_tight = ZERO
        t_sl_modular = ZERO

    c0_strict = t_pkseed_strict + t_pkseed_domain + t_prf_outer_sep
    adv_tight_strict = min(
        ONE,
        c0_strict + t_prf_sk + t_prf_msg + t_rand_tight + t_f_tight + t_tsf + t_h_merkle + t_h_msg_sf + t_h_grind_raw + t_sl_fors + t_sl_tight,
    )
    adv_modular_strict = min(
        ONE,
        c0_strict + t_prf_sk + t_prf_msg + t_rand_tight + t_f_modular + t_tsf + t_h_merkle + t_h_msg_sf + t_h_grind_raw + t_sl_fors + t_sl_modular,
    )

    mult = Decimal(2) if exp.users > 1 else ONE
    c0_mu2 = t_pkseed_mu3 + t_pkseed_domain + mult * t_prf_outer_sep
    adv_tight_mu2 = min(
        ONE,
        c0_mu2 + mult * (t_prf_sk + t_prf_msg + t_rand_tight + t_f_tight + t_tsf + t_h_merkle + t_h_msg_sf + t_h_grind_raw + t_sl_fors + t_sl_tight),
    )
    adv_modular_mu2 = min(
        ONE,
        c0_mu2 + mult * (t_prf_sk + t_prf_msg + t_rand_tight + t_f_modular + t_tsf + t_h_merkle + t_h_msg_sf + t_h_grind_raw + t_sl_fors + t_sl_modular),
    )

    # Linear slopes for effective bit-security calculation
    # Note: for hybrid inner collision (q_h + Q_sl_tot)^2 / 2^257, include Q_sl_tot^2/2^257 in c0
    # and 2*Q_sl_tot/2^257 in c1 (q_h^2/2^257 is negligible for all q_h <= 2^128).
    sl_c0_inner = (Decimal(exp.q_sl_tot) ** 2 * dec_pow2(-257)) if hybrid_stateless else ZERO
    sl_c1_inner = (Decimal(2 * exp.q_sl_tot) * dec_pow2(-257)) if hybrid_stateless else ZERO
    sl_c1_tight = (eps_fors_mu + Decimal(5) * dec_pow2(-8 * prof.sl_node_bytes) + n_r_inv + sl_c1_inner) if hybrid_stateless else ZERO
    sl_c1_mod = (eps_fors_mu + Decimal(prof.sl_l_max + 4) * dec_pow2(-8 * prof.sl_node_bytes) + n_r_inv + sl_c1_inner) if hybrid_stateless else ZERO
    sl_c0_p1_tight = (eps_fors_mu + Decimal(5) * dec_pow2(-8 * prof.sl_node_bytes) + sl_c0_inner) if hybrid_stateless else ZERO
    sl_c0_p1_mod = (eps_fors_mu + Decimal(prof.sl_l_max + 4) * dec_pow2(-8 * prof.sl_node_bytes) + sl_c0_inner) if hybrid_stateless else ZERO

    c1_tight = Decimal(2) * n_sk_inv + n_r_inv + Decimal(4) * n_node_inv + n_md_inv + n_label_inv + sl_c1_tight
    c1_modular = Decimal(2) * n_sk_inv + n_r_inv + Decimal(prof.l_max + 3) * n_node_inv + n_md_inv + n_label_inv + sl_c1_mod
    c0_plus1_tight = Decimal(4) * n_node_inv + n_md_inv + n_label_inv + sl_c0_p1_tight
    c0_plus1_mod = Decimal(prof.l_max + 3) * n_node_inv + n_md_inv + n_label_inv + sl_c0_p1_mod

    return {
        "q_h_log2": int(round(float(dec_log2(qh_d)))),
        "hybrid_stateless": hybrid_stateless,
        "adv_tight_strict": dec_sci(adv_tight_strict),
        "adv_tight_strict_neg_log2": dec_neg_log2_capped(adv_tight_strict),
        "adv_modular_strict": dec_sci(adv_modular_strict),
        "adv_modular_strict_neg_log2": dec_neg_log2_capped(adv_modular_strict),
        "adv_tight_mu2": dec_sci(adv_tight_mu2),
        "adv_tight_mu2_neg_log2": dec_neg_log2_capped(adv_tight_mu2),
        "adv_modular_mu2": dec_sci(adv_modular_mu2),
        "adv_modular_mu2_neg_log2": dec_neg_log2_capped(adv_modular_mu2),
        "effective_bits": {
            "tight_strict": solve_effective_bits_linear(c0_strict + c0_plus1_tight, c1_tight),
            "modular_strict": solve_effective_bits_linear(c0_strict + c0_plus1_mod, c1_modular),
            "tight_mu2": solve_effective_bits_linear(c0_mu2 + mult * c0_plus1_tight, mult * c1_tight),
            "modular_mu2": solve_effective_bits_linear(c0_mu2 + mult * c0_plus1_mod, mult * c1_modular),
        },
        "terms": {
            "pk_seed_collision_strict": dec_sci(t_pkseed_strict),
            "pk_seed_domain_overlap": dec_sci(t_pkseed_domain),
            "pk_seed_mu3": dec_sci(t_pkseed_mu3),
            "prf_outer_inner_digest_sep": dec_sci(t_prf_outer_sep),
            "prf_sk_seed": dec_sci(t_prf_sk),
            "prf_sk_prf": dec_sci(t_prf_msg),
            "rand_prequery_tight": dec_sci(t_rand_tight),
            "rand_prequery_conservative": dec_sci(t_rand_cons),
            "f_dm_spr_pre_tight": dec_sci(t_f_tight),
            "f_dm_spr_pre_modular": dec_sci(t_f_modular),
            "t_sf_dm_spr": dec_sci(t_tsf),
            "h_merkle_dm_spr": dec_sci(t_h_merkle),
            "h_msg_sf_tcr": dec_sci(t_h_msg_sf),
            "h_grind_rank_hit_raw": dec_sci(t_h_grind_raw),
            "h_grind_rank_hit_codebook_only": dec_sci(t_h_grind_codebook),
            "stateless_fors_single_user": dec_sci(eps_fors_1),
            "stateless_fors_mu_active_factor": dec_sci(fors_mu_factor),
            "stateless_fors_mu_max_per_query": dec_sci(eps_fors_mu),
            "stateless_fors_term": dec_sci(t_sl_fors),
            "stateless_itsr_det_r_term": dec_sci(t_sl_itsr_det_r),
            "stateless_itsr_hedged_r_obstacle": dec_sci(min(ONE, t_sl_itsr_hedged_obs)),
            "stateless_h_msg_sl_inner_coll": dec_sci(t_sl_inner_coll),
            "stateless_hashes_tight": dec_sci(t_sl_tight),
            "stateless_hashes_modular": dec_sci(t_sl_modular),
        },
    }


def _qrom_amplitude_coeffs(
    prof: ProfileSpec,
    exp: ExposureRegime,
    mu: Decimal,
    *,
    hybrid_stateless: bool,
) -> dict[str, Decimal]:
    """Compute exact Theorem 2 QROM amplitude coefficients (alpha, beta, gamma) for both
    tight adaptive direct-QROM and modular sequential-O2H WOTS+ QROM.

    Exact squared-amplitude bound:
      Adv(q_h) <= eps_kg + (alpha * q_h + beta * sqrt(q_h) + gamma)^2
    where:
      - P_4(q_h) = A2 * (q_h + 1)^2   (Game-4 compressed-oracle search: F, T_sf, H, H_msg_sf, H_grind [+ SL])
      - Delta_PRF(q_h) = B_prf * q_h  = 2 * sqrt(mu / N_sk) * q_h
      - Delta_R(q_h)   = C_r * sqrt(q_h) = 2 * sqrt(mu * Q_tot / N_R) * sqrt(q_h)
                         [+ 2 * sqrt(mu * Q_sl_tot / N_R) * sqrt(q_h) in deterministic hybrid ITSR]
      - Tight adaptive chain decoupling (compressed-oracle suffix reprogramming):
          Delta_chain_tight = 2 * sqrt(mu * Q_tot / N_B) * sqrt(q_h)
                              [+ 2 * sqrt(mu * sl_layers * Q_sl_tot / N_{B,sl}) * sqrt(q_h) if hybrid]
      - Modular WOTS+ chain-hybrid (sequential one-sided search O2H, quadratic in L_max):
          Delta_chain_mod   = 2 * (L_max - 1) * sqrt(mu / N_B) * q_h
                              [+ 2 * (sl_l_max - 1) * sqrt(mu / N_{B,sl}) * q_h if hybrid]
    """
    n_sk_inv = dec_pow2(-8 * prof.sk_bytes)
    n_r_inv = dec_pow2(-8 * prof.rand_bytes)
    n_node_inv = dec_pow2(-8 * prof.node_bytes)
    n_md_inv = dec_pow2(-8 * prof.md_bytes)
    n_label_inv = dec_pow2(-prof.label_bits)

    a2_sf = mu * (Decimal(32) * n_node_inv + Decimal(8) * n_md_inv + Decimal(8) * n_label_inv)
    b_prf = Decimal(2) * (mu * n_sk_inv).sqrt()
    c_r_sf = Decimal(2) * (mu * Decimal(exp.q_tot) * n_r_inv).sqrt()
    c_chain_tight_sf = Decimal(2) * (mu * Decimal(exp.q_tot) * n_node_inv).sqrt()
    b_chain_mod_sf = Decimal(2 * (prof.l_max - 1)) * (mu * n_node_inv).sqrt()

    if hybrid_stateless:
        _, _, eps_fors_mu = fors_multi_user_max_upper(
            exp.users, exp.q_sl_per_user, exp.q_sl_tot, prof.sl_h_total, prof.sl_k_fors, prof.sl_a_fors
        )
        n_sl_inv = dec_pow2(-8 * prof.sl_node_bytes)
        a2_sl = mu * (Decimal(8) * eps_fors_mu + Decimal(40) * n_sl_inv)
        c_r_sl_det = Decimal(2) * (mu * Decimal(exp.q_sl_tot) * n_r_inv).sqrt()
        c_chain_tight_sl = Decimal(2) * (mu * Decimal(prof.sl_layers * exp.q_sl_tot) * n_sl_inv).sqrt()
        b_chain_mod_sl = Decimal(2 * (prof.sl_l_max - 1)) * (mu * n_sl_inv).sqrt()
    else:
        a2_sl = ZERO
        c_r_sl_det = ZERO
        c_chain_tight_sl = ZERO
        b_chain_mod_sl = ZERO

    a2_tot = a2_sf + a2_sl
    sqrt_a2 = a2_tot.sqrt()

    alpha_tight = sqrt_a2 + b_prf
    beta_tight = c_r_sf + c_r_sl_det + c_chain_tight_sf + c_chain_tight_sl
    gamma_tight = sqrt_a2

    alpha_mod = sqrt_a2 + b_prf + b_chain_mod_sf + b_chain_mod_sl
    beta_mod = c_r_sf + c_r_sl_det
    gamma_mod = sqrt_a2

    return {
        "a2_tot": a2_tot,
        "sqrt_a2": sqrt_a2,
        "b_prf": b_prf,
        "c_r_sf": c_r_sf,
        "c_r_sl_det": c_r_sl_det,
        "c_chain_tight_sf": c_chain_tight_sf,
        "c_chain_tight_sl": c_chain_tight_sl,
        "b_chain_mod_sf": b_chain_mod_sf,
        "b_chain_mod_sl": b_chain_mod_sl,
        "alpha_tight": alpha_tight,
        "beta_tight": beta_tight,
        "gamma_tight": gamma_tight,
        "alpha_mod": alpha_mod,
        "beta_mod": beta_mod,
        "gamma_mod": gamma_mod,
    }


def evaluate_qrom(
    prof: ProfileSpec,
    exp: ExposureRegime,
    q_h: int,
    *,
    hybrid_stateless: bool = False,
) -> dict[str, Any]:
    """Game 2: Exact adaptive multi-user QROM EUF-CMA & SUF-CMA bounds.

    Implements the exact squared-amplitude bound (fixing [C1], [C2], [C4]):
      Adv(q_h) <= eps_kg + (sqrt(P_4(q_h)) + Delta_PRF + Delta_R + Delta_chain)^2,
    and also emits the valid Cauchy-Schwarz linearized upper bound for cross-check,
    plus explicit reduction obstacles (distinguishing O2H, GHHM21, hedged stateless ITSR).
    """
    n_sk_inv = dec_pow2(-8 * prof.sk_bytes)
    n_r_inv = dec_pow2(-8 * prof.rand_bytes)
    n_node_inv = dec_pow2(-8 * prof.node_bytes)
    n_md_inv = dec_pow2(-8 * prof.md_bytes)
    n_label_inv = dec_pow2(-prof.label_bits)
    a_inv = ONE / Decimal(prof.accepted_size)

    qh_d = Decimal(q_h)
    qh1_sq = Decimal(q_h + 1) ** 2

    # Classical keygen multi-user collision events
    t_pkseed_strict = pk_seed_collision_upper(exp.users, prof.pk_seed_bytes)
    t_pkseed_domain = pk_seed_domain_overlap_upper(exp.users, prof.pk_seed_bytes, prof.rand_bytes, prof.node_bytes)
    t_pkseed_mu3 = pk_seed_mu3_upper(exp.users, prof.pk_seed_bytes)

    c0_strict = t_pkseed_strict + t_pkseed_domain
    mult = Decimal(2) if exp.users > 1 else ONE
    c0_mu2 = t_pkseed_mu3 + t_pkseed_domain

    coeffs_s = _qrom_amplitude_coeffs(prof, exp, ONE, hybrid_stateless=hybrid_stateless)
    coeffs_m = _qrom_amplitude_coeffs(prof, exp, mult, hybrid_stateless=hybrid_stateless)

    # Exact squared-amplitude evaluations
    adv_tight_strict = eval_amplitude_bound(
        c0_strict, coeffs_s["alpha_tight"], coeffs_s["beta_tight"], coeffs_s["gamma_tight"], q_h
    )
    adv_modular_strict = eval_amplitude_bound(
        c0_strict, coeffs_s["alpha_mod"], coeffs_s["beta_mod"], coeffs_s["gamma_mod"], q_h
    )
    adv_tight_mu2 = eval_amplitude_bound(
        c0_mu2, coeffs_m["alpha_tight"], coeffs_m["beta_tight"], coeffs_m["gamma_tight"], q_h
    )
    adv_modular_mu2 = eval_amplitude_bound(
        c0_mu2, coeffs_m["alpha_mod"], coeffs_m["beta_mod"], coeffs_m["gamma_mod"], q_h
    )

    # Valid Cauchy-Schwarz linearized upper bound for tight adaptive:
    # (sqrt(P4) + Delta_PRF + Delta_R_tot + Delta_chain_tot)^2
    #   <= 2*P4 + 6*Delta_PRF^2 + 6*Delta_R_tot^2 + 6*Delta_chain_tot^2
    # (since 1/2 + 1/6 + 1/6 + 1/6 = 1).
    p4_m = coeffs_m["a2_tot"] * qh1_sq
    d_prf_m = coeffs_m["b_prf"] * qh_d
    d_r_m = (coeffs_m["c_r_sf"] + coeffs_m["c_r_sl_det"]) * qh_d.sqrt()
    d_ch_tight_m = (coeffs_m["c_chain_tight_sf"] + coeffs_m["c_chain_tight_sl"]) * qh_d.sqrt()
    adv_tight_mu2_cs_lin = min(
        ONE,
        c0_mu2 + Decimal(2) * p4_m + Decimal(6) * (d_prf_m * d_prf_m + d_r_m * d_r_m + d_ch_tight_m * d_ch_tight_m),
    )

    # Individual constituent terms (mu=1) for full audit transparency
    if hybrid_stateless:
        _, _, eps_fors_mu = fors_multi_user_max_upper(
            exp.users, exp.q_sl_per_user, exp.q_sl_tot, prof.sl_h_total, prof.sl_k_fors, prof.sl_a_fors
        )
        t_sl_fors_q = Decimal(8) * qh1_sq * eps_fors_mu
        t_sl_hashes_q = Decimal(40) * qh1_sq * dec_pow2(-8 * prof.sl_node_bytes)
        t_obs_hedged_sl_amp = Decimal(2) * (mult * Decimal(exp.q_sl_per_user) * Decimal(exp.q_sl_tot) * qh_d * n_r_inv).sqrt()
        t_obs_hedged_sl_sq = min(ONE, t_obs_hedged_sl_amp * t_obs_hedged_sl_amp)
    else:
        t_sl_fors_q = ZERO
        t_sl_hashes_q = ZERO
        t_obs_hedged_sl_sq = ZERO

    # Explicit reduction obstacles (if naive distinguishing hybrids are used instead of one-sided search)
    t_obs_prf_dist_o2h = Decimal(2) * qh_d * dec_pow2(-4 * prof.sk_bytes)
    t_obs_ghhm21_dist = Decimal("1.5") * Decimal(exp.q_tot) * (qh_d * n_r_inv).sqrt()
    t_obs_ghhm21_tight_dist = Decimal("1.5") * (Decimal(exp.q_tot) * qh_d * n_r_inv).sqrt()

    return {
        "q_h_log2": int(round(float(dec_log2(qh_d)))),
        "hybrid_stateless": hybrid_stateless,
        "adv_tight_strict": dec_sci(adv_tight_strict),
        "adv_tight_strict_neg_log2": dec_neg_log2_capped(adv_tight_strict),
        "adv_modular_strict": dec_sci(adv_modular_strict),
        "adv_modular_strict_neg_log2": dec_neg_log2_capped(adv_modular_strict),
        "adv_tight_mu2": dec_sci(adv_tight_mu2),
        "adv_tight_mu2_neg_log2": dec_neg_log2_capped(adv_tight_mu2),
        "adv_modular_mu2": dec_sci(adv_modular_mu2),
        "adv_modular_mu2_neg_log2": dec_neg_log2_capped(adv_modular_mu2),
        "adv_tight_mu2_cs_linearized": dec_sci(adv_tight_mu2_cs_lin),
        "adv_tight_mu2_cs_linearized_neg_log2": dec_neg_log2_capped(adv_tight_mu2_cs_lin),
        "effective_bits": {
            "tight_strict": solve_effective_bits_amplitude(
                c0_strict, coeffs_s["alpha_tight"], coeffs_s["beta_tight"], coeffs_s["gamma_tight"]
            ),
            "modular_strict": solve_effective_bits_amplitude(
                c0_strict, coeffs_s["alpha_mod"], coeffs_s["beta_mod"], coeffs_s["gamma_mod"]
            ),
            "tight_mu2": solve_effective_bits_amplitude(
                c0_mu2, coeffs_m["alpha_tight"], coeffs_m["beta_tight"], coeffs_m["gamma_tight"]
            ),
            "modular_mu2": solve_effective_bits_amplitude(
                c0_mu2, coeffs_m["alpha_mod"], coeffs_m["beta_mod"], coeffs_m["gamma_mod"]
            ),
        },
        "terms": {
            "pk_seed_collision_strict": dec_sci(t_pkseed_strict),
            "pk_seed_domain_overlap": dec_sci(t_pkseed_domain),
            "pk_seed_mu3": dec_sci(t_pkseed_mu3),
            "delta_prf_sq_mu1": dec_sci((coeffs_s["b_prf"] * qh_d) ** 2),
            "delta_r_sf_sq_mu1": dec_sci((coeffs_s["c_r_sf"] * qh_d.sqrt()) ** 2),
            "delta_chain_tight_sq_mu1": dec_sci((coeffs_s["c_chain_tight_sf"] * qh_d.sqrt()) ** 2),
            "delta_chain_mod_lmax2_sq_mu1": dec_sci((coeffs_s["b_chain_mod_sf"] * qh_d) ** 2),
            "f_dm_spr_pre_p4_mu1": dec_sci(Decimal(16) * qh1_sq * n_node_inv),
            "t_sf_dm_spr_p4_mu1": dec_sci(Decimal(8) * qh1_sq * n_node_inv),
            "h_merkle_dm_spr_p4_mu1": dec_sci(Decimal(8) * qh1_sq * n_node_inv),
            "h_msg_sf_tcr_p4_mu1": dec_sci(Decimal(8) * qh1_sq * n_md_inv),
            "h_grind_rank_hit_p4_raw_mu1": dec_sci(Decimal(8) * qh1_sq * n_label_inv),
            "h_grind_rank_hit_p4_codebook_only_mu1": dec_sci(Decimal(8) * qh1_sq * a_inv),
            "stateless_fors_p4_mu1": dec_sci(t_sl_fors_q),
            "stateless_hashes_p4_mu1": dec_sci(t_sl_hashes_q),
        },
        "reduction_obstacles": {
            "naive_prf_distinguishing_o2h": dec_sci(min(ONE, t_obs_prf_dist_o2h)),
            "naive_ghhm21_distinguishing": dec_sci(min(ONE, t_obs_ghhm21_dist)),
            "tight_ghhm21_distinguishing": dec_sci(min(ONE, t_obs_ghhm21_tight_dist)),
            "hedged_stateless_itsr_repeat_msg_sq": dec_sci(t_obs_hedged_sl_sq),
        },
    }


def evaluate_nist_maxdepth(
    prof: ProfileSpec,
    exp: ExposureRegime,
    maxdepth_log2: int,
    *,
    d_hash_log2: int = 12,
    g_hash_log2: int = 18,
) -> dict[str, Any]:
    """Zalka parallel-Grover MAXDEPTH gate-budget model (fixing [C3] and [M5]).

    Under circuit depth cap D_max = 2^maxdepth_log2, each parallel processor executes at most
    q_ser = max(1, D_max / d_hash) sequential oracle queries. With P parallel processors and
    total queries q_tot = P * q_ser, Theorem 2's full depth-capped amplitude equation is:
      eps_kg + (alpha * sqrt(q_tot * min(q_tot, q_ser)) + beta * sqrt(q_tot) + gamma)^2 = 1.

    Notice that the linear adaptive-reprogramming term beta * sqrt(q_tot) (from Delta_R and
    Delta_chain_tight) is NOT attenuated by q_ser! Solving this full equation:
      - Unbounded-depth regime (q_tot <= q_ser): alpha * q_tot + beta * sqrt(q_tot) + gamma = sqrt(1 - eps_kg).
      - Depth-bounded regime (q_tot > q_ser):    sqrt(q_tot) * (alpha * sqrt(q_ser) + beta) = sqrt(1 - eps_kg) - gamma,
        giving q_break = ((sqrt(1 - eps_kg) - gamma) / (alpha * sqrt(q_ser) + beta))^2.

    For [M5], also reports the pure single-target SHA-256 parallel-Grover attack cost
    (alpha_atk = 1 / 2^(4*n_B), beta = 0, no proof constants) directly alongside Jaques et al. (2020)
    and NIST Call AES-128 Category-1 attack-cost references.
    """
    mult = Decimal(2) if exp.users > 1 else ONE
    t_pkseed_domain = pk_seed_domain_overlap_upper(exp.users, prof.pk_seed_bytes, prof.rand_bytes, prof.node_bytes)
    eps_kg = pk_seed_mu3_upper(exp.users, prof.pk_seed_bytes) + t_pkseed_domain
    coeffs = _qrom_amplitude_coeffs(prof, exp, mult, hybrid_stateless=False)

    def solve_maxdepth_metrics(
        c0: Decimal, alpha: Decimal, beta: Decimal, gamma: Decimal, q_ser: Decimal, g_per_q: Decimal
    ) -> dict[str, float]:
        assert c0 < ONE
        rhs = (ONE - c0).sqrt() - gamma
        assert rhs > ZERO
        # Check whether unbounded-depth solution fits within q_ser:
        # alpha * u^2 + beta * u = rhs  with u = sqrt(q_tot)
        disc = beta * beta + Decimal(4) * alpha * rhs
        u_unbounded = (-beta + disc.sqrt()) / (Decimal(2) * alpha)
        q_unbounded = u_unbounded * u_unbounded
        if q_unbounded <= q_ser:
            q_break = q_unbounded
            parallelism = ONE
        else:
            # Depth-bounded regime: q_tot > q_ser, so min(q_tot, q_ser) = q_ser
            denom = alpha * q_ser.sqrt() + beta
            q_break = (rhs / denom) ** 2
            parallelism = q_break / q_ser
        gates = q_break * g_per_q
        return {
            "break_queries_log2": float(round(dec_log2(q_break), 3)),
            "break_gates_log2": float(round(dec_log2(gates), 3)),
            "parallel_machines_log2": float(round(dec_log2(parallelism), 3)),
        }

    q_ser_ideal = dec_pow2(maxdepth_log2)
    q_ser_phys = dec_pow2(max(0, maxdepth_log2 - d_hash_log2))
    g_hash = dec_pow2(g_hash_log2)

    # Pure single-target SHA-256 parallel-Grover attack cost (no proof constants, apples-to-apples vs AES-128)
    alpha_attack = dec_pow2(-4 * prof.node_bytes)

    # Reference AES-128 Category-1 gate costs under the same MAXDEPTH:
    # Jaques et al. (EUROCRYPT 2020): d_AES ≈ 2^10.6, g_AES ≈ 2^18.2, N = 2^128
    aes_d = Decimal(2) ** Decimal("10.6")
    aes_g = Decimal(2) ** Decimal("18.2")
    aes_q_ser = max(ONE, dec_pow2(maxdepth_log2) / aes_d)
    aes_q_unbounded = dec_pow2(64)
    aes_q_break = aes_q_unbounded if aes_q_unbounded <= aes_q_ser else dec_pow2(128) / aes_q_ser
    aes_gates_jaques_log2 = float(round(dec_log2(aes_q_break * aes_g), 3))
    # NIST Call §4.A.5 Grassl et al. baseline: max(2^86, 2^170 / MAXDEPTH)
    aes_gates_nist_call_log2 = float(max(86, 170 - maxdepth_log2))

    return {
        "maxdepth_log2": maxdepth_log2,
        "ideal_query_depth_d1": {
            "tight_adaptive": solve_maxdepth_metrics(
                eps_kg, coeffs["alpha_tight"], coeffs["beta_tight"], coeffs["gamma_tight"], q_ser_ideal, ONE
            ),
            "modular_lmax2": solve_maxdepth_metrics(
                eps_kg, coeffs["alpha_mod"], coeffs["beta_mod"], coeffs["gamma_mod"], q_ser_ideal, ONE
            ),
            "pure_sha256_attack_floor": solve_maxdepth_metrics(
                ZERO, alpha_attack, ZERO, ZERO, q_ser_ideal, ONE
            ),
        },
        "physical_sha256_d12_g18": {
            "tight_adaptive": solve_maxdepth_metrics(
                eps_kg, coeffs["alpha_tight"], coeffs["beta_tight"], coeffs["gamma_tight"], q_ser_phys, g_hash
            ),
            "modular_lmax2": solve_maxdepth_metrics(
                eps_kg, coeffs["alpha_mod"], coeffs["beta_mod"], coeffs["gamma_mod"], q_ser_phys, g_hash
            ),
            "pure_sha256_attack_floor": solve_maxdepth_metrics(
                ZERO, alpha_attack, ZERO, ZERO, q_ser_phys, g_hash
            ),
        },
        "aes128_cat1_reference": {
            "jaques2020_gates_log2": aes_gates_jaques_log2,
            "nist_call_grassl_gates_log2": aes_gates_nist_call_log2,
        },
    }


# ---------------------------------------------------------------------------
# 7. Existing Profiles, Exposure Regimes, and Revised Parameter Grid
# ---------------------------------------------------------------------------


def build_existing_profiles() -> list[ProfileSpec]:
    """Construct the exact 5 existing profiles audited from the repository."""
    cap_402 = joint_capacity(20, 1063, 1200)
    assert cap_402 == 341306924093215745910409056036014841986
    assert cap_402 >= (1 << 128)

    cap_338 = joint_capacity(16, 3152, 3200)
    assert cap_338 == 340414645318999661536974338398391710235
    assert cap_338 >= (1 << 128)

    cap_404 = uniform_coeff(20, 92, 835)
    assert cap_404 == 5182193840560693000439807710448615436

    pad_10 = padded_codebook(10, 128)
    assert pad_10["chains"] == 13
    assert pad_10["sign"] == 6648 and pad_10["verify"] == 6651
    assert pad_10["count"] == 125892664217542390325166556325003264

    pad_4 = padded_codebook(4, 128)
    assert pad_4["chains"] == 32
    assert pad_4["sign"] == 240 and pad_4["verify"] == 240
    assert pad_4["count"] == 5181241160064611531897369560287267312

    profiles = [
        ProfileSpec(
            name="402B_direct_20chain",
            mode="direct",
            chains=20,
            sign_links=1063,
            verify_links=1200,
            l_max=max(balanced_caps(20, 1063 + 1200)),  # 114
            codebook_size=cap_402,
            label_bits=128,
            counter_bytes=0,
            node_bytes=16,
            pk_seed_bytes=16,
            sk_bytes=16,
            rand_bytes=16,
        ),
        ProfileSpec(
            name="338B_direct_16chain",
            mode="direct",
            chains=16,
            sign_links=3152,
            verify_links=3200,
            l_max=max(balanced_caps(16, 3152 + 3200)),  # 397
            codebook_size=cap_338,
            label_bits=128,
            counter_bytes=0,
            node_bytes=16,
            pk_seed_bytes=16,
            sk_bytes=16,
            rand_bytes=16,
        ),
        ProfileSpec(
            name="404B_threshold_20chain",
            mode="threshold",
            chains=20,
            sign_links=985,
            verify_links=835,
            l_max=91,
            codebook_size=cap_404,
            label_bits=128,
            counter_bytes=2,
            node_bytes=16,
            pk_seed_bytes=16,
            sk_bytes=16,
            rand_bytes=16,
        ),
        ProfileSpec(
            name="293B_padded_10bit_13chain",
            mode="padded",
            chains=13,
            sign_links=6648,
            verify_links=6651,
            l_max=1023,
            codebook_size=pad_10["count"],
            label_bits=128,
            counter_bytes=3,
            node_bytes=16,
            pk_seed_bytes=16,
            sk_bytes=16,
            rand_bytes=16,
        ),
        ProfileSpec(
            name="596B_padded_4bit_32chain_ref",
            mode="padded",
            chains=32,
            sign_links=240,
            verify_links=240,
            l_max=15,
            codebook_size=pad_4["count"],
            label_bits=128,
            counter_bytes=2,
            node_bytes=16,
            pk_seed_bytes=16,
            sk_bytes=16,
            rand_bytes=16,
        ),
    ]
    expected_wires = [402, 338, 404, 293, 596]
    for p, w in zip(profiles, expected_wires):
        assert p.wire_bytes(4) == w, f"{p.name}: expected {w}, got {p.wire_bytes(4)}"
    return profiles


def build_exposure_regimes() -> list[ExposureRegime]:
    """Lifetime exposure regimes specified by HBS-12."""
    return [
        ExposureRegime(
            name="single_user_16",
            users=1,
            q_s_per_user=16,
            q_tot=16,
            tree_depth=4,
            q_sl_per_user=16,
            q_sl_tot=16,
        ),
        ExposureRegime(
            name="single_user_256",
            users=1,
            q_s_per_user=256,
            q_tot=256,
            tree_depth=8,
            q_sl_per_user=256,
            q_sl_tot=256,
        ),
        ExposureRegime(
            name="wallet_fleet",
            users=1 << 20,
            q_s_per_user=256,
            q_tot=1 << 28,
            tree_depth=8,
            q_sl_per_user=256,
            q_sl_tot=1 << 28,
        ),
        ExposureRegime(
            name="global_multi_user",
            users=1 << 32,
            q_s_per_user=1 << 10,
            q_tot=1 << 40,  # Aggregate fleet cap (average 2^8/user, max 2^10/user)
            tree_depth=10,
            q_sl_per_user=1 << 10,
            q_sl_tot=1 << 40,
        ),
        ExposureRegime(
            name="global_multi_user_sl_max",
            users=1 << 32,
            q_s_per_user=1 << 10,
            q_tot=1 << 40,
            tree_depth=10,
            q_sl_per_user=1 << 40,  # Single-user worst-case SHRINCS stateless fallback budget
            q_sl_tot=1 << 40,
        ),
    ]


def build_revised_candidates() -> list[dict[str, Any]]:
    """Evaluate revised direct-rank candidates over n_B in {16,20,24,32}, pk_seed in {16,24,32},
    L_label in {128,160,192,256}, and n in {16,20,24,32,40} using exact joint-capacity DP.
    """
    global_exp = build_exposure_regimes()[3]  # U=2^32, Q_s=2^10, Q_tot=2^40
    single_exp = build_exposure_regimes()[0]  # U=1, Q_s=16

    tiers = [
        ("tier0_16B_seed16_L128_baseline", 16, 16, 128),
        ("tier1_16B_seed24_L128_seedfix", 16, 24, 128),
        ("tier2_20B_seed24_L160_cl128_mu", 20, 24, 160),
        ("tier3_24B_seed24_L192_qrom93_mu", 24, 24, 192),
        ("tier4_24B_seed32_L192_qrom93_seed32", 24, 32, 192),
        ("tier5_32B_seed32_L256_qrom125_mu", 32, 32, 256),
    ]

    results = []
    for tier_id, n_b, n_seed, l_bits in tiers:
        target = 1 << l_bits
        for n in (16, 20, 24, 32, 40):
            total_t, sign_s, verify_v, l_max, cap = min_symmetric_for_target(n, target)
            dp_verified = False
            if verify_v <= 6000:
                dp_val = scd_coefficient(balanced_caps(n, total_t), verify_v)
                assert dp_val == cap
                dp_verified = True

            prof = ProfileSpec(
                name=f"{tier_id}_n{n}",
                mode="direct",
                chains=n,
                sign_links=sign_s,
                verify_links=verify_v,
                l_max=l_max,
                codebook_size=cap,
                label_bits=l_bits,
                counter_bytes=0,
                node_bytes=n_b,
                pk_seed_bytes=n_seed,
                sk_bytes=n_b,
                rand_bytes=n_b,
                sl_node_bytes=n_b,
            )
            cl_glob = evaluate_classical_rom(prof, global_exp, 1 << 96, hybrid_stateless=False)
            qr_glob = evaluate_qrom(prof, global_exp, 1 << 64, hybrid_stateless=False)
            qr_single = evaluate_qrom(prof, single_exp, 1 << 64, hybrid_stateless=False)
            md40 = evaluate_nist_maxdepth(prof, global_exp, 40)
            md64 = evaluate_nist_maxdepth(prof, global_exp, 64)

            wire_h4 = prof.wire_bytes(4)
            wire_h8 = prof.wire_bytes(8)
            wire_h10 = prof.wire_bytes(10)  # [M3] Explicit wire size matching global_multi_user Q_s=2^10
            results.append(
                {
                    "tier": tier_id,
                    "n": n,
                    "node_bytes": n_b,
                    "pk_seed_bytes": n_seed,
                    "rand_bytes": n_b,
                    "label_bits": l_bits,
                    "total_links": total_t,
                    "sign_links": sign_s,
                    "verify_links": verify_v,
                    "l_max": l_max,
                    "codebook_log2": float(round(dec_log2(Decimal(cap)), 5)),
                    "dp_cross_verified": dp_verified,
                    "wire_bytes_h4": wire_h4,
                    "wire_bytes_h8": wire_h8,
                    "wire_bytes_h10": wire_h10,
                    "delta_bytes_vs_402B_h4": wire_h4 - 402,
                    "delta_bytes_vs_338B_h4": wire_h4 - 338,
                    "pk_bytes_stateful_only": prof.pk_bytes(hybrid=False),
                    "pk_bytes_hybrid": prof.pk_bytes(hybrid=True),
                    "classical_global_mu_bits": {
                        "tight_strict": cl_glob["effective_bits"]["tight_strict"]["lambda_bit_mw"],
                        "modular_strict": cl_glob["effective_bits"]["modular_strict"]["lambda_bit_mw"],
                        "tight_mu2": cl_glob["effective_bits"]["tight_mu2"]["lambda_bit_mw"],
                        "modular_mu2": cl_glob["effective_bits"]["modular_mu2"]["lambda_bit_mw"],
                        "modular_mu2_break_half": cl_glob["effective_bits"]["modular_mu2"]["lambda_break_half"],
                    },
                    "qrom_global_mu_bits": {
                        "tight_strict": qr_glob["effective_bits"]["tight_strict"]["lambda_bit_mw"],
                        "modular_strict": qr_glob["effective_bits"]["modular_strict"]["lambda_bit_mw"],
                        "tight_mu2": qr_glob["effective_bits"]["tight_mu2"]["lambda_bit_mw"],
                        "modular_mu2": qr_glob["effective_bits"]["modular_mu2"]["lambda_bit_mw"],
                    },
                    "qrom_single_user_bits": {
                        "tight": qr_single["effective_bits"]["tight_strict"]["lambda_bit_mw"],
                        "modular": qr_single["effective_bits"]["modular_strict"]["lambda_bit_mw"],
                    },
                    "maxdepth_40_phys_gates_log2_tight": md40["physical_sha256_d12_g18"]["tight_adaptive"]["break_gates_log2"],
                    "maxdepth_64_phys_gates_log2_tight": md64["physical_sha256_d12_g18"]["tight_adaptive"]["break_gates_log2"],
                    "maxdepth_64_phys_gates_log2_attack": md64["physical_sha256_d12_g18"]["pure_sha256_attack_floor"]["break_gates_log2"],
                    "meets_128b_cl_mu_strict": cl_glob["effective_bits"]["modular_strict"]["lambda_bit_mw"] >= 128.0,
                    "meets_96b_qrom_mu_strict": qr_glob["effective_bits"]["modular_strict"]["lambda_bit_mw"] >= 96.0,
                    "meets_128b_qrom_mu_strict": qr_glob["effective_bits"]["tight_strict"]["lambda_bit_mw"] >= 128.0,
                    "practical_verify_le_6000": verify_v <= 6000,
                }
            )
    return results


def compute_strict_128b_qrom_threshold() -> dict[str, Any]:
    """Compute exact minimum node_bytes for strict >= 128.0-bit concrete unbounded-depth QROM
    (with SHAKE256/SHA-512 where n_md = n_B, n_seed = n_B, L_label = 8*n_B, n = 40 chains,
    at global_multi_user U=2^32, Q_tot=2^40) — verifying [M7] cleanly.
    """
    global_exp = build_exposure_regimes()[3]
    rows = []
    for n_b in (32, 33, 34, 35):
        l_bits = 8 * n_b
        _, sign_s, verify_v, l_max, cap = min_symmetric_for_target(40, 1 << l_bits)
        prof = ProfileSpec(
            name=f"xof_nb{n_b}_n40",
            mode="direct",
            chains=40,
            sign_links=sign_s,
            verify_links=verify_v,
            l_max=l_max,
            codebook_size=cap,
            label_bits=l_bits,
            counter_bytes=0,
            node_bytes=n_b,
            pk_seed_bytes=n_b,
            sk_bytes=n_b,
            rand_bytes=n_b,
            md_bytes=n_b,
            sl_node_bytes=n_b,
        )
        qr = evaluate_qrom(prof, global_exp, 1 << 64, hybrid_stateless=False)
        eb = qr["effective_bits"]
        rows.append(
            {
                "node_bytes": n_b,
                "label_bits": l_bits,
                "n": 40,
                "verify_links": verify_v,
                "l_max": l_max,
                "qrom_tight_strict": eb["tight_strict"]["lambda_bit_mw"],
                "qrom_tight_mu2": eb["tight_mu2"]["lambda_bit_mw"],
                "qrom_modular_strict": eb["modular_strict"]["lambda_bit_mw"],
                "qrom_modular_mu2": eb["modular_mu2"]["lambda_bit_mw"],
            }
        )
    return {
        "n_chains": 40,
        "exposure": "global_multi_user (U=2^32, Q_tot=2^40)",
        "min_node_bytes_tight_strict_128": next(r["node_bytes"] for r in rows if r["qrom_tight_strict"] >= 128.0),
        "min_node_bytes_tight_mu2_128": next(r["node_bytes"] for r in rows if r["qrom_tight_mu2"] >= 128.0),
        "min_node_bytes_modular_strict_128": next(r["node_bytes"] for r in rows if r["qrom_modular_strict"] >= 128.0),
        "min_node_bytes_modular_mu2_128": next(r["node_bytes"] for r in rows if r["qrom_modular_mu2"] >= 128.0),
        "rows": rows,
    }


# ---------------------------------------------------------------------------
# 8. Full Receipt Generation
# ---------------------------------------------------------------------------


def build_receipt() -> dict[str, Any]:
    profiles = build_existing_profiles()
    regimes = build_exposure_regimes()
    cl_budgets = [1 << e for e in (64, 80, 96, 112, 128)]
    qrom_budgets = [1 << e for e in (40, 48, 56, 64, 80, 96)]
    maxdepths = [40, 64, 96]

    profile_reports = []
    for prof in profiles:
        avail = failure_prob_exact_upper(prof.accepted_size, prof.domain_size, 8 * prof.counter_bytes)
        extra_avail = {}
        if prof.name == "293B_padded_10bit_13chain":
            extra_avail["if_2byte_counter_counterfactual"] = failure_prob_exact_upper(
                prof.accepted_size, prof.domain_size, 16
            )

        regime_evals = {}
        for exp in regimes:
            cl_rows = [evaluate_classical_rom(prof, exp, q, hybrid_stateless=False) for q in cl_budgets]
            cl_hybrid_rows = [evaluate_classical_rom(prof, exp, q, hybrid_stateless=True) for q in cl_budgets]
            qr_rows = [evaluate_qrom(prof, exp, q, hybrid_stateless=False) for q in qrom_budgets]
            qr_hybrid_rows = [evaluate_qrom(prof, exp, q, hybrid_stateless=True) for q in qrom_budgets]
            md_rows = [evaluate_nist_maxdepth(prof, exp, md) for md in maxdepths]
            regime_evals[exp.name] = {
                "users": exp.users,
                "q_s_per_user": exp.q_s_per_user,
                "q_tot": exp.q_tot,
                "q_sl_per_user": exp.q_sl_per_user,
                "classical_stateful_only": {
                    "effective_bits": cl_rows[0]["effective_bits"],
                    "by_budget": [
                        {
                            "q_h_log2": r["q_h_log2"],
                            "tight_strict_neg_log2": r["adv_tight_strict_neg_log2"],
                            "modular_strict_neg_log2": r["adv_modular_strict_neg_log2"],
                            "tight_mu2_neg_log2": r["adv_tight_mu2_neg_log2"],
                            "modular_mu2_neg_log2": r["adv_modular_mu2_neg_log2"],
                            "terms": r["terms"],
                        }
                        for r in cl_rows
                    ],
                },
                "classical_hybrid": {
                    "effective_bits": cl_hybrid_rows[0]["effective_bits"],
                    "by_budget": [
                        {
                            "q_h_log2": r["q_h_log2"],
                            "tight_strict_neg_log2": r["adv_tight_strict_neg_log2"],
                            "modular_strict_neg_log2": r["adv_modular_strict_neg_log2"],
                            "tight_mu2_neg_log2": r["adv_tight_mu2_neg_log2"],
                            "modular_mu2_neg_log2": r["adv_modular_mu2_neg_log2"],
                            "terms": r["terms"],
                        }
                        for r in cl_hybrid_rows
                    ],
                },
                "qrom_stateful_only": {
                    "effective_bits": qr_rows[0]["effective_bits"],
                    "by_budget": [
                        {
                            "q_h_log2": r["q_h_log2"],
                            "tight_strict_neg_log2": r["adv_tight_strict_neg_log2"],
                            "modular_strict_neg_log2": r["adv_modular_strict_neg_log2"],
                            "tight_mu2_neg_log2": r["adv_tight_mu2_neg_log2"],
                            "modular_mu2_neg_log2": r["adv_modular_mu2_neg_log2"],
                            "tight_mu2_cs_lin_neg_log2": r["adv_tight_mu2_cs_linearized_neg_log2"],
                            "terms": r["terms"],
                            "reduction_obstacles": r["reduction_obstacles"],
                        }
                        for r in qr_rows
                    ],
                },
                "qrom_hybrid": {
                    "effective_bits": qr_hybrid_rows[0]["effective_bits"],
                    "by_budget": [
                        {
                            "q_h_log2": r["q_h_log2"],
                            "tight_strict_neg_log2": r["adv_tight_strict_neg_log2"],
                            "modular_strict_neg_log2": r["adv_modular_strict_neg_log2"],
                            "tight_mu2_neg_log2": r["adv_tight_mu2_neg_log2"],
                            "modular_mu2_neg_log2": r["adv_modular_mu2_neg_log2"],
                            "reduction_obstacles": r["reduction_obstacles"],
                        }
                        for r in qr_hybrid_rows
                    ],
                },
                "nist_maxdepth": md_rows,
            }

        profile_reports.append(
            {
                "name": prof.name,
                "mode": prof.mode,
                "chains": prof.chains,
                "sign_links": prof.sign_links,
                "verify_links": prof.verify_links,
                "l_max": prof.l_max,
                "codebook_size": str(prof.codebook_size),
                "accepted_size": str(prof.accepted_size),
                "reachable_codebook_bits": float(round(dec_log2(Decimal(prof.accepted_size)), 5)),
                "label_domain_bits": prof.label_bits,
                "codebook_loss_vs_128_bits": float(round(Decimal(prof.label_bits) - dec_log2(Decimal(prof.accepted_size)), 5)),
                "counter_bytes": prof.counter_bytes,
                "wire_bytes_h4": prof.wire_bytes(4),
                "wire_bytes_h8": prof.wire_bytes(8),
                "wire_bytes_h10": prof.wire_bytes(10),
                "node_bytes": prof.node_bytes,
                "pk_seed_bytes": prof.pk_seed_bytes,
                "rand_bytes": prof.rand_bytes,
                "suf_cma_unique_encoding_per_R_leaf": prof.mode == "direct",
                "expected_valid_counters_per_R_leaf": str(round(prof.expected_valid_counters(), 4)),
                "suf_cma_analysis": {
                    "unique_encoding_per_R_leaf": prof.mode == "direct",
                    "counter_minimality_verified": prof.mode == "direct",
                    "expected_valid_counters_per_R_leaf": str(round(prof.expected_valid_counters(), 4)),
                    "external_amortized_h_msg_bypass_factor": 1 << (8 * prof.counter_bytes),
                    "free_randomizer_R_requires_dm_tcr_on_same_message": True,
                },
                "availability": avail,
                "availability_extra": extra_avail,
                "regimes": regime_evals,
            }
        )

    p293 = next(p for p in profiles if p.name == "293B_padded_10bit_13chain")
    p596 = next(p for p in profiles if p.name == "596B_padded_4bit_32chain_ref")
    p404 = next(p for p in profiles if p.name == "404B_threshold_20chain")
    p402 = next(p for p in profiles if p.name == "402B_direct_20chain")
    p338 = next(p for p in profiles if p.name == "338B_direct_16chain")

    tradeoff_293 = {
        "profile": p293.name,
        "wire_bytes_h4": p293.wire_bytes(4),
        "wire_savings_vs_596B": p596.wire_bytes(4) - p293.wire_bytes(4),
        "wire_savings_vs_402B": p402.wire_bytes(4) - p293.wire_bytes(4),
        "wire_savings_vs_338B": p338.wire_bytes(4) - p293.wire_bytes(4),
        "reachable_cardinality": str(p293.accepted_size),
        "reachable_bits": float(round(dec_log2(Decimal(p293.accepted_size)), 5)),
        "ref_596B_bits": float(round(dec_log2(Decimal(p596.accepted_size)), 5)),
        "threshold_404B_bits": float(round(dec_log2(Decimal(p404.accepted_size)), 5)),
        "direct_domain_bits": 128.0,
        "bits_lost_vs_ref_596B": float(round(dec_log2(Decimal(p596.accepted_size)) - dec_log2(Decimal(p293.accepted_size)), 5)),
        "bits_lost_vs_full_128": float(round(Decimal(128) - dec_log2(Decimal(p293.accepted_size)), 5)),
        "mean_grinding_trials": str(round(Decimal(1 << 128) / Decimal(p293.accepted_size), 4)),
        "two_byte_counter_failure_upper": failure_prob_exact_upper(p293.accepted_size, 1 << 128, 16),
        "three_byte_counter_failure_upper": failure_prob_exact_upper(p293.accepted_size, 1 << 128, 24),
        "l_max": p293.l_max,
        "l_max_modular_cl_penalty_bits": float(round(dec_log2(Decimal(p293.l_max + 1)), 4)),
        "verify_links": p293.verify_links,
        "verify_ratio_vs_402B": float(round(Decimal(p293.verify_links) / Decimal(p402.verify_links), 3)),
        "verify_ratio_vs_596B": float(round(Decimal(p293.verify_links) / Decimal(p596.verify_links), 3)),
        "injective_on_accepted_labels": True,
        "raw_h_grind_hit_prob_per_query_bits": 128.0,
        "codebook_only_hit_prob_per_accepted_word_bits": float(round(dec_log2(Decimal(p293.accepted_size)), 5)),
    }

    revised = build_revised_candidates()
    xof_128b_threshold = compute_strict_128b_qrom_threshold()

    def extract_claims(profile_name: str) -> dict[str, Any]:
        row = next(r for r in profile_reports if r["name"] == profile_name)
        s16 = row["regimes"]["single_user_16"]
        wf = row["regimes"]["wallet_fleet"]
        gmu = row["regimes"]["global_multi_user"]
        return {
            "profile": profile_name,
            "wire_bytes_h4": row["wire_bytes_h4"],
            "l_max": row["l_max"],
            "signing_failure_prob": "0 (exact)",
            "suf_cma_unique_per_R_leaf": row["suf_cma_unique_encoding_per_R_leaf"],
            "single_user_16_classical_tight_bits": s16["classical_stateful_only"]["effective_bits"]["tight_strict"]["lambda_bit_mw"],
            "single_user_16_classical_modular_bits": s16["classical_stateful_only"]["effective_bits"]["modular_strict"]["lambda_bit_mw"],
            "single_user_16_qrom_tight_bits": s16["qrom_stateful_only"]["effective_bits"]["tight_strict"]["lambda_bit_mw"],
            "single_user_16_qrom_modular_lmax2_bits": s16["qrom_stateful_only"]["effective_bits"]["modular_strict"]["lambda_bit_mw"],
            "wallet_fleet_classical_strict_bits": wf["classical_stateful_only"]["effective_bits"]["modular_strict"]["lambda_bit_mw"],
            "wallet_fleet_classical_mu2_modular_bits": wf["classical_stateful_only"]["effective_bits"]["modular_mu2"]["lambda_bit_mw"],
            "global_mu_classical_strict_bits": gmu["classical_stateful_only"]["effective_bits"]["modular_strict"]["lambda_bit_mw"],
            "global_mu_classical_mu2_tight_bits": gmu["classical_stateful_only"]["effective_bits"]["tight_mu2"]["lambda_bit_mw"],
            "global_mu_classical_mu2_modular_bits": gmu["classical_stateful_only"]["effective_bits"]["modular_mu2"]["lambda_bit_mw"],
            "global_mu_qrom_mu2_tight_bits": gmu["qrom_stateful_only"]["effective_bits"]["tight_mu2"]["lambda_bit_mw"],
            "global_mu_qrom_mu2_modular_lmax2_bits": gmu["qrom_stateful_only"]["effective_bits"]["modular_mu2"]["lambda_bit_mw"],
            "nist_maxdepth_40_phys_gates_log2_tight": gmu["nist_maxdepth"][0]["physical_sha256_d12_g18"]["tight_adaptive"]["break_gates_log2"],
            "nist_maxdepth_64_phys_gates_log2_tight": gmu["nist_maxdepth"][1]["physical_sha256_d12_g18"]["tight_adaptive"]["break_gates_log2"],
            "nist_maxdepth_96_phys_gates_log2_tight": gmu["nist_maxdepth"][2]["physical_sha256_d12_g18"]["tight_adaptive"]["break_gates_log2"],
            "nist_maxdepth_40_phys_gates_log2_mod": gmu["nist_maxdepth"][0]["physical_sha256_d12_g18"]["modular_lmax2"]["break_gates_log2"],
            "nist_maxdepth_64_phys_gates_log2_mod": gmu["nist_maxdepth"][1]["physical_sha256_d12_g18"]["modular_lmax2"]["break_gates_log2"],
            "nist_maxdepth_96_phys_gates_log2_mod": gmu["nist_maxdepth"][2]["physical_sha256_d12_g18"]["modular_lmax2"]["break_gates_log2"],
            "nist_maxdepth_phys_gates_log2_pure_sha256_attack": [
                gmu["nist_maxdepth"][i]["physical_sha256_d12_g18"]["pure_sha256_attack_floor"]["break_gates_log2"]
                for i in range(3)
            ],
            "reaches_128b_concrete_classical_mu": False,
            "reaches_128b_concrete_qrom": False,
            "reaches_96b_concrete_qrom": False,
        }

    return {
        "workstream": "HBS-12",
        "revision": 2,
        "title": "Explicit Classical ROM and Adaptive Multi-User QROM Security Bounds (Post-Audit Revision)",
        "status": "PASS",
        "precision_digits": getcontext().prec,
        "scope_boundaries": [
            "Analytical security reductions in idealized Classical ROM and Adaptive Multi-User QROM (exact squared-amplitude O2H / Zhandry compressed oracle).",
            "Conditional on strict at-most-once leaf usage, independent per-user/per-profile uniform seeds, and authenticated profile provisioning.",
            "Functional tests, combinatorial capacity A(n,S,V), grinding availability, classical ROM, QROM query security, and NIST MAXDEPTH gate models are strictly separated.",
            "No production security qualification is granted; independent cryptanalytic review of reductions and concrete SHA-256 instantiation remains mandatory.",
        ],
        "strongest_defensible_claims": {
            "402B_direct_20chain": extract_claims("402B_direct_20chain"),
            "338B_direct_16chain": extract_claims("338B_direct_16chain"),
        },
        "tradeoff_293B_confirmed": tradeoff_293,
        "strict_128b_qrom_xof_threshold": xof_128b_threshold,
        "existing_profiles": profile_reports,
        "revised_parameter_candidates": revised,
    }


def main(argv: list[str]) -> int:
    receipt = build_receipt()
    encoded = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
    out_path = Path(__file__).with_name("security-receipt.json")
    if argv == ["--write"]:
        out_path.write_bytes(encoded)
    elif argv == []:
        if not out_path.exists():
            raise FileNotFoundError(f"{out_path} does not exist; run with --write first")
        assert out_path.read_bytes() == encoded, "security-receipt.json replay mismatch"
    else:
        raise ValueError(f"Unsupported arguments: {argv}")

    digest_hex = hashlib.sha256(encoded).hexdigest()
    print(f"PASS security_bounds.py sha256={digest_hex} bytes={len(encoded)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
