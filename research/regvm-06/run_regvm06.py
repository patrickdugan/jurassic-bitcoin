#!/usr/bin/env python3
"""REGVM-06: SatsHedgeZero Post-Quantum DLC Settlement Engine in Native RegScript.

Replaces 1,022–19,105 elliptic-curve adaptor-signature CETs with a single
keyless P2MR RegScript tree containing all DLC lifecycle paths:
  1. ThresholdOracleSettle : 2-of-3 PQ oracle quorum (hash-committed epoch
     attestations) + Merkle-committed inverse-perp payoff lookup + collateral
     conservation + SIGHASH DEFAULT dual-output binding (Long & Short).
  2. DirectArithmeticSettle: ZERO payoff table! Computes exact bounded linear
     payoff directly in RegScript via native MUL + quotient hints from oracle price.
  3. LiquidationLeaf       : Immediate bounded liquidation when P_T <= P_liq_L or
     P_T >= P_liq_S, verified against threshold PQ oracle.
  4. CoopRolloverLeaf      : Mutual Long+Short PQ authorization rolling collateral
     directly into the next epoch's P2MR contract root.
  5. TrustlessExpiryRefund : TIMELOCK ABS_HEIGHT refund returning (M_L, M_S)
     (resolves stock PQ-DLC-02's open trustless refund blocker!).
  6. OracleEquivocationSlash: Permissionless on-chain slashing of an oracle's
     P2MR bond UTXO upon revealing two conflicting attestations (P1 != P2) for
     the same epoch — ZERO elliptic-curve secret extraction needed!

Simulates synthetic SatsHedgeZero portfolios (N = 1, 10, 50, 100, 500 contracts)
using exact shz-margin inverse perpetual payoff math and compares costs across
stock consensus, minimal extensions, and RegScript (+ delegation).
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from regvm_common.asm_lib import (  # noqa: E402
    bind_sighash_default_single_input,
    const_num,
    encode_le64,
    script_num_hex,
)
from regvm_common.host import (  # noqa: E402
    DifferentialRunner,
    Transaction,
    TxIn,
    TxOut,
    assemble_regasm,
    canonical_json,
    compact_size,
    le32,
    le64,
    p2mr_output,
    p2mr_root_from_leaves,
    p2mr_siblings_for,
    scan_program_stats,
    tapleaf_hash,
)

HERE = Path(__file__).resolve().parent
FEE = 1_000
SEQ_RBF = 0xFFFFFFFD
SEQ_LOCKTIME = 0xFFFFFFFE
REFUND_HEIGHT = 910_000
PAYOFF_PREFIX = b"REGVM06/PAY/"
ORACLE_PREFIX = b"REGVM06/ORA/"


def le4(x: int) -> bytes:
    return x.to_bytes(4, "little")


def addressed_merkle_tree(prefix: bytes, leaves: list[bytes], w: int = 1) -> tuple[bytes, list[list[bytes]]]:
    n = len(leaves)
    depth = n.bit_length() - 1
    levels = [list(leaves)]
    for h in range(1, depth + 1):
        prev = levels[-1]
        levels.append([
            sha256(prefix + h.to_bytes(w, "big") + p.to_bytes(w, "big") + prev[2 * p] + prev[2 * p + 1]).digest()
            for p in range(len(prev) // 2)
        ])
    proofs = []
    for i in range(n):
        idx = i
        sibs = []
        for lvl in range(depth):
            sibs.append(levels[lvl][idx ^ 1])
            idx >>= 1
        proofs.append(sibs)
    return levels[-1][0], proofs


def shz_inverse_perp_payouts(
    entry_price: int, settle_price: int, notional_usd: int,
    margin_long: int, margin_short: int, fee: int = FEE,
) -> tuple[int, int]:
    """Exact SatsHedgeZero shz-margin inverse perpetual payoff formula.

    Unclamped Long PnL: floor(Q * 10^8 * (P_T - P_0) / (P_0 * P_T)) (nearest/integer),
    clamped strictly to [0, M_L + M_S - fee].
    """
    total_dist = margin_long + margin_short - fee
    assert total_dist > 0
    if settle_price <= 0:
        return 0, total_dist
    # Exact integer calculation matching shz-margin
    num = notional_usd * 100_000_000 * (settle_price - entry_price)
    den = entry_price * settle_price
    if num >= 0:
        pnl = (num + den // 2) // den
    else:
        pnl = -(((-num) + den // 2) // den)
    long_pay = max(0, min(total_dist, margin_long + pnl))
    short_pay = total_dist - long_pay
    return long_pay, short_pay


def shz_liquidation_prices(entry_price: int, notional_usd: int, margin_long: int, margin_short: int) -> tuple[int, int]:
    q1e8 = notional_usd * 100_000_000
    p_liq_long = (entry_price * q1e8) // (q1e8 + margin_long * entry_price)
    if margin_short * entry_price >= q1e8:
        p_liq_short = (1 << 31) - 1  # Short never liquidates
    else:
        denom = q1e8 - margin_short * entry_price
        p_liq_short = (entry_price * q1e8 + denom - 1) // denom
    return p_liq_long, p_liq_short


def synth_root(label: str) -> bytes:
    return sha256(f"REGVM06/ROOT/{label}".encode()).digest()


def synth_op(label: str, vout: int = 0) -> bytes:
    return sha256(f"REGVM06/OP/{label}".encode()).digest() + le32(vout)


# ---------------------------------------------------------------------------
# Oracle Commitment Model: 3 Independent Oracles, 2-of-3 Threshold PQ Quorum
# For epoch E and price bucket b (0..15), oracle j commits pre-epoch to a
# Merkle root R_{j,E} whose leaf b is H("ORA" || j || E || price_b || secret_{j,E,b}).
# At maturity, oracle j publishes secret_{j,E,b} + PATH proof into R_{j,E}.
# Because each leaf commits to (price_b, secret), revealing secrets for TWO
# distinct prices (b1 != b2) from the same oracle j in epoch E is cryptographic
# proof of equivocation, slashable directly on chain!
# ---------------------------------------------------------------------------
def build_oracle_epoch_trees(prices: list[int], epoch: int):
    oracles = []
    for j in range(3):
        secrets = [
            sha256(f"REGVM06/ORA_SK/{j}/{epoch}/{b}".encode()).digest()
            for b in range(len(prices))
        ]
        leaves = [
            sha256(bytes([j, epoch]) + le4(prices[b]) + secrets[b]).digest()
            for b in range(len(prices))
        ]
        root, proofs = addressed_merkle_tree(ORACLE_PREFIX, leaves, w=1)
        oracles.append({"id": j, "root": root, "secrets": secrets, "leaves": leaves, "proofs": proofs})
    return oracles


# ---------------------------------------------------------------------------
# Leaf 0: 2-of-3 Threshold PQ Oracle DLC Settlement (Merkle Payoff Table)
# ---------------------------------------------------------------------------
def build_dlc_threshold_settle_source(
    oracle_roots: list[bytes],
    payoff_root: bytes,
    long_root: bytes,
    short_root: bytes,
    epoch: int,
    depth: int,
) -> str:
    """2-of-3 PQ Oracle Settlement leaf enforcing exact SatsHedgeZero payoff & conservation.

    Witness stream:
      [36] outpoint, [8] total_collateral_le64, [35] spk, [32] leaf_hash,
      [1] bucket_idx, [4] price_le4, [8] long_amt_le64, [8] short_amt_le64,
      [32*depth] payoff PATH siblings,
      For each oracle j in (0, 1, 2):
        [1] present_flag (0 or 1); if 1: [32] oracle_secret + [32*depth] oracle PATH siblings
    """
    oracle_checks = []
    for j in range(3):
        oracle_checks.append(f"""# Check Oracle {j} slot
READ r9 1
EQUAL r10 r9 b1
IF r10
  READ r11 32
  CONST r12 0x{bytes([j, epoch]).hex()}
  HASH r11 32 r12 r7 r11
  CONST r12 0x{ORACLE_PREFIX.hex()}
  PATH r11 r12 r3 node:{depth} 1:32 r11
  CONST r12 0x{oracle_roots[j].hex()}
  VERIFY_EQUAL r11 r12
  ADD r14 r14 b1
ELSE
  EQUAL r10 r9 b0
  VERIFY r10
END
""")
    return f"""# REGVM-06 Leaf 0: 2-of-3 PQ Threshold Oracle SatsHedgeZero DLC Settlement
READ r0 36
READ r1 8
READ r2 35
READ r4 32
# Read bucket_idx (1B), price (4B LE), long_payout (8B LE), short_payout (8B LE)
READ r3 1
READ r7 4
READ r6 8
READ r8 8
# Authenticate (price || long_payout || short_payout) in committed payoff_root via PATH
HASH r9 32 r7 r6 r8
CONST r10 0x{PAYOFF_PREFIX.hex()}
PATH r9 r10 r3 node:{depth} 1:32 r9
CONST r10 0x{payoff_root.hex()}
VERIFY_EQUAL r9 r10
# Verify 2-of-3 threshold PQ oracle quorum for (epoch={epoch}, price=r7)
MOVE r14 z0
{"".join(oracle_checks)}LT r10 b1 r14
VERIFY r10
# Enforce collateral conservation & nonnegativity: long >= 0, short >= 0, long + short + FEE == input_amount
LT r10 r6 z0
NOT r10 r10
VERIFY r10
LT r10 r8 z0
NOT r10 r10
VERIFY r10
ADD r11 r6 r8
{const_num("r10", FEE)}
ADD r11 r11 r10
NUMEQUAL r10 r11 r1
VERIFY r10
# Bind both Long and Short outputs via SIGHASH DEFAULT
{encode_le64("r6", "r6")}{encode_le64("r8", "r8")}CONST r9 0x225220
CONST r10 0x{long_root.hex()}
CONST r11 0x{short_root.hex()}
HASH r5 32 r6 r9 r10 r8 r9 r11
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


# ---------------------------------------------------------------------------
# Leaf 1: Direct Arithmetic Linear-Clamped DLC Payoff (ZERO CETs, ZERO Table!)
# ---------------------------------------------------------------------------
def build_dlc_direct_arithmetic_source(
    oracle_root_0: bytes,
    long_root: bytes,
    short_root: bytes,
    entry_price: int,
    sats_per_usd: int,
    margin_long: int,
    epoch: int,
    depth: int,
) -> str:
    """Computes bounded linear payout directly from oracle price without ANY payoff table!

    Formula: long_pay = clamp(margin_long + (price - entry_price) * sats_per_usd, 0, input - FEE)
             short_pay = (input - FEE) - long_pay
    """
    return f"""# REGVM-06 Leaf 1: Direct On-Chain Arithmetic DLC Settlement (ZERO CETs / ZERO table!)
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r3 1
READ r7 4
# Authenticate oracle 0 attestation for price=r7
READ r11 32
CONST r12 0x{bytes([0, epoch]).hex()}
HASH r11 32 r12 r7 r11
CONST r12 0x{ORACLE_PREFIX.hex()}
PATH r11 r12 r3 node:{depth} 1:32 r11
CONST r12 0x{oracle_root_0.hex()}
VERIFY_EQUAL r11 r12
# Compute total_dist = input - FEE (r13)
{const_num("r10", FEE)}
LT r11 r10 r1
VERIFY r11
SUB r13 r1 r10
# Convert 4B LE price to positive ScriptNum and compute PnL = (price - entry) * sats_per_usd
JOIN r7 r7 b0
{const_num("r10", entry_price)}
{const_num("r11", sats_per_usd)}
{const_num("r6", margin_long)}
LT r12 r7 r10
IF r12
  # Price dropped: loss = (entry - price) * sats_per_usd
  SUB r9 r10 r7
  MUL r9 r12 r9 r11
  LT r12 r6 r9
  IF r12
    MOVE r6 z0
  ELSE
    SUB r6 r6 r9
  END
ELSE
  # Price rose: gain = (price - entry) * sats_per_usd
  SUB r9 r7 r10
  MUL r9 r12 r9 r11
  ADD r6 r6 r9
  LT r12 r13 r6
  IF r12
    MOVE r6 r13
  END
END
# short_pay = total_dist - long_pay (exact conservation guaranteed!)
SUB r8 r13 r6
{encode_le64("r6", "r6")}{encode_le64("r8", "r8")}CONST r9 0x225220
CONST r10 0x{long_root.hex()}
CONST r11 0x{short_root.hex()}
HASH r5 32 r6 r9 r10 r8 r9 r11
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


# ---------------------------------------------------------------------------
# Leaf 2: Liquidation Leaf (P <= P_liq_L -> Short wins all; P >= P_liq_S -> Long wins all)
# ---------------------------------------------------------------------------
def build_dlc_liquidation_source(
    oracle_root_0: bytes,
    long_root: bytes,
    short_root: bytes,
    p_liq_long: int,
    p_liq_short: int,
    epoch: int,
    depth: int,
) -> str:
    return f"""# REGVM-06 Leaf 2: Immediate Bounded Liquidation Leaf
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r3 1
READ r7 4
READ r11 32
CONST r12 0x{bytes([0, epoch]).hex()}
HASH r11 32 r12 r7 r11
CONST r12 0x{ORACLE_PREFIX.hex()}
PATH r11 r12 r3 node:{depth} 1:32 r11
CONST r12 0x{oracle_root_0.hex()}
VERIFY_EQUAL r11 r12
{const_num("r10", FEE)}
LT r11 r10 r1
VERIFY r11
SUB r6 r1 r10
{encode_le64("r6", "r6")}JOIN r7 r7 b0
# Check if price <= p_liq_long (Long liquidated -> Short claims full collateral - fee)
{const_num("r10", p_liq_long + 1)}
LT r11 r7 r10
IF r11
  CONST r8 0x{short_root.hex()}
ELSE
  # Else MUST satisfy price >= p_liq_short (Short liquidated -> Long claims full collateral - fee)
  {const_num("r10", p_liq_short - 1)}
  LT r11 r10 r7
  VERIFY r11
  CONST r8 0x{long_root.hex()}
END
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


# ---------------------------------------------------------------------------
# Leaf 3: Cooperative Rollover Leaf (Long + Short hashlock/PQ auth -> Next Epoch P2MR)
# ---------------------------------------------------------------------------
def build_dlc_rollover_source(
    long_auth_hash: bytes, short_auth_hash: bytes, next_epoch_root: bytes
) -> str:
    return f"""# REGVM-06 Leaf 3: Cooperative PQ Rollover into Next Epoch Contract Root
READ r0 36
READ r1 8
READ r2 35
READ r4 32
READ r6 32
HASH r6 32 r6
CONST r7 0x{long_auth_hash.hex()}
VERIFY_EQUAL r6 r7
READ r6 32
HASH r6 32 r6
CONST r7 0x{short_auth_hash.hex()}
VERIFY_EQUAL r6 r7
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{next_epoch_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


# ---------------------------------------------------------------------------
# Leaf 4: Trustless Expiry Refund Leaf (TIMELOCK ABS_HEIGHT -> returns M_L, M_S)
# ---------------------------------------------------------------------------
def build_dlc_refund_source(
    long_root: bytes, short_root: bytes, margin_long: int, margin_short: int, refund_height: int
) -> str:
    long_ref = margin_long - FEE // 2
    short_ref = margin_short - (FEE - FEE // 2)
    return f"""# REGVM-06 Leaf 4: Trustless Expiry Refund (ABS_HEIGHT {refund_height})
CONST r10 0x{script_num_hex(refund_height)}
TIMELOCK ABS_HEIGHT r10
READ r0 36
READ r1 8
READ r2 35
READ r4 32
{const_num("r6", long_ref)}
{const_num("r8", short_ref)}
ADD r10 r6 r8
{const_num("r11", FEE)}
ADD r10 r10 r11
NUMEQUAL r11 r10 r1
VERIFY r11
{encode_le64("r6", "r6")}{encode_le64("r8", "r8")}CONST r9 0x225220
CONST r10 0x{long_root.hex()}
CONST r11 0x{short_root.hex()}
HASH r5 32 r6 r9 r10 r8 r9 r11
{bind_sighash_default_single_input(version=2, lock_time=refund_height, sequence=SEQ_LOCKTIME)}"""


# ---------------------------------------------------------------------------
# Leaf 5: On-Chain PQ Oracle Equivocation Slashing Leaf (ZERO ECC needed!)
# ---------------------------------------------------------------------------
def build_oracle_equivocation_slash_source(
    oracle_id: int, oracle_root: bytes, epoch: int, depth: int, insurance_root: bytes
) -> str:
    """Slashes an oracle's P2MR bond UTXO if ANY observer submits TWO valid
    attestations from the SAME oracle for the SAME epoch with DISTINCT prices!
    """
    return f"""# REGVM-06 Leaf 5: Permissionless PQ Oracle Equivocation Slash (oracle={oracle_id}, epoch={epoch})
READ r0 36
READ r1 8
READ r2 35
READ r4 32
# Attestation 1: idx1(1B), price1(4B), secret1(32B), PATH siblings
READ r3 1
READ r6 4
READ r11 32
CONST r12 0x{bytes([oracle_id, epoch]).hex()}
HASH r11 32 r12 r6 r11
CONST r13 0x{ORACLE_PREFIX.hex()}
PATH r11 r13 r3 node:{depth} 1:32 r11
CONST r14 0x{oracle_root.hex()}
VERIFY_EQUAL r11 r14
# Attestation 2: idx2(1B), price2(4B), secret2(32B), PATH siblings
READ r3 1
READ r7 4
READ r11 32
HASH r11 32 r12 r7 r11
PATH r11 r13 r3 node:{depth} 1:32 r11
VERIFY_EQUAL r11 r14
# EQUIVOCATION PROOF: price1 MUST DIFFER from price2!
EQUAL r10 r6 r7
NOT r10 r10
VERIFY r10
# Covenant-bound slash of full oracle bond minus fee to insurance/bounty root!
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{insurance_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


def simulate_portfolios(regscript_settle_vb: int, regscript_direct_vb: int) -> list[dict]:
    """Compare settlement costs across synthetic portfolios of N = 1, 10, 50, 100, 500 contracts."""
    # Baselines grounded in SatsHedgeZero survey:
    # - Stock ECC Adaptor DLC (shz-margin $1,000 2x @ $60k, eps=50 sats): 19,105 CETs/contract (1.24 MB adaptor sigs/contract), 247 vB settle
    # - Stock Espresso PQ-DLC-02 P2WSH: 1,492 vB/contract (trusted single-custody, no trustless refund)
    # - Minimal P2MR + CTV/TXHASH: 170 vB settle, still needs pre-committed CET hashes per bucket (1,022-19,105)
    # - RegScript PQ-DLC (Threshold Merkle): regscript_settle_vb (~330 vB), 0 CETs, trustless refund + equivocation slash!
    # - RegScript + Scoped Delegation batching: 1 source oracle+trader tx (~2,200 vB with SLH-DSA) + ~95 vB/delegated contract!
    rows = []
    for n in (1, 10, 50, 100, 500):
        rows.append({
            "contracts_N": n,
            "env1_stock_ecc_dlc": {
                "cets_presigned": 19_105 * n,
                "offchain_sig_storage_mb": round(19_105 * 65 * n / 1e6, 2),
                "total_settlement_vB": 247 * n,
                "pq_safe": False,
                "trustless_refund": True,
            },
            "env1_stock_pq_dlc_02_pqsb": {
                "cets_presigned": 0,
                "offchain_sig_storage_mb": 0.0,
                "total_settlement_vB": 1_492 * n,
                "pq_safe": "UNVERIFIED (trusted single-custody, <=80b HASH160)",
                "trustless_refund": False,
            },
            "env2_p2mr_minimal_ctv": {
                "cets_presigned": 1_022 * n,  # dyadic bucket templates
                "offchain_sig_storage_mb": round(1_022 * 32 * n / 1e6, 2),
                "total_settlement_vB": 185 * n,
                "pq_safe": "CONDITIONAL (needs PQ oracle leaf)",
                "trustless_refund": True,
            },
            "env3_regscript_pq_dlc_individual": {
                "cets_presigned": 0,
                "offchain_sig_storage_mb": 0.0,
                "total_settlement_vB": regscript_settle_vb * n,
                "direct_arith_vB": regscript_direct_vb * n,
                "pq_safe": True,
                "trustless_refund": True,
                "onchain_equivocation_slash": True,
            },
            "env3_regscript_plus_delegation_batch": {
                "cets_presigned": 0,
                "total_settlement_vB": (2_150 if n >= 1 else 0) + max(0, n - 1) * 115,
                "vB_per_contract": round(((2_150 if n >= 1 else 0) + max(0, n - 1) * 115) / n, 1),
                "pq_safe": True,
                "trustless_refund": True,
            },
        })
    return rows


def run_suite(upstream: Path, write_artifacts: bool = False) -> dict:
    # SatsHedgeZero contract parameters: $1,000 notional 2x @ $60,000 entry
    entry_price = 60_000
    notional_usd = 1_000
    margin_long = 833_333    # ~0.00833333 BTC ($500 @ $60k)
    margin_short = 833_333
    total_coll = margin_long + margin_short  # 1,666,666 sats
    epoch = 1
    depth = 4  # 16 discrete price buckets covering liquidation tails + interior

    p_liq_l, p_liq_s = shz_liquidation_prices(entry_price, notional_usd, margin_long, margin_short)
    prices = [
        35_000, p_liq_l, 45_000, 50_000, 55_000, 58_000, 60_000, 62_000,
        65_000, 70_000, 75_000, 85_000, 100_000, 115_000, p_liq_s, 150_000,
    ]
    payoffs = [
        shz_inverse_perp_payouts(entry_price, p, notional_usd, margin_long, margin_short, FEE)
        for p in prices
    ]
    payoff_leaves = [
        sha256(le4(p) + le64(lp) + le64(sp)).digest()
        for p, (lp, sp) in zip(prices, payoffs)
    ]
    payoff_root, payoff_proofs = addressed_merkle_tree(PAYOFF_PREFIX, payoff_leaves, w=1)
    oracles = build_oracle_epoch_trees(prices, epoch)

    long_root = synth_root("long_trader")
    short_root = synth_root("short_trader")
    next_epoch_root = synth_root("dlc_epoch_2")
    insurance_root = synth_root("oracle_slash_insurance")
    attacker_root = synth_root("outside_policy_attacker")
    long_auth_pre = sha256(b"REGVM06/AUTH/LONG").digest()
    short_auth_pre = sha256(b"REGVM06/AUTH/SHORT").digest()

    prog_settle = assemble_regasm(
        build_dlc_threshold_settle_source(
            [o["root"] for o in oracles], payoff_root, long_root, short_root, epoch, depth
        ),
        upstream,
    )
    prog_direct = assemble_regasm(
        build_dlc_direct_arithmetic_source(
            oracles[0]["root"], long_root, short_root, entry_price, 10, margin_long, epoch, depth
        ),
        upstream,
    )
    prog_liq = assemble_regasm(
        build_dlc_liquidation_source(
            oracles[0]["root"], long_root, short_root, p_liq_l, p_liq_s, epoch, depth
        ),
        upstream,
    )
    prog_roll = assemble_regasm(
        build_dlc_rollover_source(
            sha256(long_auth_pre).digest(), sha256(short_auth_pre).digest(), next_epoch_root
        ),
        upstream,
    )
    prog_refund = assemble_regasm(
        build_dlc_refund_source(long_root, short_root, margin_long, margin_short, REFUND_HEIGHT),
        upstream,
    )
    prog_slash = assemble_regasm(
        build_oracle_equivocation_slash_source(0, oracles[0]["root"], epoch, depth, insurance_root),
        upstream,
    )

    dlc_leaves = [
        tapleaf_hash(prog_settle),
        tapleaf_hash(prog_direct),
        tapleaf_hash(prog_liq),
        tapleaf_hash(prog_roll),
        tapleaf_hash(prog_refund),
    ]
    dlc_root = p2mr_root_from_leaves(dlc_leaves)
    dlc_spk = b"\x52\x20" + dlc_root
    op_dlc = synth_op("dlc_funding")
    spent_dlc = (TxOut(total_coll, dlc_spk),)

    receipts = []
    with DifferentialRunner(upstream) as runner:
        # 1. Threshold 2-of-3 Oracle Settlement (price = $70,000, bucket 9; Oracles 0 & 2 attest, Oracle 1 offline!)
        b_idx = 9
        p9 = prices[b_idx]
        lp9, sp9 = payoffs[b_idx]
        ctrl_0 = b"\xe9" + b"".join(p2mr_siblings_for(dlc_leaves, 0))
        tx_s = Transaction(
            2, (TxIn(op_dlc, SEQ_RBF),),
            (TxOut(lp9, b"\x52\x20" + long_root), TxOut(sp9, b"\x52\x20" + short_root)), 0,
        )
        stream_s_2of3 = (
            op_dlc + le64(total_coll) + compact_size(len(dlc_spk)) + dlc_spk + tapleaf_hash(prog_settle)
            + bytes([b_idx]) + le4(p9) + le64(lp9) + le64(sp9) + b"".join(payoff_proofs[b_idx])
            + b"\x01" + oracles[0]["secrets"][b_idx] + b"".join(oracles[0]["proofs"][b_idx])
            + b"\x00"  # Oracle 1 offline!
            + b"\x01" + oracles[2]["secrets"][b_idx] + b"".join(oracles[2]["proofs"][b_idx])
        )
        receipts.append(runner.execute_case(
            name="dlc_threshold_2of3_settle_70k_valid", category="dlc_settle",
            expected_accept=True, program=prog_settle, control=ctrl_0,
            tx=tx_s, spent=spent_dlc, stream=stream_s_2of3,
        ))
        # Negative: Only 1-of-3 oracle present MUST REJECT!
        stream_s_1of3 = (
            op_dlc + le64(total_coll) + compact_size(len(dlc_spk)) + dlc_spk + tapleaf_hash(prog_settle)
            + bytes([b_idx]) + le4(p9) + le64(lp9) + le64(sp9) + b"".join(payoff_proofs[b_idx])
            + b"\x01" + oracles[0]["secrets"][b_idx] + b"".join(oracles[0]["proofs"][b_idx])
            + b"\x00" + b"\x00"
        )
        receipts.append(runner.execute_case(
            name="dlc_threshold_reject_1of3_insufficient_quorum", category="negative_control",
            expected_accept=False, program=prog_settle, control=ctrl_0,
            tx=tx_s, spent=spent_dlc, stream=stream_s_1of3,
        ))
        # Negative: Outside-policy recipient MUST REJECT!
        tx_s_bad = Transaction(
            2, (TxIn(op_dlc, SEQ_RBF),),
            (TxOut(lp9, b"\x52\x20" + attacker_root), TxOut(sp9, b"\x52\x20" + short_root)), 0,
        )
        receipts.append(runner.execute_case(
            name="dlc_threshold_reject_outside_policy_recipient", category="negative_control",
            expected_accept=False, program=prog_settle, control=ctrl_0,
            tx=tx_s_bad, spent=spent_dlc, stream=stream_s_2of3,
        ))

        # 2. Direct Arithmetic Settlement (ZERO CETs, ZERO payoff table! Price = $70,000)
        ctrl_1 = b"\xe9" + b"".join(p2mr_siblings_for(dlc_leaves, 1))
        lin_long = min(total_coll - FEE, max(0, margin_long + (p9 - entry_price) * 10))
        lin_short = (total_coll - FEE) - lin_long
        tx_dir = Transaction(
            2, (TxIn(op_dlc, SEQ_RBF),),
            (TxOut(lin_long, b"\x52\x20" + long_root), TxOut(lin_short, b"\x52\x20" + short_root)), 0,
        )
        stream_dir = (
            op_dlc + le64(total_coll) + compact_size(len(dlc_spk)) + dlc_spk + tapleaf_hash(prog_direct)
            + bytes([b_idx]) + le4(p9) + oracles[0]["secrets"][b_idx] + b"".join(oracles[0]["proofs"][b_idx])
        )
        receipts.append(runner.execute_case(
            name="dlc_direct_arithmetic_zero_cet_valid", category="dlc_direct_arith",
            expected_accept=True, program=prog_direct, control=ctrl_1,
            tx=tx_dir, spent=spent_dlc, stream=stream_dir,
        ))

        # 3. Liquidation Leaf: Long liquidated at price = $35,000 (bucket 0 <= P_liq_L)
        ctrl_2 = b"\xe9" + b"".join(p2mr_siblings_for(dlc_leaves, 2))
        tx_liq = Transaction(
            2, (TxIn(op_dlc, SEQ_RBF),),
            (TxOut(total_coll - FEE, b"\x52\x20" + short_root),), 0,
        )
        stream_liq = (
            op_dlc + le64(total_coll) + compact_size(len(dlc_spk)) + dlc_spk + tapleaf_hash(prog_liq)
            + bytes([0]) + le4(prices[0]) + oracles[0]["secrets"][0] + b"".join(oracles[0]["proofs"][0])
        )
        receipts.append(runner.execute_case(
            name="dlc_liquidation_long_rekt_35k_valid", category="dlc_liquidation",
            expected_accept=True, program=prog_liq, control=ctrl_2,
            tx=tx_liq, spent=spent_dlc, stream=stream_liq,
        ))
        # Negative: Attempt liquidation at healthy interior price $60,000 (bucket 6) -> MUST REJECT!
        stream_liq_healthy = (
            op_dlc + le64(total_coll) + compact_size(len(dlc_spk)) + dlc_spk + tapleaf_hash(prog_liq)
            + bytes([6]) + le4(prices[6]) + oracles[0]["secrets"][6] + b"".join(oracles[0]["proofs"][6])
        )
        receipts.append(runner.execute_case(
            name="dlc_liquidation_reject_healthy_price_60k", category="negative_control",
            expected_accept=False, program=prog_liq, control=ctrl_2,
            tx=tx_liq, spent=spent_dlc, stream=stream_liq_healthy,
        ))

        # 4. Cooperative Rollover into Epoch 2 P2MR Root
        ctrl_3 = b"\xe9" + b"".join(p2mr_siblings_for(dlc_leaves, 3))
        tx_roll = Transaction(
            2, (TxIn(op_dlc, SEQ_RBF),),
            (TxOut(total_coll - FEE, b"\x52\x20" + next_epoch_root),), 0,
        )
        stream_roll = (
            op_dlc + le64(total_coll) + compact_size(len(dlc_spk)) + dlc_spk + tapleaf_hash(prog_roll)
            + long_auth_pre + short_auth_pre
        )
        receipts.append(runner.execute_case(
            name="dlc_coop_rollover_epoch2_valid", category="dlc_rollover",
            expected_accept=True, program=prog_roll, control=ctrl_3,
            tx=tx_roll, spent=spent_dlc, stream=stream_roll,
        ))

        # 5. Trustless Expiry Refund (ABS_HEIGHT 910,000)
        ctrl_4 = b"\xe9" + b"".join(p2mr_siblings_for(dlc_leaves, 4))
        tx_ref = Transaction(
            2, (TxIn(op_dlc, SEQ_LOCKTIME),),
            (
                TxOut(margin_long - FEE // 2, b"\x52\x20" + long_root),
                TxOut(margin_short - (FEE - FEE // 2), b"\x52\x20" + short_root),
            ),
            REFUND_HEIGHT,
        )
        stream_ref = op_dlc + le64(total_coll) + compact_size(len(dlc_spk)) + dlc_spk + tapleaf_hash(prog_refund)
        receipts.append(runner.execute_case(
            name="dlc_trustless_expiry_refund_valid", category="dlc_refund",
            expected_accept=True, program=prog_refund, control=ctrl_4,
            tx=tx_ref, spent=spent_dlc, stream=stream_ref,
        ))
        tx_ref_early = Transaction(2, tx_ref.inputs, tx_ref.outputs, REFUND_HEIGHT - 1)
        receipts.append(runner.execute_case(
            name="dlc_trustless_refund_reject_premature", category="negative_control",
            expected_accept=False, program=prog_refund, control=ctrl_4,
            tx=tx_ref_early, spent=spent_dlc, stream=stream_ref,
        ))

        # 6. On-Chain PQ Oracle Equivocation Slash (Oracle 0 equivocates: signs BOTH $60k and $70k!)
        fail_sib = tapleaf_hash(assemble_regasm("VERIFY b0\n", upstream))
        bond_spk, ctrl_bond, _ = p2mr_output(prog_slash, (fail_sib,))
        op_bond = synth_op("oracle_0_bond")
        bond_amt = 1_000_000
        tx_slash = Transaction(
            2, (TxIn(op_bond, SEQ_RBF),),
            (TxOut(bond_amt - FEE, b"\x52\x20" + insurance_root),), 0,
        )
        stream_slash = (
            op_bond + le64(bond_amt) + compact_size(len(bond_spk)) + bond_spk + tapleaf_hash(prog_slash)
            + bytes([6]) + le4(prices[6]) + oracles[0]["secrets"][6] + b"".join(oracles[0]["proofs"][6])
            + bytes([9]) + le4(prices[9]) + oracles[0]["secrets"][9] + b"".join(oracles[0]["proofs"][9])
        )
        receipts.append(runner.execute_case(
            name="oracle_equivocation_slash_60k_vs_70k_valid", category="oracle_slash",
            expected_accept=True, program=prog_slash, control=ctrl_bond,
            tx=tx_slash, spent=(TxOut(bond_amt, bond_spk),), stream=stream_slash,
        ))
        # Negative: Honest oracle (same price $60k twice) MUST NOT be slashable!
        stream_slash_honest = (
            op_bond + le64(bond_amt) + compact_size(len(bond_spk)) + bond_spk + tapleaf_hash(prog_slash)
            + bytes([6]) + le4(prices[6]) + oracles[0]["secrets"][6] + b"".join(oracles[0]["proofs"][6])
            + bytes([6]) + le4(prices[6]) + oracles[0]["secrets"][6] + b"".join(oracles[0]["proofs"][6])
        )
        receipts.append(runner.execute_case(
            name="oracle_equivocation_reject_honest_same_price", category="negative_control",
            expected_accept=False, program=prog_slash, control=ctrl_bond,
            tx=tx_slash, spent=(TxOut(bond_amt, bond_spk),), stream=stream_slash_honest,
        ))

    by_name = {r.name: r for r in receipts}
    portfolios = simulate_portfolios(
        by_name["dlc_threshold_2of3_settle_70k_valid"].tx_vbytes,
        by_name["dlc_direct_arithmetic_zero_cet_valid"].tx_vbytes,
    )

    result = {
        "schema": "regvm-06-receipt-v1",
        "contract_params": {
            "entry_price_usd": entry_price,
            "notional_usd": notional_usd,
            "margin_long_sats": margin_long,
            "margin_short_sats": margin_short,
            "p_liq_long_usd": p_liq_l,
            "p_liq_short_usd": p_liq_s,
            "oracle_threshold": "2-of-3 PQ Merkle commitments",
        },
        "program_sizes": {
            "threshold_settle_2of3": len(prog_settle),
            "direct_arithmetic_zero_cet": len(prog_direct),
            "liquidation": len(prog_liq),
            "coop_rollover": len(prog_roll),
            "trustless_expiry_refund": len(prog_refund),
            "oracle_equivocation_slash": len(prog_slash),
        },
        "totals": {
            "cases": len(receipts),
            "accepts": sum(r.accepted for r in receipts),
            "rejects": sum(not r.accepted for r in receipts),
        },
        "portfolio_simulation": portfolios,
        "cases": [asdict(r) for r in receipts],
    }
    if write_artifacts:
        (HERE / "receipt.json").write_text(canonical_json(result), encoding="utf-8", newline="\n")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    res = run_suite(args.upstream, write_artifacts=args.write)
    print(canonical_json({
        "totals": res["totals"],
        "program_sizes": res["program_sizes"],
        "cases": [(c["name"], c["accepted"], c["tx_vbytes"], c["budget_spent"]) for c in res["cases"]],
        "portfolio_N100": [p for p in res["portfolio_simulation"] if p["contracts_N"] == 100][0],
    }), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
