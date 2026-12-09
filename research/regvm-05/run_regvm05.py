#!/usr/bin/env python3
"""REGVM-05: Keyless BitVM Dispute Lifecycle in Native RegScript.

Eliminates ALL disposable elliptic-curve setup keys and presigned transaction
graphs by combining P2MR recursive state-leaf covenants (`SIGHASH DEFAULT`),
native `PATH` authenticated witness publication, native `MUL` fraud-proof
verification, and `TIMELOCK REL_BLOCKS` timeout/recovery rules.

Executes the full 5-transition Keyless BitVM lifecycle differentially on
native C11 `libregister.so` + Python VM:
  1. ClaimCommit   : Vault -> ClaimedState (locks operator collateral + trace_root)
  2. ChallengeOpen : ClaimedState -> ChallengedState (permissionless challenge_idx)
  3. WitnessRespond: ChallengedState -> RespondedState (authenticated PATH witness)
  4. FraudDisprove : RespondedState -> Slashed (permissionless native MUL fraud proof;
                     front-run-proof covenant binding reward to challenger + pool!)
  5. TimeoutSettle : ClaimedState -> Operator payout after REL_BLOCKS 144 (optimistic)
  6. ChallengeWin  : ChallengedState -> Challenger slash after REL_BLOCKS 48 (non-response)

Includes negative controls (attempting to disprove an honest step, premature
timeouts, front-run diversion of slashed collateral) and direct quantitative
comparison against EspressoVM and conventional BitVM3.
"""
from __future__ import annotations

import argparse
from collections import Counter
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
    state_leaf_prefix_hex,
    state_leaf_program,
    tag_hex,
    tapbranch_sorted,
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
    tapbranch,
    tapleaf_hash,
)

HERE = Path(__file__).resolve().parent
M31_P = (1 << 31) - 1
FEE = 1_000
SEQ_RBF = 0xFFFFFFFD
CHALLENGE_WINDOW = 144
RESPONSE_WINDOW = 48
TRACE_PREFIX = b"REGVM05/TRACE/"
TRACE_DEPTH = 4  # 16 computation steps per trace tree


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


def synth_root(tag: str) -> bytes:
    return sha256(f"REGVM05/ROOT/{tag}".encode()).digest()


def synth_op(tag: str, vout: int = 0) -> bytes:
    return sha256(f"REGVM05/OP/{tag}".encode()).digest() + le32(vout)


# ---------------------------------------------------------------------------
# Keyless BitVM Covenant Leaves (all P2MR, ZERO ECC keys, ZERO presigs!)
# ---------------------------------------------------------------------------
def build_timeout_settle_source(operator_root: bytes, delay: int) -> str:
    """Optimistic settlement: operator claims full reserve minus fee after `delay` blocks."""
    return f"""# REGVM-05 Leaf: Optimistic Timeout Settlement (REL_BLOCKS {delay})
CONST r10 0x{script_num_hex(delay)}
TIMELOCK REL_BLOCKS r10
READ r0 36
READ r1 8
READ r2 35
READ r4 32
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{operator_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=delay)}"""


def build_challenge_timeout_slash_source(
    challenger_root: bytes, pool_root: bytes, reward_sats: int, delay: int
) -> str:
    """Timeout slash: if operator fails to respond in `delay` blocks, challenger + pool claim."""
    return f"""# REGVM-05 Leaf: Operator Non-Response Timeout Slash (REL_BLOCKS {delay})
CONST r10 0x{script_num_hex(delay)}
TIMELOCK REL_BLOCKS r10
READ r0 36
READ r1 8
READ r2 35
READ r4 32
{const_num("r7", reward_sats + FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}{const_num("r7", reward_sats)}
{encode_le64("r7", "r7")}CONST r8 0x{challenger_root.hex()}
CONST r10 0x{pool_root.hex()}
CONST r9 0x225220
HASH r5 32 r7 r9 r8 r6 r9 r10
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=delay)}"""


def build_fraud_disprove_source(
    trace_root: bytes, challenger_root: bytes, pool_root: bytes, reward_sats: int
) -> str:
    """Permissionless front-run-proof Fraud Disprove Leaf!

    Authenticates an operator's committed trace step `(a, b, claimed_prod)`
    at `step_idx` against `trace_root` via native `PATH`, computes exact
    `(a * b) mod M31_P` using `MUL` + witness quotient `q` & true remainder `r_true`,
    and VERIFIES `r_true != claimed_prod` (proving the operator's trace step is
    mathematically fraudulent!). Then covenant-binds Output 0 (challenger reward)
    and Output 1 (pool recovery) via `SIGHASH DEFAULT` so miners CANNOT front-run!
    """
    return f"""# REGVM-05 Leaf: Permissionless Native-MUL Fraud Disprove (zero ECC keys!)
READ r0 36
READ r1 8
READ r2 35
READ r4 32
# Read disputed step: step_idx(1B), a(4B LE), b(4B LE), claimed(4B LE), + PATH siblings
READ r3 1
READ r6 4
READ r7 4
READ r8 4
# Authenticate step leaf = SHA256(a || b || claimed) in committed trace_root via PATH!
HASH r9 32 r6 r7 r8
CONST r10 0x{TRACE_PREFIX.hex()}
PATH r9 r10 r3 node:{TRACE_DEPTH} 1:32 r9
CONST r10 0x{trace_root.hex()}
VERIFY_EQUAL r9 r10
# Convert a, b, claimed to guaranteed nonnegative ScriptNums (< M31_P)
CONST r5 0x{script_num_hex(M31_P)}
JOIN r6 r6 b0
JOIN r7 r7 b0
JOIN r8 r8 b0
LT r10 r6 r5
VERIFY r10
LT r10 r7 r5
VERIFY r10
LT r10 r8 r5
VERIFY r10
# Read true quotient q_true and true remainder r_true, prove a*b == q_true*p + r_true with r_true < p
READ r9 4
READ r10 4
JOIN r9 r9 b0
JOIN r10 r10 b0
LT r11 r9 r5
VERIFY r11
LT r11 r10 r5
VERIFY r11
MUL r11 r12 r6 r7
MUL r13 r12 r9 r5
ADD r13 r13 r10
NUMEQUAL r12 r11 r13
VERIFY r12
# FRAUD CONDITION: true remainder r_true (r10) MUST DIFFER from operator's claimed (r8)!
NUMEQUAL r12 r10 r8
NOT r12 r12
VERIFY r12
# Covenant-bound collateral slash: Output 0 = reward to challenger, Output 1 = remainder to honest pool
{const_num("r7", reward_sats + FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}{const_num("r7", reward_sats)}
{encode_le64("r7", "r7")}CONST r8 0x{challenger_root.hex()}
CONST r10 0x{pool_root.hex()}
CONST r9 0x225220
HASH r5 32 r7 r9 r8 r6 r9 r10
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


def build_state_transition_leaf(next_p2mr_root: bytes, label: str) -> str:
    """Covenant transition leaf moving full collateral (minus fixed fee) into `next_p2mr_root`."""
    return f"""# REGVM-05 Leaf: Keyless State Transition ({label})
READ r0 36
READ r1 8
READ r2 35
READ r4 32
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{next_p2mr_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


def build_witness_response_leaf(
    trace_root: bytes, next_responded_root: bytes, expected_step_idx: int
) -> str:
    """Operator publishes authenticated witness for `expected_step_idx` against `trace_root`
    and rolls collateral into `RespondedState` (where fraud disprove or final payout live).
    """
    return f"""# REGVM-05 Leaf: Authenticated Witness Publication (step={expected_step_idx})
READ r0 36
READ r1 8
READ r2 35
READ r4 32
# Read witness opening (a, b, claimed) for challenged step and authenticate via PATH
READ r6 4
READ r7 4
READ r8 4
HASH r9 32 r6 r7 r8
CONST r10 0x{TRACE_PREFIX.hex()}
{const_num("r3", expected_step_idx)}
PATH r9 r10 r3 node:{TRACE_DEPTH} 1:32 r9
CONST r10 0x{trace_root.hex()}
VERIFY_EQUAL r9 r10
# Roll collateral cleanly into RespondedState P2MR root
{const_num("r7", FEE)}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
{encode_le64("r6", "r6")}CONST r8 0x{next_responded_root.hex()}
CONST r9 0x225220
HASH r5 32 r6 r9 r8
{bind_sighash_default_single_input(version=2, lock_time=0, sequence=SEQ_RBF)}"""


def run_suite(upstream: Path, write_artifacts: bool = False) -> dict:
    operator_root = synth_root("operator")
    challenger_root = synth_root("challenger")
    pool_root = synth_root("honest_pool")
    attacker_root = synth_root("frontrun_attacker")
    reward_sats = 20_000
    initial_collateral = 200_000

    # Build a 16-step M31 computation trace where steps 0..14 are HONEST and step 7 is FRAUDULENT!
    steps = []
    for i in range(16):
        a = (1_000_003 + i * 7_919) % M31_P
        b = (2_000_007 + i * 11_311) % M31_P
        true_prod = (a * b) % M31_P
        claimed_prod = (true_prod + 1) % M31_P if i == 7 else true_prod
        steps.append((a, b, claimed_prod, true_prod))
    trace_leaves = [sha256(le4(a) + le4(b) + le4(c)).digest() for (a, b, c, _) in steps]
    trace_root, trace_proofs = addressed_merkle_tree(TRACE_PREFIX, trace_leaves, w=1)

    # Assemble dispute state machine bottom-up (acyclic P2MR DAG, ZERO presigs!)
    # State 3 (RespondedState): {FraudDisproveLeaf, FinalTimeoutSettleLeaf}
    prog_disprove = assemble_regasm(
        build_fraud_disprove_source(trace_root, challenger_root, pool_root, reward_sats), upstream
    )
    prog_final_settle = assemble_regasm(
        build_timeout_settle_source(operator_root, CHALLENGE_WINDOW), upstream
    )
    resp_leaves = [tapleaf_hash(prog_disprove), tapleaf_hash(prog_final_settle)]
    responded_root = p2mr_root_from_leaves(resp_leaves)
    responded_spk = b"\x52\x20" + responded_root

    # State 2 (ChallengedState at step 7): {WitnessResponseLeaf, ChallengeTimeoutSlashLeaf}
    prog_respond = assemble_regasm(
        build_witness_response_leaf(trace_root, responded_root, expected_step_idx=7), upstream
    )
    prog_chal_timeout = assemble_regasm(
        build_challenge_timeout_slash_source(challenger_root, pool_root, reward_sats, RESPONSE_WINDOW),
        upstream,
    )
    chal_leaves = [tapleaf_hash(prog_respond), tapleaf_hash(prog_chal_timeout)]
    challenged_root = p2mr_root_from_leaves(chal_leaves)
    challenged_spk = b"\x52\x20" + challenged_root

    # State 1 (ClaimedState): {ChallengeOpenLeaf, OptimisticTimeoutSettleLeaf}
    prog_challenge = assemble_regasm(
        build_state_transition_leaf(challenged_root, "Claimed->Challenged(step=7)"), upstream
    )
    prog_opt_settle = prog_final_settle
    claim_leaves = [tapleaf_hash(prog_challenge), tapleaf_hash(prog_opt_settle)]
    claimed_root = p2mr_root_from_leaves(claim_leaves)
    claimed_spk = b"\x52\x20" + claimed_root

    # State 0 (Vault): {ClaimCommitLeaf, ExpiryRecoveryLeaf}
    prog_claim = assemble_regasm(
        build_state_transition_leaf(claimed_root, "Vault->Claimed"), upstream
    )
    fail_sib = tapleaf_hash(assemble_regasm("VERIFY b0\n", upstream))
    vault_spk, ctrl_vault_claim, _ = p2mr_output(prog_claim, (fail_sib,))

    for nm, pb in [
        ("claim_commit", prog_claim),
        ("challenge_open", prog_challenge),
        ("witness_response", prog_respond),
        ("fraud_disprove", prog_disprove),
        ("timeout_settle", prog_final_settle),
        ("challenge_timeout_slash", prog_chal_timeout),
    ]:
        if scan_program_stats(pb, upstream)["has_success_marker"]:
            raise AssertionError(f"SUCCESS marker found in {nm}")

    receipts = []
    with DifferentialRunner(upstream) as runner:
        # Step 1: Vault -> ClaimedState
        op0 = synth_op("vault_utxo")
        bal1 = initial_collateral - FEE
        tx1 = Transaction(2, (TxIn(op0, SEQ_RBF),), (TxOut(bal1, claimed_spk),), 0)
        stream1 = op0 + le64(initial_collateral) + compact_size(len(vault_spk)) + vault_spk + tapleaf_hash(prog_claim)
        receipts.append(runner.execute_case(
            name="step1_vault_to_claimed_valid", category="dispute_lifecycle",
            expected_accept=True, program=prog_claim, control=ctrl_vault_claim,
            tx=tx1, spent=(TxOut(initial_collateral, vault_spk),), stream=stream1,
        ))

        # Path A (Happy / Unchallenged Optimistic Settlement after REL_BLOCKS 144)
        op1 = sha256(sha256(tx1.serialize()).digest()).digest() + le32(0)
        ctrl_claim_settle = b"\xe9" + b"".join(p2mr_siblings_for(claim_leaves, 1))
        tx_happy = Transaction(
            2, (TxIn(op1, CHALLENGE_WINDOW),),
            (TxOut(bal1 - FEE, b"\x52\x20" + operator_root),), 0,
        )
        stream_happy = op1 + le64(bal1) + compact_size(len(claimed_spk)) + claimed_spk + tapleaf_hash(prog_opt_settle)
        receipts.append(runner.execute_case(
            name="pathA_optimistic_settle_after_144_valid", category="happy_path",
            expected_accept=True, program=prog_opt_settle, control=ctrl_claim_settle,
            tx=tx_happy, spent=(TxOut(bal1, claimed_spk),), stream=stream_happy,
        ))
        # Negative: premature optimistic settlement at 143 blocks MUST REJECT
        tx_happy_early = Transaction(
            2, (TxIn(op1, CHALLENGE_WINDOW - 1),),
            (TxOut(bal1 - FEE, b"\x52\x20" + operator_root),), 0,
        )
        receipts.append(runner.execute_case(
            name="pathA_premature_settle_143_reject", category="negative_control",
            expected_accept=False, program=prog_opt_settle, control=ctrl_claim_settle,
            tx=tx_happy_early, spent=(TxOut(bal1, claimed_spk),), stream=stream_happy,
        ))

        # Step 2: ClaimedState -> ChallengedState (permissionless challenge!)
        ctrl_claim_chal = b"\xe9" + b"".join(p2mr_siblings_for(claim_leaves, 0))
        bal2 = bal1 - FEE
        tx2 = Transaction(2, (TxIn(op1, SEQ_RBF),), (TxOut(bal2, challenged_spk),), 0)
        stream2 = op1 + le64(bal1) + compact_size(len(claimed_spk)) + claimed_spk + tapleaf_hash(prog_challenge)
        receipts.append(runner.execute_case(
            name="step2_claimed_to_challenged_valid", category="dispute_lifecycle",
            expected_accept=True, program=prog_challenge, control=ctrl_claim_chal,
            tx=tx2, spent=(TxOut(bal1, claimed_spk),), stream=stream2,
        ))

        # Path B (Operator Non-Response Timeout Slash after REL_BLOCKS 48)
        op2 = sha256(sha256(tx2.serialize()).digest()).digest() + le32(0)
        ctrl_chal_to = b"\xe9" + b"".join(p2mr_siblings_for(chal_leaves, 1))
        tx_timeout_slash = Transaction(
            2, (TxIn(op2, RESPONSE_WINDOW),),
            (
                TxOut(reward_sats, b"\x52\x20" + challenger_root),
                TxOut(bal2 - reward_sats - FEE, b"\x52\x20" + pool_root),
            ),
            0,
        )
        stream_chal_to = (
            op2 + le64(bal2) + compact_size(len(challenged_spk)) + challenged_spk + tapleaf_hash(prog_chal_timeout)
        )
        receipts.append(runner.execute_case(
            name="pathB_nonresponse_timeout_slash_48_valid", category="timeout_recovery",
            expected_accept=True, program=prog_chal_timeout, control=ctrl_chal_to,
            tx=tx_timeout_slash, spent=(TxOut(bal2, challenged_spk),), stream=stream_chal_to,
        ))

        # Step 3: ChallengedState -> RespondedState (operator publishes authenticated witness for step 7!)
        ctrl_chal_resp = b"\xe9" + b"".join(p2mr_siblings_for(chal_leaves, 0))
        bal3 = bal2 - FEE
        tx3 = Transaction(2, (TxIn(op2, SEQ_RBF),), (TxOut(bal3, responded_spk),), 0)
        a7, b7, c7, true7 = steps[7]
        stream3 = (
            op2 + le64(bal2) + compact_size(len(challenged_spk)) + challenged_spk + tapleaf_hash(prog_respond)
            + le4(a7) + le4(b7) + le4(c7) + b"".join(trace_proofs[7])
        )
        receipts.append(runner.execute_case(
            name="step3_authenticated_witness_response_valid", category="dispute_lifecycle",
            expected_accept=True, program=prog_respond, control=ctrl_chal_resp,
            tx=tx3, spent=(TxOut(bal2, challenged_spk),), stream=stream3,
        ))
        # Negative: operator tries to respond with unauthenticated fake witness -> MUST REJECT
        fake_stream3 = bytearray(stream3)
        fake_stream3[111] ^= 0x01
        receipts.append(runner.execute_case(
            name="step3_reject_unauthenticated_witness", category="negative_control",
            expected_accept=False, program=prog_respond, control=ctrl_chal_resp,
            tx=tx3, spent=(TxOut(bal2, challenged_spk),), stream=bytes(fake_stream3),
        ))

        # Step 4: RespondedState -> Fraud Disprove Slash (permissionless native MUL proves step 7 fraudulent!)
        op3 = sha256(sha256(tx3.serialize()).digest()).digest() + le32(0)
        ctrl_resp_disp = b"\xe9" + b"".join(p2mr_siblings_for(resp_leaves, 0))
        q7, r7 = divmod(a7 * b7, M31_P)
        assert r7 == true7 and r7 != c7
        tx4 = Transaction(
            2, (TxIn(op3, SEQ_RBF),),
            (
                TxOut(reward_sats, b"\x52\x20" + challenger_root),
                TxOut(bal3 - reward_sats - FEE, b"\x52\x20" + pool_root),
            ),
            0,
        )
        stream4 = (
            op3 + le64(bal3) + compact_size(len(responded_spk)) + responded_spk + tapleaf_hash(prog_disprove)
            + bytes([7]) + le4(a7) + le4(b7) + le4(c7) + b"".join(trace_proofs[7]) + le4(q7) + le4(r7)
        )
        receipts.append(runner.execute_case(
            name="step4_permissionless_fraud_disprove_valid", category="fraud_slash",
            expected_accept=True, program=prog_disprove, control=ctrl_resp_disp,
            tx=tx4, spent=(TxOut(bal3, responded_spk),), stream=stream4,
        ))

        # Negative 1: Attempt to front-run disprove reward to attacker_root -> MUST REJECT!
        tx4_frontrun = Transaction(
            2, (TxIn(op3, SEQ_RBF),),
            (
                TxOut(reward_sats, b"\x52\x20" + attacker_root),
                TxOut(bal3 - reward_sats - FEE, b"\x52\x20" + pool_root),
            ),
            0,
        )
        receipts.append(runner.execute_case(
            name="step4_reject_miner_frontrun_diversion", category="negative_control",
            expected_accept=False, program=prog_disprove, control=ctrl_resp_disp,
            tx=tx4_frontrun, spent=(TxOut(bal3, responded_spk),), stream=stream4,
        ))

        # Negative 2: Attempt to disprove an HONEST trace step (step 3, where claimed == true) -> MUST REJECT!
        a3, b3, c3, true3 = steps[3]
        q3, r3 = divmod(a3 * b3, M31_P)
        assert r3 == c3
        stream4_honest = (
            op3 + le64(bal3) + compact_size(len(responded_spk)) + responded_spk + tapleaf_hash(prog_disprove)
            + bytes([3]) + le4(a3) + le4(b3) + le4(c3) + b"".join(trace_proofs[3]) + le4(q3) + le4(r3)
        )
        receipts.append(runner.execute_case(
            name="step4_reject_false_disprove_of_honest_step", category="negative_control",
            expected_accept=False, program=prog_disprove, control=ctrl_resp_disp,
            tx=tx4, spent=(TxOut(bal3, responded_spk),), stream=stream4_honest,
        ))

    by_name = {r.name: r for r in receipts}
    happy_vb = by_name["step1_vault_to_claimed_valid"].tx_vbytes + by_name["pathA_optimistic_settle_after_144_valid"].tx_vbytes
    dispute_vb = (
        by_name["step1_vault_to_claimed_valid"].tx_vbytes
        + by_name["step2_claimed_to_challenged_valid"].tx_vbytes
        + by_name["step3_authenticated_witness_response_valid"].tx_vbytes
        + by_name["step4_permissionless_fraud_disprove_valid"].tx_vbytes
    )

    comparison = [
        {
            "architecture": "Conventional BitVM3 + WHIR (Stock Bitcoin, ECC)",
            "setup_keys": "n-of-n disposable ECC presigning committee (1-of-n honest deletion)",
            "presigned_txs": "Required (entire dispute graph pre-signed before funding)",
            "happy_path_vB": 494,
            "dispute_path_vB": 519,
            "disprove_access": "Permissioned to presigned graph + front-runnable if unbound",
            "ecc_break_outcome": "CATASTROPHIC_THEFT (key-path & presig forgery under CRQC)",
            "remaining_assumptions": "ECC DLP + 1-of-n deletion + honest online challenger + censorship resistance",
        },
        {
            "architecture": "EspressoVM (Stock Bitcoin Core 31.1, PQSB Dual-Pool n=74)",
            "setup_keys": "No ECC DLP assumption, BUT requires PQSB commitment pools + linearizable disclosure server",
            "presigned_txs": "Required (per-pool one-time presigned graph; 1 reuse collapses -15..-19 bits)",
            "happy_path_vB": 4287,
            "dispute_path_vB": 4507,
            "disprove_access": "Permissioned to PQSB opening holder (or front-runnable bare SHA256 leaf)",
            "ecc_break_outcome": "Survives ECC DLP; UNVERIFIED reduced pools & <=80-bit HASH160 Grover cap",
            "remaining_assumptions": "Globally linearizable rollback-resistant disclosure authority + HASH160 + GPU grind liveness",
        },
        {
            "architecture": "RegVM-05 Keyless BitVM (P2MR + Native RegScript)",
            "setup_keys": "ZERO setup keys (100% keyless P2MR Merkle commitments)",
            "presigned_txs": "ZERO presigned transactions (every hop enforced by SIGHASH DEFAULT covenant)",
            "happy_path_vB": happy_vb,
            "dispute_path_vB": dispute_vb,
            "disprove_access": "Permissionless AND front-run-proof (covenant binds challenger + pool payouts)",
            "ecc_break_outcome": "IMMUNE (zero elliptic-curve keys or signatures anywhere in protocol)",
            "remaining_assumptions": "BIP 360 + RegScript activation + SHA-256 CR + 1-of-N online challenger + block inclusion within delta",
        },
    ]

    impossibility_shift = [
        {
            "prior_theorem": "JB-PQVM-04::keylessGrindingSymmetry (digestUniform)",
            "stock_assumption": "Public nonce-grinding game has equal accepting density across honest and theft outputs.",
            "regscript_change": "SIGHASH DEFAULT + VERIFY_EQUAL yields deterministic density 1 (honest) vs 0 (theft); breaks digestUniform with zero trapdoor.",
        },
        {
            "prior_theorem": "JB-KLVM-01/02::concreteForwardOutputBlindTransfer (MiniScript output-blindness)",
            "stock_assumption": "All non-CHECKSIG opcodes in stock Bitcoin Script are independent of tx.vout.",
            "regscript_change": "SIGHASH DEFAULT writes the BIP-341 transaction digest directly into a readable register, breaking output-blindness without any key.",
        },
        {
            "prior_theorem": "JB-KLVM-02::concreteEndToEndSSIRealizability (SSI public-key retargeting)",
            "stock_assumption": "Any unconstrained public-key CHECKSIG slot can be re-signed onto an attacker payout.",
            "regscript_change": "Zero signature slots exist in the keyless dispute covenants; retargeting is undefined.",
        },
        {
            "prior_theorem": "JB-KLVM-01/02::legacyOpsOverflowObstruction (<=201 ops / <=10,000 B SIGVERSION_BASE)",
            "stock_assumption": "FindAndDelete introspection exists only in nonstandard legacy scripts with 201-op cap & CE4 malleability.",
            "regscript_change": "Executes inside SegWit P2MR leaf 0xe8 with dynamic 571+W work budget, native MUL/PATH, and witness-segregated txids.",
        },
        {
            "prior_theorem": "JB-KLVM-01::bareTxCommitWithoutProofFailsSoundness (STILL HOLDS!)",
            "stock_assumption": "Binding tx outputs alone does not verify computation validity.",
            "regscript_change": "UNCHANGED: must pair SIGHASH binding with a sound verifier (FraudDisproveLeaf native MUL/PATH or REGVM-04 native ZK verifier).",
        },
    ]

    result = {
        "schema": "regvm-05-receipt-v1",
        "totals": {
            "cases": len(receipts),
            "accepts": sum(r.accepted for r in receipts),
            "rejects": sum(not r.accepted for r in receipts),
            "happy_path_total_vB": happy_vb,
            "full_dispute_total_vB": dispute_vb,
        },
        "program_sizes": {
            "claim_commit": len(prog_claim),
            "challenge_open": len(prog_challenge),
            "witness_response": len(prog_respond),
            "fraud_disprove": len(prog_disprove),
            "timeout_settle": len(prog_final_settle),
            "challenge_timeout_slash": len(prog_chal_timeout),
        },
        "impossibility_assumption_shift": impossibility_shift,
        "architecture_comparison": comparison,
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
    }), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
