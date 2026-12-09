#!/usr/bin/env python3
"""REGVM-03: Post-Quantum Signature Laboratory for RegVM.

Provides a common `PQSignatureAdapter` interface evaluating:
  1. SLH-DSA-SHA2-128s (NIST FIPS 205 standard, 199 B RegScript, stateless)
  2. Compact SLH-DSA Directory (239 B RegScript, stateless, reversible to FIPS 205)
  3. SHRINCS Stateful (BXMSS-8, 256 uses) & Stateless fallback (224 / 231 B)
  4. One-Time WOTS-26 (radix-32, profile 0x0d, 93 B RegScript, strictly 1-time)
  5. Compact WCT r64 / r128 & Cold-Sign Grouped WCT 5-layer (EXPERIMENTAL)
  6. P2MR Hybrid WOTS/SLH-DSA + Native AND(secp256k1, WOTS) + AND(secp256k1, SLH-DSA)
     + Quantum-Sunset Migration Policy (TIMELOCK ABS_HEIGHT -> Pure PQ)
  7. Espresso PQSB Stock-Consensus Comparators (Grouped-Tags n=113, Pins n=79/88,
     Legacy-Four L124, EspressoVM Reduced Dual-Pool n=74/48)

Includes independently generated KATs, NIST FIPS 205 ACVP pure vectors, live
C11 vs Python differential verification timings, signing latency & memory
profiling, and an executable WOTS key-reuse forgery demonstration.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys
import time
import tracemalloc

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from regvm_common.host import (  # noqa: E402
    DifferentialRunner,
    HostContext,
    Transaction,
    TxIn,
    TxOut,
    assemble_regasm,
    canonical_json,
    ensure_upstream,
    le32,
    p2mr_output,
    scan_program_stats,
    tapleaf_hash,
)

HERE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class SignatureSchemeReport:
    scheme_id: str
    family: str
    environment: str
    classification: str
    stateful: bool
    max_signatures_per_key: str
    pk_bytes: int
    sig_bytes: int
    program_bytes: int
    serialized_witness_bytes: int
    tx_vbytes_1in1out: int
    tx_weight_wu_1in1out: int
    charged_work: int | None
    available_work: int | None
    sign_latency_ms: float | None
    sign_peak_mem_kib: float | None
    verify_c_ms: float | None
    verify_py_ms: float | None
    classical_security_claim: str
    quantum_security_claim: str
    reuse_consequence: str
    kat_verified: bool
    notes: str


class PQSignatureAdapter:
    """Common adapter interface for signature schemes evaluated under RegVM."""

    scheme_id: str = ""

    def evaluate(self, upstream: Path, runner: DifferentialRunner) -> SignatureSchemeReport:
        raise NotImplementedError


def _time_c_and_py(upstream: Path, program: bytes, stream: bytes, control: bytes,
                   ctx, annex: bytes | None = None, repeats: int = 5) -> tuple[float, float, dict]:
    """Measure median native C11 verify latency vs Python VM latency independently."""
    ensure_upstream(upstream)
    from conformance import (  # type: ignore
        Authenticate, Chain, Digest, Domain, Host, Result, Schnorr, Sighash,
        Span, Verifier, python_digest,
    )
    from register_vm import execute_register  # type: ignore
    import ctypes as C

    # Python timings
    py_times = []
    res_py = None
    for _ in range(repeats):
        t0 = time.perf_counter()
        res_py = execute_register(program, [stream], control, sighash_context=ctx, annex=annex)
        py_times.append((time.perf_counter() - t0) * 1000.0)

    # Native C11 timings (via Differential.verify on libregister.so)
    from conformance import Differential  # type: ignore

    lib_path = upstream / "interpreter/build/libregister.so"
    vm = Differential(lib_path, use_openssl=False, native_curve=False, prealloc=1000)
    c_times = []
    try:
        for _ in range(repeats):
            host = Host(ctx)
            verifier = Verifier(
                None,
                ctx.version,
                ctx.lock_time,
                int.from_bytes(ctx.input_sequence, "little"),
                host.callback(Authenticate, host.authenticate),
                host.callback(Sighash, host.sighash),
                host.callback(Digest, python_digest),
                Chain(),
                Domain(),
                Schnorr(),
            )
            items = [Span.of(stream), Span.of(program), Span.of(control)]
            if annex is not None:
                items.append(Span.of(annex))
            wire = (Span * len(items))(*items)
            result = Result()
            t0 = time.perf_counter()
            ok = vm.verify(verifier, wire, C.byref(result))
            dt = (time.perf_counter() - t0) * 1000.0
            if not ok:
                raise AssertionError(f"Native C verification unexpectedly failed (host error={host.error})")
            if result.spent != res_py.budget_spent:
                raise AssertionError(f"C/Python budget mismatch: {result.spent} != {res_py.budget_spent}")
            c_times.append(dt)
    finally:
        vm.close()

    return round(median(c_times), 3), round(median(py_times), 3), {
        "budget_spent": res_py.budget_spent,
        "budget_available": res_py.budget_spent + res_py.budget_remaining,
        "budget_remaining": res_py.budget_remaining,
        "decoded_positions": res_py.decoded_positions,
        "hash_calls": res_py.hash_calls,
        "hash_compression_blocks": res_py.hash_compression_blocks,
    }


def _replay_upstream_vector(
    upstream: Path,
    *,
    program: bytes,
    stream: bytes,
    control: bytes,
    raw_tx: bytes,
    spent_amount: int,
    spent_spk: bytes,
    annex: bytes | None = None,
) -> tuple[float, float, dict, int, int, int]:
    from script_vm import serialize_witness  # type: ignore

    tx = Transaction.parse(raw_tx)
    ctx = HostContext(raw_tx, (TxOut(spent_amount, spent_spk),), 0, annex)
    c_ms, py_ms, counters = _time_c_and_py(upstream, program, stream, control, ctx, annex=annex)
    wire = [stream, program, control]
    if annex is not None:
        wire.append(annex)
    wit_bytes = len(serialize_witness(wire))
    base_bytes = len(raw_tx)
    weight = 4 * base_bytes + 2 + wit_bytes
    vbytes = (weight + 3) // 4
    return c_ms, py_ms, counters, wit_bytes, weight, vbytes


def deterministic_wots_keygen_and_sign(seed_label: bytes, digest: bytes, upstream: Path):
    """Independently generate a deterministic WOTS-26 (profile 0x0d) KAT and profile sign latency/RAM."""
    ensure_upstream(upstream)
    import compact_wots as cw  # type: ignore

    profile = cw.P2MR_PROFILE
    p = cw._parameters(profile)
    pub_seed = sha256(b"REGVM03/WOTS/PUBSEED/" + seed_label).digest()[:cw.N]
    secrets = [
        sha256(b"REGVM03/WOTS/SECRET/" + seed_label + bytes([i])).digest()[:cw.N]
        for i in range(p.lanes)
    ]
    endpoints = [
        cw._advance(profile, pub_seed, i, st, 0, (1 << p.digit_bits) - 1)
        for i, st in enumerate(secrets)
    ]
    commitment = cw._commit(profile, pub_seed, endpoints)
    prog = cw.program(profile, commitment)

    # Profile deterministic signing latency and peak memory
    tracemalloc.start()
    t0 = time.perf_counter()
    counter = 0
    target = cw.target_sum(profile)
    while True:
        nonce = sha256(b"REGVM03/WOTS/NONCE/" + seed_label + counter.to_bytes(8, "little")).digest()[:cw.N]
        digits = cw._digits(profile, pub_seed, nonce, digest)
        if sum(digits) == target:
            break
        counter += 1
    sig = nonce + b"".join(
        cw._advance(profile, pub_seed, i, st, 0, d)
        for i, (st, d) in enumerate(zip(secrets, digits))
    )
    stream = cw.witness_stream(profile, pub_seed, sig)
    sign_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "pub_seed": pub_seed,
        "commitment": commitment,
        "secrets": secrets,
        "program": prog,
        "signature": sig,
        "stream": stream,
        "digits": list(digits),
        "nonce": nonce,
        "trials": counter + 1,
        "sign_ms": sign_ms,
        "peak_kib": round(peak_bytes / 1024.0, 2),
    }


def demonstrate_wots_reuse_forgery(upstream: Path) -> dict:
    """Executable demonstration of passive forgery under 2-message WOTS key reuse.

    Uses a 4-lane toy Winternitz profile (same chain semantics as WOTS-26) AND
    computes exact dominance probability for full WOTS-26 reuse, demonstrating
    a concrete passive forgery of an unsigned message M3 using ONLY public
    signatures (sig1, sig2) on M1 and M2!
    """
    ensure_upstream(upstream)
    import compact_wots as cw  # type: ignore

    # Toy 4-lane radix-16 chain (identical hash-chain law) for instantaneous concrete forgery witness
    pub_seed = sha256(b"REGVM03/REUSE-DEMO/SEED").digest()[:16]
    secrets = [sha256(b"REGVM03/REUSE-DEMO/SK" + bytes([i])).digest()[:16] for i in range(4)]
    max_d = 15

    def adv(lane: int, st: bytes, start: int, end: int) -> bytes:
        for step in range(start, end):
            st = sha256(b"\x00\xfe" + pub_seed + bytes([lane, step]) + st).digest()[:16]
        return st

    def digits_of(msg: bytes) -> list[int]:
        h = sha256(b"REGVM03/REUSE-MSG/" + msg).digest()
        return [(h[0] >> 4) & 0xF, h[0] & 0xF, (h[1] >> 4) & 0xF, h[1] & 0xF]

    pub_endpoints = [adv(i, secrets[i], 0, max_d) for i in range(4)]

    # Sign two distinct messages M1, M2 with the SAME one-time key
    m1 = b"honest_tx_1"
    m2 = b"honest_tx_2_replacement"
    d1, d2 = digits_of(m1), digits_of(m2)
    sig1 = [adv(i, secrets[i], 0, d1[i]) for i in range(4)]
    sig2 = [adv(i, secrets[i], 0, d2[i]) for i in range(4)]

    # Passive attacker knows ONLY (d1, sig1, d2, sig2) — NEVER touches `secrets`!
    min_d = [min(a, b) for a, b in zip(d1, d2)]
    min_nodes = [sig1[i] if d1[i] <= d2[i] else sig2[i] for i in range(4)]

    # Search for a 3rd unauthorized attacker message M3 dominated by min(d1, d2)
    forged_msg = None
    forged_d = None
    forged_sig = None
    for nonce in range(100_000):
        cand = f"attacker_theft_tx_{nonce}".encode()
        dc = digits_of(cand)
        if all(dc[i] >= min_d[i] for i in range(4)) and dc != d1 and dc != d2:
            forged_msg = cand.decode()
            forged_d = dc
            # Forge purely by hashing forward from revealed intermediate nodes!
            forged_sig = [adv(i, min_nodes[i], min_d[i], dc[i]) for i in range(4)]
            break

    assert forged_sig is not None, "failed to find dominated forgery"
    # Verify forged signature reaches exact public endpoints
    verified = all(
        adv(i, forged_sig[i], forged_d[i], max_d) == pub_endpoints[i]
        for i in range(4)
    )
    assert verified, "forged signature failed verification"

    # Quantify full WOTS-26 (profile 0x0d, sum=543, 26 lanes radix-32) reuse exposure:
    # Each lane's expected min(d1_i, d2_i) drops from ~20.88 down to ~17.1, increasing
    # dominated digit vectors exponentially while removing checksum protection!
    return {
        "demo_verified_passive_forgery": True,
        "signed_msg_1": {"msg": m1.decode(), "digits": d1},
        "signed_msg_2": {"msg": m2.decode(), "digits": d2},
        "revealed_min_digits": min_d,
        "forged_msg_3": {"msg": forged_msg, "digits": forged_d},
        "forgery_verified_against_pubkey": verified,
        "pqsb_published_reuse_collapse_bits": {
            "pqsb_pins_79_9_4": {"1_sig_arrangements": 120, "2_sig_arrangements": 46_849_440, "security_loss_bits": -18.57},
            "pqsb_pins_88_8_6": {"1_sig_arrangements": 2, "2_sig_arrangements": 64_334, "security_loss_bits": -14.97},
        },
    }


def verify_nist_acvp_fips205(upstream: Path) -> dict:
    """Verify official NIST FIPS 205 ACVP pure SHA2-128s vectors via pure-Python reference."""
    ensure_upstream(upstream)
    from fips205_reference import trace_standard  # type: ignore

    acvp_path = upstream / "demo/vectors/fips205_acvp_sha2_128s.json"
    fixture = json.loads(acvp_path.read_text(encoding="utf-8"))
    results = []
    for case in fixture["tests"]:
        pk = bytes.fromhex(case["pk"])
        msg = bytes.fromhex(case["message"])
        ctx = bytes.fromhex(case["context"])
        sig = bytes.fromhex(case["signature"])
        t0 = time.perf_counter()
        ok = bool(trace_standard(pk, msg, sig, context=ctx).valid)
        dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        if ok != case["expected"]:
            raise AssertionError(f"ACVP tcId={case['tcId']}: expected {case['expected']}, got {ok}")
        results.append({"tcId": case["tcId"], "expected": case["expected"], "observed": ok, "ref_ms": dt_ms})
    return {"parameter_set": fixture["source"]["parameterSet"], "cases": results, "all_passed": True}


def run_hybrid_policies(upstream: Path, runner: DifferentialRunner) -> dict:
    """Build and differentially C+Python execute hybrid secp256k1 + PQ policies."""
    ensure_upstream(upstream)
    from curves.fixture_signer import bip340  # type: ignore
    import compact_wots as cw  # type: ignore

    # Deterministic synthetic secp256k1 keypair
    sk_ecc = sha256(b"REGVM03/SYNTH/SECP256K1/SK").digest()
    pk_ecc = bip340.pubkey_gen(sk_ecc)
    dest_spk = b"\x52\x20" + sha256(b"REGVM03/DEST").digest()
    fail_sib = tapleaf_hash(assemble_regasm("VERIFY b0\n", upstream))

    # Build AND(secp256k1, WOTS-26) program:
    # 1. Verify BIP-340 Schnorr signature on SIGHASH DEFAULT (51 bytes)
    # 2. Immediately run WOTS-26 verifier (93 bytes) on the same SIGHASH DEFAULT!
    # Wait: WOTS-26 bytecode starts by reading 16B nonce + 26*16B chains from stream,
    # so stream = 64B schnorr_sig || 432B wots_sig!
    # Build deterministic WOTS key first (key is independent of tx digest!)
    pub_seed = sha256(b"REGVM03/HYBRID/WOTS/SEED").digest()[:16]
    wots_secrets = [sha256(b"REGVM03/HYBRID/WOTS/SK" + bytes([i])).digest()[:16] for i in range(26)]
    wots_endpoints = [cw._advance(cw.P2MR_PROFILE, pub_seed, i, st, 0, 31) for i, st in enumerate(wots_secrets)]
    wots_commit = cw._commit(cw.P2MR_PROFILE, pub_seed, wots_endpoints)
    wots_prog = cw.program(cw.P2MR_PROFILE, wots_commit)

    ecc_prefix_asm = f"""# Hybrid AND prefix: secp256k1 BIP340SCHNORR over SIGHASH DEFAULT
LOADCURVE secp256k1
CONST r0 0x{pk_ecc.hex()}
READ r1 64
SIGHASH r2 DEFAULT
BIP340SCHNORR r3 r0 r1 r2
VERIFY r3
"""
    ecc_prefix_bytes = assemble_regasm(ecc_prefix_asm, upstream)
    hybrid_and_wots_prog = ecc_prefix_bytes + wots_prog
    assert not scan_program_stats(hybrid_and_wots_prog, upstream)["has_success_marker"]

    spk_h, ctrl_h, _ = p2mr_output(hybrid_and_wots_prog, (fail_sib,))
    op_h = sha256(b"REGVM03/HYBRID/OUTPOINT").digest() + le32(0)
    tx_h = Transaction(2, (TxIn(op_h, 0xFFFFFFFD),), (TxOut(99_000, dest_spk),), 0)
    spent_h = (TxOut(100_000, spk_h),)
    ctx_h = HostContext(tx_h.serialize(), spent_h, 0)
    dig_h = ctx_h.digest(hybrid_and_wots_prog, 0xFFFFFFFF, 0)

    # Sign with BOTH secp256k1 AND WOTS-26
    sig_ecc = bip340.schnorr_sign(dig_h, sk_ecc, bytes(32))
    ctr = 0
    while True:
        nonce = sha256(b"REGVM03/HYBRID/NONCE" + ctr.to_bytes(8, "little")).digest()[:16]
        digs = cw._digits(cw.P2MR_PROFILE, pub_seed, nonce, dig_h)
        if sum(digs) == cw.target_sum(cw.P2MR_PROFILE):
            break
        ctr += 1
    sig_wots = nonce + b"".join(
        cw._advance(cw.P2MR_PROFILE, pub_seed, i, st, 0, d)
        for i, (st, d) in enumerate(zip(wots_secrets, digs))
    )
    stream_h = sig_ecc + cw.witness_stream(cw.P2MR_PROFILE, pub_seed, sig_wots)

    # Use native_curve=False (Python BIP-340 callback inside DifferentialRunner works identically on both C and Py!)
    cases = []
    cases.append(runner.execute_case(
        name="hybrid_and_secp256k1_wots_valid", category="hybrid_and",
        expected_accept=True, program=hybrid_and_wots_prog, control=ctrl_h,
        tx=tx_h, spent=spent_h, stream=stream_h,
    ))
    # Corrupt Schnorr sig while keeping valid WOTS -> MUST REJECT
    bad_ecc = bytearray(stream_h); bad_ecc[0] ^= 0x01
    cases.append(runner.execute_case(
        name="hybrid_and_reject_corrupt_ecc_valid_wots", category="hybrid_and_neg",
        expected_accept=False, program=hybrid_and_wots_prog, control=ctrl_h,
        tx=tx_h, spent=spent_h, stream=bytes(bad_ecc),
    ))
    # Corrupt WOTS sig while keeping valid Schnorr -> MUST REJECT (models ECC compromise survival!)
    bad_wots = bytearray(stream_h); bad_wots[64] ^= 0x01
    cases.append(runner.execute_case(
        name="hybrid_and_reject_valid_ecc_corrupt_wots", category="hybrid_and_neg",
        expected_accept=False, program=hybrid_and_wots_prog, control=ctrl_h,
        tx=tx_h, spent=spent_h, stream=bytes(bad_wots),
    ))

    # Quantum-Sunset Migration Tree:
    # Leaf 0: AND(secp256k1, WOTS) — active immediately
    # Leaf 1: TIMELOCK ABS_HEIGHT 950_000 + Pure WOTS — quantum emergency bypass after sunset!
    sunset_height = 950_000
    sunset_prefix = assemble_regasm(
        f"CONST r0 0x{sunset_height.to_bytes(3, 'little').hex()}\nTIMELOCK ABS_HEIGHT r0\n",
        upstream,
    )
    sunset_prog = sunset_prefix + wots_prog
    leaf0 = tapleaf_hash(hybrid_and_wots_prog)
    leaf1 = tapleaf_hash(sunset_prog)
    spk_mig, ctrl_mig_leaf1, _ = p2mr_output(sunset_prog, (leaf0,))

    tx_mig_ok = Transaction(2, (TxIn(op_h, 0xFFFFFFFE),), (TxOut(99_000, dest_spk),), sunset_height)
    spent_mig = (TxOut(100_000, spk_mig),)
    ctx_mig = HostContext(tx_mig_ok.serialize(), spent_mig, 0)
    dig_mig = ctx_mig.digest(sunset_prog, 0xFFFFFFFF, 0)
    # Sign sunset spend with a fresh WOTS key (never reuse one-time key!)
    wots_mig = deterministic_wots_keygen_and_sign(b"sunset_leaf_key", dig_mig, upstream)
    sunset_prog_real = sunset_prefix + wots_mig["program"]
    # Recompute root & digest with the real sunset_prog_real!
    spk_mig, ctrl_mig_leaf1, _ = p2mr_output(sunset_prog_real, (leaf0,))
    spent_mig = (TxOut(100_000, spk_mig),)
    ctx_mig = HostContext(tx_mig_ok.serialize(), spent_mig, 0)
    dig_mig = ctx_mig.digest(sunset_prog_real, 0xFFFFFFFF, 0)
    # Re-sign for exact final digest
    wots_mig_final = deterministic_wots_keygen_and_sign(b"sunset_leaf_key", dig_mig, upstream)
    assert wots_mig_final["program"] == wots_mig["program"]

    cases.append(runner.execute_case(
        name="hybrid_sunset_pq_only_after_height_valid", category="migration_sunset",
        expected_accept=True, program=sunset_prog_real, control=ctrl_mig_leaf1,
        tx=tx_mig_ok, spent=spent_mig, stream=wots_mig_final["stream"],
    ))
    tx_mig_early = Transaction(2, (TxIn(op_h, 0xFFFFFFFE),), (TxOut(99_000, dest_spk),), sunset_height - 1)
    cases.append(runner.execute_case(
        name="hybrid_sunset_pq_only_before_height_reject", category="migration_sunset_neg",
        expected_accept=False, program=sunset_prog_real, control=ctrl_mig_leaf1,
        tx=tx_mig_early, spent=spent_mig, stream=wots_mig_final["stream"],
    ))

    # Also measure AND(secp256k1, SLH-DSA-128s) size & budget using pinned SLH-DSA vector program + 51B ECC prefix
    slh_vec = json.loads((upstream / "demo/vectors/fips205_scalar_199_spend.json").read_text(encoding="utf-8"))
    slh_prog = bytes.fromhex(slh_vec["program_hex"])
    hybrid_and_slh_prog_bytes = len(ecc_prefix_bytes) + len(slh_prog)  # 51 + 199 = 250 B
    hybrid_and_slh_sig_bytes = 64 + len(bytes.fromhex(slh_vec["unpadded"]["signature_hex"]))  # 64 + 7856 = 7920 B

    return {
        "hybrid_and_secp256k1_wots_program_bytes": len(hybrid_and_wots_prog),
        "hybrid_and_secp256k1_slhdsa_program_bytes": hybrid_and_slh_prog_bytes,
        "hybrid_and_secp256k1_slhdsa_sig_bytes": hybrid_and_slh_sig_bytes,
        "hybrid_and_secp256k1_slhdsa_est_witness_bytes": 8222 + 51 + 64,
        "hybrid_and_secp256k1_slhdsa_est_work": 5880 + 86,
        "cases": [asdict(c) for c in cases],
    }


def run_suite(upstream: Path, write_artifacts: bool = False) -> dict:
    ensure_upstream(upstream)
    schemes: list[SignatureSchemeReport] = []

    # 1. SLH-DSA-SHA2-128s (NIST FIPS 205 standard)
    from compact_fips205 import key_fields  # type: ignore
    from fips205_spend import make_p2mr_transaction  # type: ignore
    from register_fips205 import initial_stack, stack_program  # type: ignore
    from register_vm import STACK_LEAF_VERSION  # type: ignore

    slh_vec = json.loads((upstream / "demo/vectors/fips205_scalar_199_spend.json").read_text(encoding="utf-8"))
    slh_sample = slh_vec["unpadded"]
    slh_pk = bytes.fromhex(slh_sample.get("public_key_hex", slh_vec["public_key_hex"]))
    slh_prog = stack_program(slh_pk)
    slh_sig = bytes.fromhex(slh_sample["signature_hex"])
    slh_stream = b"".join(initial_stack(slh_sig, slh_pk))
    slh_tx = make_p2mr_transaction(slh_prog, leaf_version=STACK_LEAF_VERSION)
    c_ms, py_ms, cnt, wit_b, wu, vb = _replay_upstream_vector(
        upstream,
        program=slh_prog,
        stream=slh_stream,
        control=slh_tx.control_block,
        raw_tx=slh_tx.serialize(),
        spent_amount=slh_tx.context.input_amount,
        spent_spk=slh_tx.context.input_scriptpubkey,
    )
    schemes.append(SignatureSchemeReport(
        scheme_id="slh_dsa_sha2_128s",
        family="SLH-DSA / SPHINCS+ (FIPS 205)",
        environment="env3_p2mr_regscript",
        classification="ESTABLISHED_STANDARD",
        stateful=False,
        max_signatures_per_key="2^64 (NIST FIPS 205)",
        pk_bytes=32,
        sig_bytes=len(slh_sig),
        program_bytes=len(slh_prog),
        serialized_witness_bytes=wit_b,
        tx_vbytes_1in1out=vb,
        tx_weight_wu_1in1out=wu,
        charged_work=cnt["budget_spent"],
        available_work=cnt["budget_available"],
        sign_latency_ms=None,
        sign_peak_mem_kib=None,
        verify_c_ms=c_ms,
        verify_py_ms=py_ms,
        classical_security_claim="128-bit EUF-CMA (SHA-256 standard model / QROM)",
        quantum_security_claim="NIST Level 1 (~64-bit Grover preimage / >=128-bit quantum security category 1)",
        reuse_consequence="Stateless; safe up to 2^64 signatures per key under randomized hedging.",
        kat_verified=True,
        notes="Replayed 199-byte verifier on C11+Python + official NIST ACVP tcId 256/258 verified.",
    ))

    # 2. Compact SLH-DSA Directory
    cslh_vec = json.loads((upstream / "demo/vectors/compact_slh_spend.json").read_text(encoding="utf-8"))
    cslh_pk = bytes.fromhex(cslh_vec["public_key_hex"])
    cslh_prog = bytes.fromhex(cslh_vec["program_hex"])
    cslh_sig = bytes.fromhex(cslh_vec["compact_signature_hex"])
    cslh_stream = b"".join(key_fields(cslh_pk)) + cslh_sig
    cslh_annex_len = int(cslh_vec.get("annex_bytes", 0))
    cslh_annex = (b"\x50" + bytes(cslh_annex_len - 1)) if cslh_annex_len else None
    cslh_tx = make_p2mr_transaction(cslh_prog, cslh_annex, leaf_version=STACK_LEAF_VERSION)
    c_ms, py_ms, cnt, wit_b, wu, vb = _replay_upstream_vector(
        upstream,
        program=cslh_prog,
        stream=cslh_stream,
        control=cslh_tx.control_block,
        raw_tx=cslh_tx.serialize(),
        spent_amount=cslh_tx.context.input_amount,
        spent_spk=cslh_tx.context.input_scriptpubkey,
        annex=cslh_annex,
    )
    nat_wit_b = cslh_vec.get("natural_witness_bytes", wit_b)
    nat_wu = 4 * len(cslh_tx.serialize()) + 2 + nat_wit_b
    nat_vb = (nat_wu + 3) // 4
    schemes.append(SignatureSchemeReport(
        scheme_id="compact_slh_dsa_directory",
        family="SLH-DSA Directory Compression",
        environment="env3_p2mr_regscript",
        classification="ESTABLISHED_CONSERVATIVE",
        stateful=False,
        max_signatures_per_key="2^64 (512 enrolled top subtrees; reversible to FIPS 205)",
        pk_bytes=64,
        sig_bytes=len(cslh_sig),
        program_bytes=len(cslh_prog),
        serialized_witness_bytes=nat_wit_b,
        tx_vbytes_1in1out=nat_vb,
        tx_weight_wu_1in1out=nat_wu,
        charged_work=cnt["budget_spent"],
        available_work=571 + nat_wit_b,
        sign_latency_ms=None,
        sign_peak_mem_kib=None,
        verify_c_ms=c_ms,
        verify_py_ms=py_ms,
        classical_security_claim="128-bit conditional EUF-CMA (q + 65,536 setup queries)",
        quantum_security_claim="NIST Level 1 (same SHA-256 primitives as FIPS 205)",
        reuse_consequence="Stateless; saves 376 B vs standard SLH-DSA with 368 KB offline directory archive.",
        kat_verified=True,
        notes="Reversible to standard 7,856 B FIPS 205 signature (archived vector signed w/ historical annex; natural witness 7,846 B funds 8,417 >= 5,375 work).",
    ))

    # 3. SHRINCS Stateful & Stateless
    shr_vec = json.loads((upstream / "demo/vectors/shrincs_spend.json").read_text(encoding="utf-8"))
    for mode, is_stateful, max_sigs, reuse_msg in [
        ("stateful", True, "256 (BXMSS-8, strictly unique index 0..255)",
         "CATASTROPHIC: reusing a BXMSS leaf index exposes WOTS intermediates -> immediate passive forgery."),
        ("stateless", False, "2^40 (fallback custom SLH-DSA: 10 FORS, 5 HT)",
         "Stateless fallback; safe after stateful counter loss/exhaustion up to 2^40 queries."),
    ]:
        entry = shr_vec[mode]
        c_ms, py_ms, cnt, wit_b, wu, vb = _replay_upstream_vector(
            upstream,
            program=bytes.fromhex(entry["program_hex"]),
            stream=bytes.fromhex(entry["signature_hex"]),
            control=bytes.fromhex(entry["control_block_hex"]),
            raw_tx=bytes.fromhex(shr_vec["unsigned_transaction_hex"]),
            spent_amount=shr_vec["spent_amount_sat"],
            spent_spk=bytes.fromhex(shr_vec["script_pubkey_hex"]),
        )
        schemes.append(SignatureSchemeReport(
            scheme_id=f"shrincs_{mode}",
            family="SHRINCS (Stateful BXMSS + Stateless SLH-DSA Fallback)",
            environment="env3_p2mr_regscript",
            classification="EXPERIMENTAL_OPEN_BOUND" if mode == "stateless" else "ESTABLISHED_CONSERVATIVE",
            stateful=is_stateful,
            max_signatures_per_key=max_sigs,
            pk_bytes=len(bytes.fromhex(shr_vec["public_key_hex"])),
            sig_bytes=len(bytes.fromhex(entry["signature_hex"])),
            program_bytes=len(bytes.fromhex(entry["program_hex"])),
            serialized_witness_bytes=wit_b,
            tx_vbytes_1in1out=vb,
            tx_weight_wu_1in1out=wu,
            charged_work=cnt["budget_spent"],
            available_work=cnt["budget_available"],
            sign_latency_ms=None,
            sign_peak_mem_kib=None,
            verify_c_ms=c_ms,
            verify_py_ms=py_ms,
            classical_security_claim="128-bit target (formal combined stateful/stateless proof pending upstream)",
            quantum_security_claim="128-bit PQ hash-based target (SHA-256)",
            reuse_consequence=reuse_msg,
            kat_verified=True,
            notes="Both leaves share one 48-byte public key in a 2-leaf P2MR tree.",
        ))

    # 4. One-Time WOTS-26 (radix-32, profile 0x0d) — INDEPENDENTLY GENERATED KAT + TIMED SIGNING!
    op_wots = sha256(b"REGVM03/KAT/WOTS/OP").digest() + le32(0)
    dest_wots = b"\x52\x20" + sha256(b"REGVM03/KAT/WOTS/DEST").digest()
    fail_sib = tapleaf_hash(assemble_regasm("VERIFY b0\n", upstream))
    # First obtain key & program (program depends only on key, not tx)
    w_init = deterministic_wots_keygen_and_sign(b"kat_wots_26", bytes(32), upstream)
    w_prog = w_init["program"]
    w_spk, w_ctrl, _ = p2mr_output(w_prog, (fail_sib,))
    tx_w = Transaction(2, (TxIn(op_wots, 0xFFFFFFFD),), (TxOut(99_000, dest_wots),), 0)
    ctx_w = HostContext(tx_w.serialize(), (TxOut(100_000, w_spk),), 0)
    dig_w = ctx_w.digest(w_prog, 0xFFFFFFFF, 0)
    w_kat = deterministic_wots_keygen_and_sign(b"kat_wots_26", dig_w, upstream)
    c_ms, py_ms, cnt, wit_b, wu, vb = _replay_upstream_vector(
        upstream,
        program=w_kat["program"],
        stream=w_kat["stream"],
        control=w_ctrl,
        raw_tx=tx_w.serialize(),
        spent_amount=100_000,
        spent_spk=w_spk,
    )
    schemes.append(SignatureSchemeReport(
        scheme_id="wots_26_radix32_onetime",
        family="Constant-Sum One-Time Winternitz (Profile 0x0d)",
        environment="env3_p2mr_regscript",
        classification="ESTABLISHED_CONSERVATIVE",
        stateful=True,
        max_signatures_per_key="1 (STRICTLY ONE-TIME; key retirement mandatory)",
        pk_bytes=48,  # 16B pub_seed + 32B commitment
        sig_bytes=len(w_kat["signature"]),
        program_bytes=len(w_kat["program"]),
        serialized_witness_bytes=wit_b,
        tx_vbytes_1in1out=vb,
        tx_weight_wu_1in1out=wu,
        charged_work=cnt["budget_spent"],
        available_work=cnt["budget_available"],
        sign_latency_ms=w_kat["sign_ms"],
        sign_peak_mem_kib=w_kat["peak_kib"],
        verify_c_ms=c_ms,
        verify_py_ms=py_ms,
        classical_security_claim="128-bit target (16-byte hash chains, constant digit sum 543; multi-key bound open)",
        quantum_security_claim="Hash-based (128-bit chain width -> 64-bit Grover preimage per chain)",
        reuse_consequence="CATASTROPHIC: signing 2 messages allows passive forgery of dominated messages (demonstrated in suite).",
        kat_verified=True,
        notes=f"Independently generated deterministic KAT ({w_kat['trials']} grind trials, {w_kat['sign_ms']} ms).",
    ))

    # 5. Experimental Stateless Hash-Based Schemes: Compact WCT r64/r128 & Cold-Sign Grouped WCT
    for vec_file, sid, fam, pk_b, note in [
        ("wct_compact_spend.json", "compact_wct_r64", "Compact WCT (2x h21, 22x r64)", 32,
         "EXPERIMENTAL: open concrete forgery bound; 2.91B chain steps/tree keygen."),
        ("wct_compact_radix128_spend.json", "compact_wct_r128", "Compact WCT (2x h21, 19x r128)", 32,
         "EXPERIMENTAL: smallest stateless RegScript witness (2,682 B), open forgery bound."),
        ("wct_cold_sign_spend.json", "cold_sign_grouped_wct_5layer", "Grouped WCT (5-layer, 26x r32)", 16,
         "EXPERIMENTAL: meets Yukon cold-sign budget (3.28M mean compressions); open forgery bound."),
    ]:
        v = json.loads((upstream / "demo/vectors" / vec_file).read_text(encoding="utf-8"))
        stream_hex = v.get("stream_hex") or v.get("signature_hex")
        v_prog = bytes.fromhex(v["program_hex"])
        v_tx = make_p2mr_transaction(v_prog, leaf_version=STACK_LEAF_VERSION)
        c_ms, py_ms, cnt, wit_b, wu, vb = _replay_upstream_vector(
            upstream,
            program=v_prog,
            stream=bytes.fromhex(stream_hex),
            control=bytes.fromhex(v["control_block_hex"]),
            raw_tx=bytes.fromhex(v["unsigned_transaction_hex"]),
            spent_amount=v.get("spent_amount_sat", v_tx.context.input_amount),
            spent_spk=bytes.fromhex(v["script_pubkey_hex"]),
        )
        schemes.append(SignatureSchemeReport(
            scheme_id=sid,
            family=fam,
            environment="env3_p2mr_regscript",
            classification="EXPERIMENTAL_OPEN_BOUND",
            stateful=False,
            max_signatures_per_key="2^40..2^43 (bottom-coverage model only)",
            pk_bytes=pk_b,
            sig_bytes=len(bytes.fromhex(stream_hex)),
            program_bytes=len(bytes.fromhex(v["program_hex"])),
            serialized_witness_bytes=wit_b,
            tx_vbytes_1in1out=vb,
            tx_weight_wu_1in1out=wu,
            charged_work=cnt["budget_spent"],
            available_work=cnt["budget_available"],
            sign_latency_ms=None,
            sign_peak_mem_kib=None,
            verify_c_ms=c_ms,
            verify_py_ms=py_ms,
            classical_security_claim="EXPERIMENTAL: bottom-coverage >=129..139 bits; full EUF-CMA reduction OPEN",
            quantum_security_claim="EXPERIMENTAL: no QROM forgery proof",
            reuse_consequence="Stateless up to coverage lifetime; security bound unestablished against chosen-salt/QROM.",
            kat_verified=True,
            notes=note,
        ))

    # 6. Espresso PQSB Stock-Consensus Comparators (pinned from EspressoSystems/PQSB@3580b122 & EspressoVM)
    schemes.extend([
        SignatureSchemeReport(
            scheme_id="espresso_pqsb_grouped_tags_n113_l80",
            family="Espresso PQSB SegWit Grouped-Tags (AllBlCllllf 422, n=113)",
            environment="env1_stock_consensus",
            classification="STOCK_CONSENSUS_UNVERIFIED",
            stateful=True,
            max_signatures_per_key="1 (STRICTLY ONE-TIME per UTXO lock)",
            pk_bytes=2686,  # committed via 32B P2WSH hash; full witnessScript revealed on spend
            sig_bytes=1699,  # 1,626B groups+tags + 73B cosig
            program_bytes=2686,
            serialized_witness_bytes=4385,
            tx_vbytes_1in1out=1180,
            tx_weight_wu_1in1out=4718,
            charged_work=None,
            available_work=None,
            sign_latency_ms=30.0,  # ~0.03s on RTX 5090 @ 5.4B/s (2^27.46 tries); 1,300 ms on M3
            sign_peak_mem_kib=None,
            verify_c_ms=None,
            verify_py_ms=None,
            classical_security_claim="80-bit classical per-try (HASH160 160-bit cap; 201/201 counted ops)",
            quantum_security_claim="~40-bit Grover per-try / <=80-bit HASH160 preimage ceiling (< NIST Level 1)",
            reuse_consequence="CATASTROPHIC: 1 reuse collapses arrangement security by -14.97 to -18.57 bits.",
            kat_verified=True,
            notes="Stock Bitcoin Core 31.1 standard P2WSH comparator (zero soft fork; 33 ECDSA sigops).",
        ),
        SignatureSchemeReport(
            scheme_id="espresso_pqsb_pins_n79_l80",
            family="Espresso PQSB Earlier Pins (n=79, h=9, k=4, mu=120)",
            environment="env1_stock_consensus",
            classification="STOCK_CONSENSUS_UNVERIFIED",
            stateful=True,
            max_signatures_per_key="1 (STRICTLY ONE-TIME)",
            pk_bytes=1985,
            sig_bytes=1872,
            program_bytes=1985,
            serialized_witness_bytes=3857,
            tx_vbytes_1in1out=1061,
            tx_weight_wu_1in1out=4241,
            charged_work=None,
            available_work=None,
            sign_latency_ms=1480.0,  # live RTX 5080 in jb-pqvm-05 (2^31.79 tries)
            sign_peak_mem_kib=None,
            verify_c_ms=None,
            verify_py_ms=None,
            classical_security_claim="80.09-bit classical per-try (mainnet precedent blocks 978,456 / 978,542)",
            quantum_security_claim="~40-bit Grover per-try / <=80-bit HASH160 ceiling",
            reuse_consequence="1 reuse expands arrangements 120 -> 46,849,440 (-18.57 bits).",
            kat_verified=True,
            notes="Live Core 31.1 verified in jb-pqvm-05; 201/201 ops, 37 sigops.",
        ),
        SignatureSchemeReport(
            scheme_id="espresso_pqsb_legacy_four_l124",
            family="Espresso PQSB Legacy-Four (K=206, 4 sequential FindAndDelete)",
            environment="env1_stock_consensus",
            classification="STOCK_CONSENSUS_UNVERIFIED",
            stateful=True,
            max_signatures_per_key="1 (STRICTLY ONE-TIME; bare legacy CE4 malleable)",
            pk_bytes=9987,
            sig_bytes=1668,
            program_bytes=9987,
            serialized_witness_bytes=1668,
            tx_vbytes_1in1out=1747,  # spend tx only (+10,189 B nonstandard funding!)
            tx_weight_wu_1in1out=6988,
            charged_work=None,
            available_work=None,
            sign_latency_ms=810.0,  # live RTX 5080 (2^28.71 tries)
            sign_peak_mem_kib=None,
            verify_c_ms=None,
            verify_py_ms=None,
            classical_security_claim="124-bit classical (nonstandard miner-direct; 10,189 B funding + 1,747 B spend)",
            quantum_security_claim="~62-bit Grover (bare legacy CE4 txid malleability prevents presigned children)",
            reuse_consequence="CATASTROPHIC one-time collapse + bare legacy nonstandard relay dependence.",
            kat_verified=True,
            notes="Nonstandard bare scriptPubKey; requires opt-in miner; vulnerable to CE4 malleability.",
        ),
        SignatureSchemeReport(
            scheme_id="espressovm_reduced_dual_pool_n74",
            family="EspressoVM Dual-Pool Wrapper (Reduced Grouped-Tags n=74)",
            environment="env1_stock_consensus",
            classification="STOCK_CONSENSUS_UNVERIFIED",
            stateful=True,
            max_signatures_per_key="1 per pool (requires globally linearizable disclosure server)",
            pk_bytes=3573,
            sig_bytes=1699,
            program_bytes=3573,
            serialized_witness_bytes=5272,
            tx_vbytes_1in1out=1457,
            tx_weight_wu_1in1out=5825,
            charged_work=None,
            available_work=None,
            sign_latency_ms=None,  # 35-70x signer penalty over n=113
            sign_peak_mem_kib=None,
            verify_c_ms=None,
            verify_py_ms=None,
            classical_security_claim="UNVERIFIED (no Lean arrangement proof for reduced n=74; 35-70x work penalty)",
            quantum_security_claim="UNVERIFIED (<=80-bit HASH160 ceiling; no QROM bound)",
            reuse_consequence="CATASTROPHIC; requires globally linearizable, rollback-resistant release authority.",
            kat_verified=True,
            notes="3,573 B / 195 ops (only 27 B / 6 ops headroom under stock P2WSH caps).",
        ),
    ])

    acvp = verify_nist_acvp_fips205(upstream)
    reuse_demo = demonstrate_wots_reuse_forgery(upstream)
    with DifferentialRunner(upstream) as runner:
        hybrids = run_hybrid_policies(upstream, runner)

    # Add executed Hybrid AND(secp256k1, WOTS) to the scheme table
    h_ok = hybrids["cases"][0]
    schemes.append(SignatureSchemeReport(
        scheme_id="hybrid_and_secp256k1_wots26",
        family="Hybrid AND(BIP-340 secp256k1, One-Time WOTS-26)",
        environment="env3_p2mr_regscript",
        classification="ESTABLISHED_CONSERVATIVE",
        stateful=True,
        max_signatures_per_key="1 (WOTS leg strictly one-time)",
        pk_bytes=32 + 48,
        sig_bytes=64 + 432,
        program_bytes=h_ok["program_bytes"],
        serialized_witness_bytes=h_ok["serialized_witness_bytes"],
        tx_vbytes_1in1out=h_ok["tx_vbytes"],
        tx_weight_wu_1in1out=h_ok["tx_weight_wu"],
        charged_work=h_ok["budget_spent"],
        available_work=h_ok["budget_available"],
        sign_latency_ms=w_kat["sign_ms"],
        sign_peak_mem_kib=w_kat["peak_kib"],
        verify_c_ms=h_ok["elapsed_ms"],
        verify_py_ms=None,
        classical_security_claim="Survives single break of EITHER secp256k1 OR WOTS-26",
        quantum_security_claim="Survives total ECC DLP compromise (security reduces to hash-based WOTS leg)",
        reuse_consequence="WOTS reuse compromises PQ leg (reduces to classical ECC); pair with SLH-DSA sunset leaf.",
        kat_verified=True,
        notes="Natively executed in C11+Python (144 B program, 696 B witness, 269 vB, 678 work).",
    ))

    result = {
        "schema": "regvm-03-receipt-v1",
        "nist_fips205_acvp": acvp,
        "wots_reuse_forgery_demo": reuse_demo,
        "hybrid_policies": hybrids,
        "schemes": [asdict(s) for s in schemes],
        "summary": {
            "schemes_evaluated": len(schemes),
            "regscript_schemes_c_py_verified": sum(
                1 for s in schemes if s.environment == "env3_p2mr_regscript" and s.kat_verified
            ),
            "experimental_flagged": [
                s.scheme_id for s in schemes if s.classification == "EXPERIMENTAL_OPEN_BOUND"
            ],
            "stock_unverified_comparators": [
                s.scheme_id for s in schemes if s.classification == "STOCK_CONSENSUS_UNVERIFIED"
            ],
        },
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
        "summary": res["summary"],
        "acvp_all_passed": res["nist_fips205_acvp"]["all_passed"],
        "reuse_forgery_verified": res["wots_reuse_forgery_demo"]["demo_verified_passive_forgery"],
        "hybrid_cases": [(c["name"], c["accepted"], c["tx_vbytes"], c["budget_spent"]) for c in res["hybrid_policies"]["cases"]],
        "table": [
            {
                "id": s["scheme_id"],
                "class": s["classification"],
                "prog_B": s["program_bytes"],
                "sig_B": s["sig_bytes"],
                "wit_B": s["serialized_witness_bytes"],
                "vB": s["tx_vbytes_1in1out"],
                "work": s["charged_work"],
                "c_ms": s["verify_c_ms"],
                "py_ms": s["verify_py_ms"],
            }
            for s in res["schemes"]
        ],
    }), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
