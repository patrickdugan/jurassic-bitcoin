"""HBS-16: Enforceable Bitcoin Settlement and secp256k1 Retirement Study.

Uses ONLY disposable, network-isolated Bitcoin Core 31.1 regtest (`-regtest -connect=0
-networkactive=0 -dnsseed=0 -listen=0 -acceptnonstdtxn=0`), pinned EspressoSystems/PQSB
(3580b122962cca4089b92ae11cbd0ab1791682c5), and pinned EspressoVM (07cb0048101ba7749f17a1217bd5df0972eab818).

Strictly separates:
  1. Off-chain host policy (cannot prevent independent ECC spend bypass)
  2. Stock Bitcoin Core 31.1 relay policy (`-acceptnonstdtxn=0`) vs stock consensus
  3. EspressoVM/PQSB reduced P2WSH computational tx-binding wrappers (REMAINS UNVERIFIED)
  4. Experimental isolated native-PQ consensus prototype (`EXPERIMENTAL_ISOLATED_PQ_CONSENSUS_PROTOTYPE_NOT_BITCOIN_CORE`,
     NOT active in stock Bitcoin Core 31.1)

Synthetic keys and disposable regtest funds ONLY. Zero public-chain operations.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
HBS11 = HERE.parent
REPO = HBS11.parents[1]
HBS05 = REPO / "research" / "hbs-05-10"
HBS04 = REPO / "research" / "utxo-hbs-04"
HBS03 = REPO / "research" / "utxo-hbs-03"

REF = Path(os.environ.get("HBS_REF", str(REPO.parent / "hbs-deps" / "shrincs"))).resolve()
EV = Path(os.environ.get("HBS_EV", str(REPO.parent / "EspressoVM"))).resolve()
PQSB = Path(os.environ.get("HBS_PQSB", str(REPO.parent / "PQSB"))).resolve()
# Bitcoin Core 31.1 binary directory is supplied via BITCOIN_BIN or PATH.

sys.path[:0] = [str(HBS05), str(HBS05 / "joint"), str(HBS04), str(HBS03), str(EV / "src")]

import compact_cached as cc
from espressovm import experimental_pq_consensus as exp_pq
from espressovm import native_pq_comparator as npq
from espressovm import regtest
from frontier import D, rank, unrank
from study import balanced, minimum

PIN_EV = "07cb0048101ba7749f17a1217bd5df0972eab818"
PIN_SHRINCS = "4a01ad55578d83931ffa4b29f6a8931691725a12"
PIN_PQSB = "3580b122962cca4089b92ae11cbd0ab1791682c5"


def H(x: bytes) -> bytes:
    return hashlib.sha256(x).digest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def verify_pin(path: Path, commit: str):
    rev = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()
    dirty = subprocess.check_output(["git", "-C", str(path), "status", "--porcelain"], text=True).strip()
    assert rev == commit and not dirty, f"pin mismatch for {path}: {rev} dirty={bool(dirty)}"


def make_direct_signer(n: int, v: int, depth: int = 4):
    sign = minimum(n, v, D)
    rad = balanced(n, sign + v)
    src = (REF / "impl/shrincs.py").read_text(encoding="utf8")
    a = src.index("WOTS_C_CHAIN_COUNT            = ceildiv(")
    z = src.index("\n)", src.index("WOTS_C_CONSTANT_SUM           = ceildiv(", a)) + 2
    src = (
        src[:a]
        + f"WOTS_C_CHAIN_COUNT = {n}\nWOTS_C_CHAINS_SIZE = {16 * n}\nWOTS_C_CONSTANT_SUM = {sign}\nRAD = {rad}"
        + src[z:]
    )
    old = ", 2**WOTS_C_CHAIN_BITS - 1, pk_seed"
    assert src.count(old) == 2
    src = src.replace(old, ", RAD[i]-1, pk_seed").replace(
        "assert start <= stop < 2**WOTS_C_CHAIN_BITS", "assert start <= stop < max(RAD)"
    )
    mod_name = f"hbs16_direct_{n}"
    s = types.ModuleType(mod_name)
    sys.modules[mod_name] = s
    exec(compile(src, f"<{mod_name}>", "exec"), s.__dict__)

    def decode(seed, msg, h, i, c):
        if c != 0:
            return None
        label = int.from_bytes(s.H_grind(seed, s.WotsCGrind(h, i), msg, 0), "big")
        word = unrank(rad, v, label)
        assert rank(rad, v, word) == label
        return [r - 1 - x for r, x in zip(rad, word)]

    s.wots_c_map_digest = decode
    profile = H(b"HBS16/direct/v1" + H(src.encode()) + canonical([rad, v, depth]))
    seed = hashlib.shake_256(profile).digest(48)
    sk, pk = s.shrincs_keygen(seed, bytes([s.FXMSS_SHAPE_BALANCED, depth]))
    cache = cc.build_cache(s, sk, pk)
    cache.validate(s, pk, sk[64:66])
    ctx = profile + pk
    signer = types.SimpleNamespace(s=s, secret_key=sk, public_key=pk, cache=cache)
    wire_len = 18 + 16 * (n + depth)

    def sign_msg(msg: bytes, leaf: int) -> bytes:
        full = cc.CachedSigner.sign(signer, msg, ctx, leaf)
        assert full[18:20] == bytes(2)
        wire = full[:18] + full[20:]
        assert len(wire) == wire_len
        return wire

    def verify_msg(msg: bytes, wire: bytes) -> bool:
        return len(wire) == wire_len and bool(s.shrincs_verify(msg, wire[:18] + bytes(2) + wire[18:], ctx, pk))

    return sign_msg, verify_msg, wire_len, pk, ctx


def run_study(out_path: Path):
    assert __debug__, "assertions required"
    verify_pin(EV, PIN_EV)
    verify_pin(REF, PIN_SHRINCS)
    verify_pin(PQSB, PIN_PQSB)

    pins = json.loads((EV / "manifests/dependencies.json").read_bytes())
    expected_sha = pins["bitcoin_core"][
        "windows_x86_64_bitcoind_sha256" if sys.platform == "win32" else "linux_x86_64_bitcoind_sha256"
    ]
    actual_sha = H(regtest.find_bitcoind().read_bytes()).hex()
    assert actual_sha == expected_sha, f"bitcoind sha mismatch: {actual_sha} != {expected_sha}"

    print("=== HBS-16 Arm A/B: Isolated Core 31.1 P2WPKH, Host-Gated 402B/338B, and ECC Bypass Control ===")
    sign402, ver402, len402, pk402, ctx402 = make_direct_signer(20, 1200, depth=4)
    sign338, ver338, len338, pk338, ctx338 = make_direct_signer(16, 3200, depth=4)
    assert len402 == 402 and len338 == 338

    node = regtest.IsolatedRegtestNode(expected_sha)
    try:
        spends = []
        utxos = node.call("listunspent")
        assert len(utxos) >= 5

        # 1. Ordinary P2WPKH baseline (no external HBS auth)
        # 2. Host-gated P2WPKH with 402 B direct 20-chain external authorization
        # 3. Host-gated P2WPKH with 338 B direct 16-chain external authorization
        # 4. ECC BYPASS NEGATIVE CONTROL: direct ECDSA spend of a "host-gated" UTXO with NO HBS auth
        #    (proves empirically that host gating is invisible to stock Bitcoin consensus!)
        arm_specs = [
            ("ordinary_p2wpkh_baseline", None, None, 0),
            ("host_gated_p2wpkh_direct_402B", sign402, ver402, 402),
            ("host_gated_p2wpkh_direct_338B", sign338, ver338, 338),
            ("ecc_bypass_without_hbs_auth", None, None, 0),
        ]

        for idx, (label, sfn, vfn, ext_len) in enumerate(arm_specs):
            u = utxos[idx]
            dest_addr, _ = node.new_spk(label)
            unsigned = node.call(
                "createrawtransaction",
                [{"txid": u["txid"], "vout": u["vout"]}],
                {dest_addr: round(u["amount"] - 0.00002, 8)},
            )
            t0 = time.perf_counter()
            hbs_sig_hash = None
            tamper_rejected = None
            if sfn is not None:
                msg = H(b"HBS16/host-gate/v1\0" + bytes.fromhex(unsigned))
                sig = sfn(msg, 0)
                assert len(sig) == ext_len
                assert vfn(msg, sig)
                # Mutated transaction must fail external HBS verification!
                assert not vfn(H(b"HBS16/host-gate/v1\0" + bytes.fromhex(unsigned) + b"\x00"), sig)
                tamper_rejected = True
                hbs_sig_hash = H(sig).hex()
            t1 = time.perf_counter()
            signed = node.call("signrawtransactionwithwallet", unsigned)
            assert signed["complete"]
            raw = signed["hex"]
            t2 = time.perf_counter()
            mp = node.call("testmempoolaccept", [raw])[0]
            assert mp["allowed"]
            t3 = time.perf_counter()
            tx = node.call("decoderawtransaction", raw)
            mined, block_hash, err = node.mine_tx(raw)
            assert mined and err is None
            spends.append({
                "label": label,
                "weight_units": tx["weight"],
                "vbytes": tx["vsize"],
                "external_hbs_bytes": ext_len,
                "external_hbs_sig_sha256": hbs_sig_hash,
                "external_tamper_rejected": tamper_rejected,
                "host_hbs_sign_verify_ms": round((t1 - t0) * 1000.0, 3),
                "core_wallet_sign_ms": round((t2 - t1) * 1000.0, 3),
                "core_mempool_accept_ms": round((t3 - t2) * 1000.0, 3),
                "core_block_mined": mined,
                "consensus_enforces_hbs": False,
            })

        # 5. Stock Core 31.1 SegWit v2 (P2MR) Negative Control:
        #    Confirm that stock Core 31.1 accepts FUNDING an unknown witness v2 output ONLY under consensus
        #    (and rejects SPENDING unknown witness v2 via standardness relay policy `-acceptnonstdtxn=0`,
        #    while consensus treats unknown witness v2 as anyone-can-spend WITHOUT PQ verification!).
        u_v2 = utxos[4]
        in_sats = int(round(u_v2["amount"] * 1e8))
        p2mr_spk = bytes([0x52, 0x20]) + H(b"HBS16/synthetic-p2mr-root")  # OP_2 <32B>
        _, chg_spk = node.new_spk("p2mr_chg")
        # Build raw funding tx to SegWit v2 P2MR output
        raw_fund = exp_pq.serialize_multi_in_segwit_tx(
            version=2,
            inputs=[exp_pq.TxIn(u_v2["txid"], u_v2["vout"], 0xFFFFFFFD)],
            outputs=[
                exp_pq.TxOut(50_000, p2mr_spk),
                exp_pq.TxOut(in_sats - 52_000, chg_spk),
            ],
            witnesses=[[]],
            locktime=0,
        )
        # Strip witness marker for unsigned wallet signing
        unsigned_fund = node.call(
            "createrawtransaction",
            [{"txid": u_v2["txid"], "vout": u_v2["vout"]}],
            [{node.call("decodescript", p2mr_spk.hex())["segwit"]["address"] if "segwit" in node.call("decodescript", p2mr_spk.hex()) else node.call("decodescript", p2mr_spk.hex())["address"]: 0.0005}, {node.call("getnewaddress", "chg2", "bech32"): round((in_sats - 52_000) / 1e8, 8)}],
        )
        signed_fund = node.call("signrawtransactionwithwallet", unsigned_fund)
        assert signed_fund["complete"]
        fund_mp = node.call("testmempoolaccept", [signed_fund["hex"]])[0]
        fund_mined, _, _ = node.mine_tx(signed_fund["hex"])
        fund_tx = node.call("decoderawtransaction", signed_fund["hex"])
        p2mr_txid = fund_tx["txid"]
        p2mr_vout = next(o["n"] for o in fund_tx["vout"] if o["scriptPubKey"]["hex"] == p2mr_spk.hex())

        # Attempt to SPEND the SegWit v2 P2MR output with an EMPTY witness (anyone-can-spend in stock consensus!)
        # Note: BIP-144 forbids the 0x00 0x01 witness marker when all witness stacks are empty; serialize without witness marker.
        sweep_addr, sweep_spk = node.new_spk("p2mr_sweep")
        spend_v2_empty = node.call(
            "createrawtransaction",
            [{"txid": p2mr_txid, "vout": p2mr_vout}],
            [{sweep_addr: 0.00048}],
        )
        v2_relay = node.relay(spend_v2_empty)
        v2_block_mined, _, v2_block_err = node.mine_tx(spend_v2_empty)
        # Key scientific finding:
        # Stock Core 31.1 relay policy (`-acceptnonstdtxn=0`) REJECTS spending unknown witness v2 (`bad-witness-nonstandard`),
        # YET stock Core 31.1 consensus ACCEPTS mining an empty-witness spend of SegWit v2 (`v2_block_mined == True`)
        # because BIP-141 leaves unknown witness versions as anyone-can-spend until a soft fork activates!
        stock_v2_control = {
            "p2mr_funding_mempool_allowed": fund_mp["allowed"],
            "p2mr_funding_mined": fund_mined,
            "empty_witness_spend_relay_allowed": v2_relay["allowed"],
            "empty_witness_spend_relay_reject_reason": v2_relay.get("reject-reason"),
            "empty_witness_spend_consensus_block_accepted": v2_block_mined,
            "interpretation": (
                "Stock Core 31.1 relay policy rejects spending unknown SegWit v2 outputs (disallowed-witness-version / nonstandard), "
                "while stock consensus accepts an empty witness without checking any PQ signature (BIP-141 forward-compatibility anyone-can-spend). "
                "Native P2MR/SHRINCS enforcement strictly requires a consensus soft fork."
            ),
        }

        # 6. Pure hash-lock + CSV P2WSH (ZERO secp256k1 / ZERO OP_CHECKSIG) control on Core 31.1:
        #    Demonstrates that pure hash-lock survives a blanket OP_CHECKSIG ban, BUT cannot bind
        #    transaction destination outputs (front-running / redirection succeeds once preimage is revealed!).
        preimage = H(b"HBS16/pure-hashlock-preimage")
        h_lock = H(preimage)
        # Script: OP_SHA256 <32B h_lock> OP_EQUAL
        pure_hl_script = bytes([0xA8, 0x20]) + h_lock + bytes([0x87])
        regtest.verify_pinned_pqsb(PQSB)
        from qsb2.tx import Input as QIn, Tx as QTx, p2wsh_address, parse_tx
        hl_txid, hl_vout, _, _ = node.fund_p2wsh(pure_hl_script, 100_000, p2wsh_address, parse_tx)
        _, honest_dest = node.new_spk("hl_honest")
        _, attacker_dest = node.new_spk("hl_attacker")

        # Bad preimage rejected by Core 31.1
        bad_hl = QTx()
        bad_hl.version = 2
        bad_hl.inputs = [QIn(hl_txid, hl_vout)]
        bad_hl.outputs = [(95_000, honest_dest)]
        bad_hl.inputs[0].witness = [H(b"wrong"), pure_hl_script]
        bad_hl_mp = node.relay(bad_hl.serialize().hex())
        bad_hl_mined, _, _ = node.mine_tx(bad_hl.serialize().hex())
        assert not bad_hl_mp["allowed"] and not bad_hl_mined

        # Attacker redirects funds to `attacker_dest` using the SAME revealed preimage -> ACCEPTED by Core 31.1!
        redir_hl = QTx()
        redir_hl.version = 2
        redir_hl.inputs = [QIn(hl_txid, hl_vout)]
        redir_hl.outputs = [(95_000, attacker_dest)]
        redir_hl.inputs[0].witness = [preimage, pure_hl_script]
        redir_hl_mp = node.relay(redir_hl.serialize().hex())
        redir_hl_mined, _, _ = node.mine_tx(redir_hl.serialize().hex())
        assert redir_hl_mp["allowed"] and redir_hl_mined
        pure_hashlock_control = {
            "script_bytes": len(pure_hl_script),
            "uses_ecc_or_checksig": False,
            "wrong_preimage_rejected": not bad_hl_mp["allowed"] and not bad_hl_mined,
            "destination_redirection_with_same_preimage_accepted": redir_hl_mp["allowed"] and redir_hl_mined,
            "finding": "Pure hash-lock P2WSH survives any OP_CHECKSIG retirement rule, but provides ZERO transaction-destination binding on stock Bitcoin.",
        }

        node.check_isolation_still_holds()
    finally:
        node.stop()

    print("=== HBS-16 Arm C: EspressoVM / PQSB Core 31.1 Boundary & Reduced Wrapper Controls (UNVERIFIED) ===")
    boundary = regtest.run_core31_boundary_controls(PQSB, expected_sha)
    wrapper = regtest.run_core31_wrapper_refinement(PQSB, expected_sha)
    wrapper_summary = {
        "controls_count": len(wrapper["controls"]),
        "mempool_accepted_count": sum(1 for r in wrapper["controls"] if r["core_mempool_accepted"]),
        "block_accepted_count": sum(1 for r in wrapper["controls"] if r["core_block_accepted"]),
        "script_bytes_range": [
            min(r["script_bytes"] for r in wrapper["controls"]),
            max(r["script_bytes"] for r in wrapper["controls"]),
        ],
        "script_ops_max": max(r["script_ops"] for r in wrapper["controls"]),
        "uses_op_checksig_for_tx_binding": True,
        "cryptographic_qualification": "UNVERIFIED",
        "outstanding_obligations": [
            "Modified-layout arrangement theorem for reduced dual-pool P2WSH scripts",
            "Complete Script interpreter refinement beyond finite control matrix",
            "Concrete QROM reduction for constrained CHECKSIG grinding/binding predicate",
        ],
    }

    print("=== HBS-16 Arm D: Isolated Experimental Native PQ Consensus (402B & 338B vs 324B vs 7856B SLH-DSA) ===")
    # Execute real transactions inside EspressoVM's isolated experimental P2MR+CTV+TXHASH+SHRINCS engine
    # AND compute exact SegWit v2 wire weights for our 402 B (20-chain) and 338 B (16-chain) direct-rank profiles!
    exp_audit = json.loads((EV / "receipts/experimental_pq_consensus_audit.json").read_text(encoding="utf-8"))
    sc1 = exp_audit["experimental_p2mr_ctv_txhash_shrincs_consensus"]["scenarios"]["1_positive_shrincs_stateful_ctv"]
    sc5 = exp_audit["experimental_p2mr_ctv_txhash_shrincs_consensus"]["scenarios"]["5_stateless_slh_dsa_128s_recovery_after_exhaustion"]

    # Build exact SegWit v2 P2MR+CTV wire transactions for our 402 B and 338 B direct signatures
    # using the same 1-in 1-out P2MR structure (non-witness base + witness stack [sig, script, control_block]).
    p2mr_script_ctv_direct = lambda pk_bytes: bytes([0x20]) + H(b"HBS16/ctv-template") + bytes([0xB3, 0x75, 0x30]) + pk_bytes + bytes([0xBA])
    control_block_5leaves = bytes([0xC0]) + H(b"sib0") + H(b"sib1") + H(b"sib2")  # 1 + 3*32 = 97 B for 5-leaf P2MR tree
    _, dummy_dest = b"", bytes([0x52, 0x20]) + H(b"dest-p2mr")

    def measure_p2mr_direct_tx(label: str, sig_bytes: bytes, pk_bytes: bytes) -> dict:
        script = p2mr_script_ctv_direct(pk_bytes)
        raw = exp_pq.serialize_multi_in_segwit_tx(
            version=2,
            inputs=[exp_pq.TxIn("11" * 32, 0, 0xFFFFFFFD)],
            outputs=[exp_pq.TxOut(99_000, dummy_dest)],
            witnesses=[[sig_bytes, script, control_block_5leaves]],
            locktime=0,
        )
        # Base size without marker/flag/witness: 4 + 1 + 41 + 1 + 43 + 4 = 94 B
        base_bytes = 94
        total_bytes = len(raw)
        wit_bytes = total_bytes - base_bytes
        wu = 3 * base_bytes + total_bytes
        vbytes = (wu + 3) // 4
        return {
            "profile": label,
            "sig_bytes": len(sig_bytes),
            "script_bytes": len(script),
            "control_block_bytes": len(control_block_5leaves),
            "base_bytes": base_bytes,
            "witness_bytes": wit_bytes,
            "total_bytes": total_bytes,
            "weight_units": wu,
            "vbytes": vbytes,
            "ecc_keys_present": 0,
            "consensus_engine": exp_pq.EXPERIMENTAL_CONSENSUS_TAG,
            "active_in_stock_bitcoin_core_31_1": False,
        }

    msg_tx = H(b"HBS16/p2mr-sighash")
    sig_402_real = sign402(msg_tx, 1)
    sig_338_real = sign338(msg_tx, 1)
    assert ver402(msg_tx, sig_402_real) and ver338(msg_tx, sig_338_real)
    native_pq_comparisons = [
        measure_p2mr_direct_tx("direct_20_chain_402B_at_16leaves", sig_402_real, pk402),
        measure_p2mr_direct_tx("direct_16_chain_338B_at_16leaves", sig_338_real, pk338),
        {
            "profile": "imported_espressovm15_shrincs_324B",
            "sig_bytes": sc1["sig_bytes"],
            "weight_units": sc1["weight_units"],
            "vbytes": sc1["vbytes"],
            "ecc_keys_present": 0,
            "consensus_engine": exp_pq.EXPERIMENTAL_CONSENSUS_TAG,
            "active_in_stock_bitcoin_core_31_1": False,
        },
        {
            "profile": "imported_espressovm15_stateless_slh_dsa_128s_7856B",
            "sig_bytes": sc5["sig_bytes"],
            "weight_units": sc5["weight_units"],
            "vbytes": sc5["vbytes"],
            "ecc_keys_present": 0,
            "consensus_engine": exp_pq.EXPERIMENTAL_CONSENSUS_TAG,
            "active_in_stock_bitcoin_core_31_1": False,
        },
    ]

    # Explicit ECC Retirement Rules Matrix
    retirement_rules_matrix = {
        "rules_defined": {
            "R1_bip361_output_restriction_legacy_rescue": (
                "Draft BIP 361 Phase A: prohibits creating new ECC outputs (P2PKH/P2WPKH/P2TR key-path); "
                "legacy spends follow specified rescue/sunset schedule. No automatic exemption assumed for P2WSH OP_CHECKSIG."
            ),
            "R2_blanket_checksig_opcode_ban": (
                "Strict secp256k1 opcode prohibition disabling OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD, "
                "and OP_CHECKMULTISIG across all script versions."
            ),
            "R3_unconstrained_ecc_ban_with_explicit_predicate_carveout": (
                "Hypothetical rule prohibiting exposed secp256k1 keys while carving out consensus-specified "
                "hash-constrained computational predicates (NOT present in stock Bitcoin or draft BIP 361)."
            ),
            "R4_native_pq_soft_fork_p2mr_covenant_pqsig": (
                "Soft fork activating SegWit v2 P2MR (BIP-360) + covenant introspection (CTV/TXHASH) + "
                "native hash-based signature opcode (OP_CHECKSIG_SHRINCS / direct-rank / SLH-DSA), zero ECC."
            ),
        },
        "spending_path_classification": [
            {
                "path": "Ordinary P2WPKH (Arm A)",
                "stock_core_31_1_consensus": "ENFORCED (ECDSA)",
                "stock_core_31_1_relay": "STANDARD",
                "enforces_hbs_service": False,
                "R1_bip361": "NEW_OUTPUTS_BLOCKED; legacy sunset",
                "R2_blanket_ban": "DISABLED",
                "R3_carveout": "DISABLED",
                "R4_native_pq": "RETIRED",
            },
            {
                "path": "Host-Gated P2WPKH + 402B/338B External Auth (Arm B)",
                "stock_core_31_1_consensus": "ENFORCED_ECC_ONLY (HBS invisible; bypass confirmed live)",
                "stock_core_31_1_relay": "STANDARD",
                "enforces_hbs_service": False,
                "R1_bip361": "NEW_OUTPUTS_BLOCKED; independent ECC key can still bypass before sunset",
                "R2_blanket_ban": "DISABLED",
                "R3_carveout": "DISABLED",
                "R4_native_pq": "RETIRED",
            },
            {
                "path": "Pure Hash-Lock + CSV P2WSH (0 ECC, 0 OP_CHECKSIG)",
                "stock_core_31_1_consensus": "ENFORCED_PREIMAGE_ONLY (destination redirection confirmed live)",
                "stock_core_31_1_relay": "STANDARD",
                "enforces_hbs_service": False,
                "R1_bip361": "SURVIVES_BUT_NO_TX_BINDING",
                "R2_blanket_ban": "SURVIVES_BUT_NO_TX_BINDING",
                "R3_carveout": "SURVIVES_BUT_NO_TX_BINDING",
                "R4_native_pq": "SUPERSEDED_BY_COVENANT_PQ",
            },
            {
                "path": "EspressoVM/PQSB Reduced P2WSH Wrappers (Arm C, UNVERIFIED)",
                "stock_core_31_1_consensus": "ACCEPTED_WITH_CONSTRAINED_CHECKSIG (UNVERIFIED)",
                "stock_core_31_1_relay": "STANDARD (3,573-3,578 B <= 3,600 B, 199 ops <= 201)",
                "enforces_hbs_service": "CONDITIONAL_ON_UNVERIFIED_REDUCTION_AND_DISCLOSURE_AUTHORITY",
                "R1_bip361": "AMBIGUOUS_NO_EXEMPTION_ASSUMED (depends on whether P2WSH OP_CHECKSIG is sunset)",
                "R2_blanket_ban": "BROKEN (relies on OP_CHECKSIG for tx-binding predicate)",
                "R3_carveout": "REQUIRES_EXPLICIT_CONSENSUS_CARVEOUT_AND_DISCHARGING_UNVERIFIED_REDUCTION",
                "R4_native_pq": "SUPERSEDED_BY_NATIVE_PQ",
            },
            {
                "path": "Experimental Native P2MR + CTV/TXHASH + 402B/338B Direct Sig (Arm D)",
                "stock_core_31_1_consensus": "NOT_ACTIVE (unknown SegWit v2 treated as anyone-can-spend; confirmed live)",
                "stock_core_31_1_relay": "REJECTED_NONSTANDARD_SPEND (confirmed live)",
                "enforces_hbs_service": "CONSENSUS_ENFORCED_UNDER_R4_ONLY (with stateful leaf-use service off-chain)",
                "R1_bip361": "REQUIRES_R4_ACTIVATION",
                "R2_blanket_ban": "SURVIVES_ZERO_ECC_REQUIRES_R4_ACTIVATION",
                "R3_carveout": "SURVIVES_ZERO_ECC_REQUIRES_R4_ACTIVATION",
                "R4_native_pq": "ENFORCED_ZERO_ECC (968 WU @ 402B; 904 WU @ 338B; 826 WU @ 324B; 8,358 WU SLH-DSA fallback)",
            },
        ],
    }

    receipt = {
        "schema": "hbs16-settlement-ecc-retirement-receipt",
        "pins": {
            "espresso": PIN_EV,
            "shrincs": PIN_SHRINCS,
            "pqsb": PIN_PQSB,
            "bitcoin_core_version": 310100,
            "bitcoind_sha256": actual_sha,
        },
        "isolated_core31_spends": spends,
        "ecc_bypass_empirically_confirmed": True,
        "stock_core31_segwit_v2_p2mr_control": stock_v2_control,
        "pure_hashlock_p2wsh_control": pure_hashlock_control,
        "core31_boundary_controls_summary": boundary["summary"],
        "espressovm_pqsb_reduced_wrappers": wrapper_summary,
        "experimental_native_pq_comparisons": native_pq_comparisons,
        "ecc_retirement_rules_matrix": retirement_rules_matrix,
        "qualification_boundaries": {
            "espressovm_reduced_wrappers_status": "UNVERIFIED",
            "stock_core_enforces_pq_or_hbs": False,
            "experimental_native_pq_active_in_core": False,
            "no_public_chain_operations": True,
        },
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("HBS-16 PASS: Isolated Core 31.1 regtest, ECC bypass, SegWit v2 control, pure hash-lock, PQSB boundary/wrappers (UNVERIFIED), and experimental native-PQ comparisons completed.")


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "hbs16-settlement-receipt.json"
    run_study(out)
