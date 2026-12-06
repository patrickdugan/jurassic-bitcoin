#!/usr/bin/env python3
"""JB-PQVM-02 transparent computation relation and BIP141 witness commitment verifier.

Pure SHA-256 hash-based verification (no EC/Nova/IPA assumptions).
Reuses Spiral Keyless CHECKSIG state-linked progression and JB-FAD05 trust-class separation.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

CONSENSUS = "bitcoin-consensus"
BITVM_GRAPH = "bitvm-dispute-graph"
TRANSPARENT_ONLY = "transparent-verifier-only"
SETUP_ASSUMPTION = "setup-assumption"
CHALLENGER_LIVENESS = "challenger-availability"
TRUSTED_ANCHOR = "trusted-anchor"

PROGRAM_SPEC = (
    b"JB-PQVM-02/transparent-reserve-transition/v1:"
    b" s0=prev_state -> s1=anchor(payment_txid,payment_wtxid,block) ->"
    b" s2=payout(outpoint,amount,recipient,payout,fee) ->"
    b" s3=conservation(amount==payout+fee) -> s4=next_state(program_id)"
)
PROGRAM_ID = hashlib.sha256(PROGRAM_SPEC).digest()
STATEMENT_TAG = b"JB-PQVM-02/CANONICAL-STATEMENT/v1"
BIP141_COMMIT_HEADER = b"\x6a\x24\xaa\x21\xa9\xed"


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def tagged_hash(tag: bytes, data: bytes) -> bytes:
    t = sha256(tag)
    return sha256(t + t + data)


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def lp(b: bytes) -> bytes:
    return compact_size(len(b)) + b


def read_varint(b: bytes, i: int) -> tuple[int, int]:
    v = b[i]
    if v < 0xFD:
        return v, i + 1
    if v == 0xFD:
        return struct.unpack_from("<H", b, i + 1)[0], i + 3
    if v == 0xFE:
        return struct.unpack_from("<I", b, i + 1)[0], i + 5
    return struct.unpack_from("<Q", b, i + 1)[0], i + 9


@dataclass
class RawInput:
    txid_le: bytes
    vout: int
    script_sig: bytes
    sequence: int
    witness: list[bytes]

    @property
    def txid_hex(self) -> str:
        return self.txid_le[::-1].hex()

    def outpoint(self) -> bytes:
        return self.txid_le + struct.pack("<I", self.vout)


@dataclass
class RawTx:
    version: int
    segwit: bool
    inputs: list[RawInput]
    outputs: list[tuple[int, bytes]]
    locktime: int
    raw_bytes: bytes

    def serialize_nonwitness(self) -> bytes:
        out = bytearray(struct.pack("<i", self.version))
        out += compact_size(len(self.inputs))
        for inp in self.inputs:
            out += inp.outpoint() + lp(inp.script_sig) + struct.pack("<I", inp.sequence)
        out += compact_size(len(self.outputs))
        for val, spk in self.outputs:
            out += struct.pack("<q", val) + lp(spk)
        out += struct.pack("<I", self.locktime)
        return bytes(out)

    @property
    def txid_le(self) -> bytes:
        return sha256d(self.serialize_nonwitness())

    @property
    def txid_hex(self) -> str:
        return self.txid_le[::-1].hex()

    @property
    def wtxid_le(self) -> bytes:
        return sha256d(self.raw_bytes) if self.segwit else self.txid_le

    @property
    def wtxid_hex(self) -> str:
        return self.wtxid_le[::-1].hex()


def parse_raw_tx(raw: bytes) -> RawTx:
    """Strict independent SegWit/legacy transaction parser."""
    if len(raw) < 10:
        raise ValueError("tx too short")
    version = struct.unpack_from("<i", raw, 0)[0]
    segwit = raw[4] == 0 and raw[5] == 1
    i = 6 if segwit else 4
    nin, i = read_varint(raw, i)
    if nin == 0:
        raise ValueError("zero inputs")
    inputs: list[RawInput] = []
    for _ in range(nin):
        txid_le = raw[i : i + 32]
        vout = struct.unpack_from("<I", raw, i + 32)[0]
        i += 36
        sl, i = read_varint(raw, i)
        ss = raw[i : i + sl]
        i += sl
        seq = struct.unpack_from("<I", raw, i)[0]
        i += 4
        inputs.append(RawInput(txid_le, vout, ss, seq, []))
    nout, i = read_varint(raw, i)
    outputs: list[tuple[int, bytes]] = []
    for _ in range(nout):
        val = struct.unpack_from("<q", raw, i)[0]
        i += 8
        sl, i = read_varint(raw, i)
        spk = raw[i : i + sl]
        i += sl
        outputs.append((val, spk))
    if segwit:
        for inp in inputs:
            n_items, i = read_varint(raw, i)
            for _ in range(n_items):
                il, i = read_varint(raw, i)
                inp.witness.append(raw[i : i + il])
                i += il
    locktime = struct.unpack_from("<I", raw, i)[0]
    if i + 4 != len(raw):
        raise ValueError(f"trailing bytes: parsed {i + 4} of {len(raw)}")
    return RawTx(version, segwit, inputs, outputs, locktime, raw)


def bip143_sighash(tx: RawTx, input_idx: int, script_code: bytes, amount: int, hashtype: int = 0x01) -> bytes:
    """Independent consensus BIP143 SignatureHash supporting all 256 raw sighash flag bytes."""
    if not (0 <= hashtype <= 0xFF):
        raise ValueError("hashtype out of byte range")
    anyonecanpay = (hashtype & 0x80) != 0
    base = hashtype & 0x1F

    if anyonecanpay:
        hash_prevouts = bytes(32)
    else:
        hash_prevouts = sha256d(b"".join(inp.outpoint() for inp in tx.inputs))

    if anyonecanpay or base in (0x02, 0x03):
        hash_sequence = bytes(32)
    else:
        hash_sequence = sha256d(b"".join(struct.pack("<I", inp.sequence) for inp in tx.inputs))

    if base not in (0x02, 0x03):
        hash_outputs = sha256d(b"".join(struct.pack("<q", v) + lp(s) for v, s in tx.outputs))
    elif base == 0x03 and input_idx < len(tx.outputs):
        v, s = tx.outputs[input_idx]
        hash_outputs = sha256d(struct.pack("<q", v) + lp(s))
    else:
        hash_outputs = bytes(32)

    inp = tx.inputs[input_idx]
    preimage = (
        struct.pack("<i", tx.version)
        + hash_prevouts
        + hash_sequence
        + inp.outpoint()
        + lp(script_code)
        + struct.pack("<qI", amount, inp.sequence)
        + hash_outputs
        + struct.pack("<II", tx.locktime, hashtype)
    )
    return sha256d(preimage)


def verify_merkle_root(leaf_le: bytes, branch_hex: list[str], index: int) -> bytes:
    cur = leaf_le
    idx = index
    for h_hex in branch_hex:
        sib = bytes.fromhex(h_hex)
        if len(sib) != 32:
            raise ValueError("merkle sibling must be 32 bytes")
        cur = sha256d(sib + cur) if (idx & 1) else sha256d(cur + sib)
        idx >>= 1
    return cur


def extract_bip141_witness_commitment(coinbase: RawTx) -> bytes | None:
    """Return the LAST coinbase output matching BIP141 witness commitment prefix."""
    found = None
    for _, spk in coinbase.outputs:
        if len(spk) >= 38 and spk[:6] == BIP141_COMMIT_HEADER:
            found = spk[6:38]
    return found


def verify_historical_payment_bip141(
    *,
    trusted_blockhash: str,
    bundle: dict,
    expected_recipient_spk: bytes,
    expected_payout_sats: int,
    expected_witness_sha256: str | None = None,
) -> dict:
    """Verify historical confirmed payment: header anchor, txid Merkle, BIP141 wtxid commitment, and outputs."""
    checks: list[dict] = []

    def rec(name: str, ok: bool, enforced_by: str, detail: str = "") -> bool:
        checks.append({"name": name, "ok": bool(ok), "enforced_by": enforced_by, "detail": detail})
        return bool(ok)

    header = bytes.fromhex(bundle["header_hex"])
    if not rec("header_80_bytes", len(header) == 80, TRANSPARENT_ONLY):
        return {"valid": False, "checks": checks}

    got_blockhash = sha256d(header)[::-1].hex()
    rec("header_matches_trusted_anchor", got_blockhash == trusted_blockhash, TRUSTED_ANCHOR, got_blockhash)
    header_merkle_root_le = header[36:68]

    pay_raw = bytes.fromhex(bundle["payment_tx_hex"])
    cb_raw = bytes.fromhex(bundle["coinbase_hex"])
    pay_tx = parse_raw_tx(pay_raw)
    cb_tx = parse_raw_tx(cb_raw)

    tx_idx = int(bundle["tx_index"])
    rec("payment_not_coinbase", tx_idx >= 1, TRANSPARENT_ONLY)

    # 1. txid Merkle inclusion (non-witness bytes)
    got_txid_root = verify_merkle_root(pay_tx.txid_le, bundle["txid_merkle_branch"], tx_idx)
    rec("txid_merkle_inclusion", got_txid_root == header_merkle_root_le, TRANSPARENT_ONLY)

    # 2. coinbase Merkle inclusion at index 0
    got_cb_root = verify_merkle_root(cb_tx.txid_le, bundle["coinbase_merkle_branch"], 0)
    rec("coinbase_merkle_inclusion", got_cb_root == header_merkle_root_le, TRANSPARENT_ONLY)

    # 3. BIP141 witness commitment via coinbase + wtxid Merkle tree
    cb_commit = extract_bip141_witness_commitment(cb_tx)
    rec("coinbase_has_bip141_commitment", cb_commit is not None, TRANSPARENT_ONLY)
    cb_wit_res = cb_tx.inputs[0].witness[0] if (cb_tx.inputs and cb_tx.inputs[0].witness) else b""
    bundle_wit_res = bytes.fromhex(bundle["witness_reserved_hex"])
    rec(
        "coinbase_witness_reserved_32b",
        len(cb_wit_res) == 32 and cb_wit_res == bundle_wit_res,
        TRANSPARENT_ONLY,
    )
    if cb_commit is not None and len(cb_wit_res) == 32:
        wtxid_root = verify_merkle_root(pay_tx.wtxid_le, bundle["wtxid_merkle_branch"], tx_idx)
        recomputed_commit = sha256d(wtxid_root + cb_wit_res)
        rec("bip141_wtxid_commitment_matches", recomputed_commit == cb_commit, TRANSPARENT_ONLY)
    else:
        rec("bip141_wtxid_commitment_matches", False, TRANSPARENT_ONLY)

    # 4. Exact output match (authenticated non-witness bytes)
    has_exact_output = any(v == expected_payout_sats and spk == expected_recipient_spk for v, spk in pay_tx.outputs)
    rec("historical_payment_exact_output", has_exact_output, TRANSPARENT_ONLY)

    # 5. Optional witness field commitment (only authenticated because BIP141 wtxid check passed!)
    wit_bytes = b"".join(lp(item) for inp in pay_tx.inputs for item in inp.witness)
    wit_hash = sha256(wit_bytes).hex()
    if expected_witness_sha256 is not None:
        rec("historical_witness_hash_matches", wit_hash == expected_witness_sha256, TRANSPARENT_ONLY)

    return {
        "valid": all(c["ok"] for c in checks),
        "payment_txid": pay_tx.txid_hex,
        "payment_wtxid": pay_tx.wtxid_hex,
        "witness_sha256": wit_hash,
        "header_merkle_root": header_merkle_root_le[::-1].hex(),
        "checks": checks,
    }


def compute_transparent_trace(
    *,
    prev_state: bytes,
    genesis_hex: str,
    trusted_blockhash: str,
    payment_txid_hex: str,
    payment_wtxid_hex: str,
    reserve_outpoint: bytes,
    reserve_amount: int,
    recipient_spk: bytes,
    payout_sats: int,
    fee_sats: int,
) -> dict:
    """Deterministic 4-step transparent SHA-256 state transition + conservation trace."""
    assert len(prev_state) == 32
    conservation_ok = (payout_sats >= 0) and (fee_sats >= 0) and (payout_sats + fee_sats == reserve_amount)

    s0 = prev_state
    s1 = tagged_hash(
        b"JB-PQVM-02/step1-anchor",
        s0
        + bytes.fromhex(genesis_hex)
        + bytes.fromhex(trusted_blockhash)
        + bytes.fromhex(payment_txid_hex)
        + bytes.fromhex(payment_wtxid_hex),
    )
    s2 = tagged_hash(
        b"JB-PQVM-02/step2-payout",
        s1
        + reserve_outpoint
        + struct.pack("<Q", reserve_amount)
        + lp(recipient_spk)
        + struct.pack("<QQ", payout_sats, fee_sats),
    )
    s3 = tagged_hash(b"JB-PQVM-02/step3-conservation", s2 + (b"\x01" if conservation_ok else b"\x00"))
    s4 = tagged_hash(b"JB-PQVM-02/step4-next-state", s3 + PROGRAM_ID)

    # Binary Merkle root of the 5 trace states (padded to 8 leaves with zero-hash sentinel)
    leaves = [s0, s1, s2, s3, s4, bytes(32), bytes(32), bytes(32)]
    lvl = leaves
    while len(lvl) > 1:
        lvl = [sha256d(lvl[i] + lvl[i + 1]) for i in range(0, len(lvl), 2)]
    trace_root = lvl[0]

    # BitVM assertion link: authentic input parity bit x_bit, honest output parity bit y_bit = 1 - x_bit
    x_bit = s0[0] & 1
    honest_y_bit = 1 - x_bit
    return {
        "program_id": PROGRAM_ID.hex(),
        "conservation_ok": conservation_ok,
        "steps": [s0.hex(), s1.hex(), s2.hex(), s3.hex(), s4.hex()],
        "prev_state": s0.hex(),
        "next_state": s4.hex(),
        "trace_root": trace_root.hex(),
        "x_bit": x_bit,
        "honest_y_bit": honest_y_bit,
    }


def canonical_statement_hash(
    *,
    genesis_hex: str,
    reserve_outpoint: bytes,
    reserve_amount: int,
    reserve_spk: bytes,
    prev_state: bytes,
    next_state: bytes,
    trace_root: bytes,
    candidate_tx: RawTx,
    fee_sats: int,
    codesep_digests: list[bytes],
) -> str:
    """Versioned length-prefixed canonical statement commitment M (including BIP143 digests)."""
    fields = [
        b"\x02",  # statement version 2 (JB-PQVM-02)
        bytes.fromhex(genesis_hex),
        PROGRAM_ID,
        reserve_outpoint,
        struct.pack("<Q", reserve_amount),
        reserve_spk,
        prev_state,
        next_state,
        trace_root,
        candidate_tx.serialize_nonwitness(),
        struct.pack("<Q", fee_sats),
        compact_size(len(codesep_digests)) + b"".join(codesep_digests),
    ]
    return tagged_hash(STATEMENT_TAG, b"".join(lp(f) for f in fields)).hex()


def verify_transparent_relation(
    *,
    policy: dict,
    funding_tx_hex: str,
    candidate_tx_hex: str,
    historical_bundle: dict,
    trusted_blockhash: str,
    codesep_offsets: list[int],
    witness_script: bytes,
) -> dict:
    """Full byte-exact off-chain transparent verifier separating trust classes."""
    checks: list[dict] = []

    def rec(name: str, ok: bool, enforced_by: str, detail: str = "") -> bool:
        checks.append({"name": name, "ok": bool(ok), "enforced_by": enforced_by, "detail": detail})
        return bool(ok)

    # 1. Authenticate reserve prevout from raw funding tx
    fund_tx = parse_raw_tx(bytes.fromhex(funding_tx_hex))
    cand_tx = parse_raw_tx(bytes.fromhex(candidate_tx_hex))
    vout = int(policy["reserve_vout"])
    expected_spk = bytes.fromhex(policy["reserve_spk_hex"])
    expected_amount = int(policy["reserve_amount"])

    rec("funding_txid_matches_policy", fund_tx.txid_hex == policy["reserve_txid"], TRANSPARENT_ONLY)
    rec("funding_vout_exists", 0 <= vout < len(fund_tx.outputs), TRANSPARENT_ONLY)
    actual_amount, actual_spk = fund_tx.outputs[vout]
    rec("prevout_amount_authenticated", actual_amount == expected_amount, TRANSPARENT_ONLY)
    rec("prevout_spk_authenticated", actual_spk == expected_spk, TRANSPARENT_ONLY)
    rec("witness_script_matches_p2wsh", actual_spk == (b"\x00\x20" + sha256(witness_script)), CONSENSUS)

    # 2. Candidate spends the exact reserve outpoint
    outpoint = fund_tx.txid_le + struct.pack("<I", vout)
    rec(
        "candidate_spends_exact_reserve",
        len(cand_tx.inputs) == 1 and cand_tx.inputs[0].outpoint() == outpoint,
        CONSENSUS,
    )

    # 3. Conservation & payout check on candidate tx
    total_out = sum(v for v, _ in cand_tx.outputs)
    fee = actual_amount - total_out
    rec("conservation_nonnegative_fee", fee >= 0 and all(v >= 0 for v, _ in cand_tx.outputs), CONSENSUS)
    rec(
        "candidate_exact_payout_and_fee",
        cand_tx.outputs[0] == (int(policy["reimburse_sats"]), bytes.fromhex(policy["reimburse_spk_hex"]))
        and fee == int(policy["reimburse_fee_sats"]),
        BITVM_GRAPH,
    )

    # 4. Historical confirmed payment + BIP141 witness commitment
    hist = verify_historical_payment_bip141(
        trusted_blockhash=trusted_blockhash,
        bundle=historical_bundle,
        expected_recipient_spk=bytes.fromhex(policy["user_recipient_spk_hex"]),
        expected_payout_sats=int(policy["user_payment_sats"]),
        expected_witness_sha256=policy.get("expected_payment_witness_sha256"),
    )
    rec("historical_payment_and_bip141_valid", hist["valid"], TRANSPARENT_ONLY)

    # 5. Deterministic 4-step transparent state transition
    prev_state = bytes.fromhex(policy["prev_state_hex"])
    trace = compute_transparent_trace(
        prev_state=prev_state,
        genesis_hex=policy["genesis"],
        trusted_blockhash=trusted_blockhash,
        payment_txid_hex=hist["payment_txid"],
        payment_wtxid_hex=hist["payment_wtxid"],
        reserve_outpoint=outpoint,
        reserve_amount=actual_amount,
        recipient_spk=bytes.fromhex(policy["reimburse_spk_hex"]),
        payout_sats=total_out,
        fee_sats=fee,
    )
    rec("trace_conservation_ok", trace["conservation_ok"], TRANSPARENT_ONLY)
    rec("successor_state_matches_policy", trace["next_state"] == policy["expected_next_state_hex"], TRANSPARENT_ONLY)

    # 6. Independent BIP143 digests for every CODESEPARATOR context
    digests = [bip143_sighash(cand_tx, 0, witness_script[off:], actual_amount, 0x01) for off in codesep_offsets]
    stmt_hash = canonical_statement_hash(
        genesis_hex=policy["genesis"],
        reserve_outpoint=outpoint,
        reserve_amount=actual_amount,
        reserve_spk=actual_spk,
        prev_state=prev_state,
        next_state=bytes.fromhex(trace["next_state"]),
        trace_root=bytes.fromhex(trace["trace_root"]),
        candidate_tx=cand_tx,
        fee_sats=fee,
        codesep_digests=digests,
    )

    return {
        "valid": all(c["ok"] for c in checks),
        "statement_hash": stmt_hash,
        "trace": trace,
        "historical": hist,
        "codesep_digests_hex": [d.hex() for d in digests],
        "checks": checks,
    }


def _self_test() -> None:
    """Offline deterministic unit test for BIP141 witness commitment & transparent relation."""
    # Construct a synthetic 2-tx block (coinbase + segwit payment) and verify mutations!
    pay_spk = b"\x00\x14" + bytes(range(20))
    wit_item = b"synthetic-payment-witness-item-01"
    # Build minimal valid segwit payment tx
    pay_raw = bytearray(struct.pack("<i", 2) + b"\x00\x01\x01")
    pay_raw += bytes([0xAA] * 32) + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
    pay_raw += b"\x01" + struct.pack("<q", 50_000) + lp(pay_spk)
    pay_raw += b"\x01" + lp(wit_item)
    pay_raw += struct.pack("<I", 0)
    pay_tx = parse_raw_tx(bytes(pay_raw))

    wit_reserved = bytes([0x42] * 32)
    wtxid_root = sha256d(bytes(32) + pay_tx.wtxid_le)
    wit_commit = sha256d(wtxid_root + wit_reserved)
    cb_commit_spk = BIP141_COMMIT_HEADER + wit_commit

    cb_raw = bytearray(struct.pack("<i", 2) + b"\x00\x01\x01")
    cb_raw += bytes(32) + struct.pack("<I", 0xFFFFFFFF) + lp(b"\x01\x01") + struct.pack("<I", 0xFFFFFFFF)
    cb_raw += b"\x02"
    cb_raw += struct.pack("<q", 5_000_000_000) + lp(pay_spk)
    cb_raw += struct.pack("<q", 0) + lp(cb_commit_spk)
    cb_raw += b"\x01" + lp(wit_reserved)
    cb_raw += struct.pack("<I", 0)
    cb_tx = parse_raw_tx(bytes(cb_raw))

    merkle_root = sha256d(cb_tx.txid_le + pay_tx.txid_le)
    header = struct.pack("<i", 0x20000000) + bytes(32) + merkle_root + struct.pack("<III", 1700000000, 0x207FFFFF, 1)
    blockhash = sha256d(header)[::-1].hex()

    bundle = {
        "blockhash": blockhash,
        "header_hex": header.hex(),
        "tx_index": 1,
        "tx_count": 2,
        "coinbase_hex": cb_tx.raw_bytes.hex(),
        "payment_tx_hex": pay_tx.raw_bytes.hex(),
        "txid_merkle_branch": [cb_tx.txid_le.hex()],
        "coinbase_merkle_branch": [pay_tx.txid_le.hex()],
        "wtxid_merkle_branch": [bytes(32).hex()],
        "witness_reserved_hex": wit_reserved.hex(),
    }
    good = verify_historical_payment_bip141(
        trusted_blockhash=blockhash,
        bundle=bundle,
        expected_recipient_spk=pay_spk,
        expected_payout_sats=50_000,
    )
    assert good["valid"], f"honest BIP141 verification failed: {good}"

    # Mutate ONLY payment witness bytes -> txid stays IDENTICAL, wtxid changes, BIP141 MUST REJECT!
    mut_pay = bytearray(pay_raw)
    mut_pay[-6] ^= 0xFF
    mut_tx = parse_raw_tx(bytes(mut_pay))
    assert mut_tx.txid_hex == pay_tx.txid_hex, "txid must be unchanged by witness mutation"
    assert mut_tx.wtxid_hex != pay_tx.wtxid_hex, "wtxid must change on witness mutation"
    bad_wit = dict(bundle, payment_tx_hex=bytes(mut_pay).hex())
    res_bad = verify_historical_payment_bip141(
        trusted_blockhash=blockhash,
        bundle=bad_wit,
        expected_recipient_spk=pay_spk,
        expected_payout_sats=50_000,
    )
    txid_check = next(c["ok"] for c in res_bad["checks"] if c["name"] == "txid_merkle_inclusion")
    bip141_check = next(c["ok"] for c in res_bad["checks"] if c["name"] == "bip141_wtxid_commitment_matches")
    assert txid_check is True and bip141_check is False and res_bad["valid"] is False

    # Trace conservation positive & negative test
    t_ok = compute_transparent_trace(
        prev_state=bytes([0x11] * 32),
        genesis_hex="00" * 32,
        trusted_blockhash=blockhash,
        payment_txid_hex=pay_tx.txid_hex,
        payment_wtxid_hex=pay_tx.wtxid_hex,
        reserve_outpoint=bytes(36),
        reserve_amount=100_000,
        recipient_spk=pay_spk,
        payout_sats=97_000,
        fee_sats=3_000,
    )
    t_bad = compute_transparent_trace(
        prev_state=bytes([0x11] * 32),
        genesis_hex="00" * 32,
        trusted_blockhash=blockhash,
        payment_txid_hex=pay_tx.txid_hex,
        payment_wtxid_hex=pay_tx.wtxid_hex,
        reserve_outpoint=bytes(36),
        reserve_amount=100_000,
        recipient_spk=pay_spk,
        payout_sats=97_001,
        fee_sats=3_000,
    )
    assert t_ok["conservation_ok"] is True and t_bad["conservation_ok"] is False
    assert t_ok["next_state"] != t_bad["next_state"]
    print("pqvm_relation self-test PASSED (BIP141 witness commitment + witness mutation separation + transparent trace)")


if __name__ == "__main__":
    _self_test()
