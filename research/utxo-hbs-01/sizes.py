#!/usr/bin/env python3
"""Exact byte accounting with synthetic payloads; no cryptographic verification."""
import hashlib
import json
import struct
from pathlib import Path

SHRINCS_COMMIT = "4a01ad55578d83931ffa4b29f6a8931691725a12"


def compact_size(value):
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("CompactSize value outside uint64")
    if value < 253:
        return bytes([value])
    for marker, limit, fmt in ((253, 65535, "<H"),
                               (254, 4294967295, "<I"),
                               (255, 18446744073709551615, "<Q")):
        if value <= limit:
            return bytes([marker]) + struct.pack(fmt, value)


def sf_size(depth):
    if not 1 <= depth <= 255:
        raise ValueError("Current SHRINCS requires depth 1..255")
    return 531 + (min(depth, 64) + 7) // 8 + 16 * depth


def stripped_transaction():
    # One dummy input: outpoint 36B, empty scriptSig 1B, sequence 4B.
    txin = bytes(36) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
    outputs = b"".join(struct.pack("<Q", 1000) + b"\x22\x52\x20"
                       + bytes([i]) * 32 for i in (1, 2))
    return struct.pack("<I", 2) + b"\x01" + txin + b"\x02" + outputs + bytes(4)


def size_row(name, signature_bytes, pool_slots, internal_depth, outer_depth):
    # Flag 0xff and opcode 0xac are accounting placeholders, not activated PQ.
    script = b"\x31\xff" + b"\x22" * 48 + b"\xac"
    sig = bytes(signature_bytes) + b"\x01"  # Mandatory CHECKSIGMUX hash_type.
    control = b"\xc3" + bytes(32 * outer_depth)
    witness = b"\x03" + b"".join(compact_size(len(x)) + x
                                   for x in (sig, script, control))
    stripped = stripped_transaction()
    full = stripped[:4] + b"\x00\x01" + stripped[4:-4] + witness + stripped[-4:]
    weight = 4 * len(stripped) + len(witness) + 2
    assert weight == 3 * len(stripped) + len(full)
    return {
        "profile": name, "signing_slots": pool_slots,
        "internal_depth": internal_depth,
        "internal_path_bytes": None if internal_depth is None else 16 * internal_depth,
        "signature_bytes": signature_bytes, "wire_signature_bytes": len(sig),
        "outer_depth": outer_depth, "outer_path_bytes": 32 * outer_depth,
        "script_bytes": len(script), "control_bytes": len(control),
        "control_length_prefix_bytes": len(compact_size(len(control))),
        "stripped_bytes": len(stripped), "witness_stack_bytes": len(witness),
        "marker_flag_bytes": 2, "total_serialized_bytes": len(full),
        "weight_units": weight, "vbytes": (weight + 3) // 4,
        "synthetic_serialization_sha256": hashlib.sha256(full).hexdigest(),
    }


def build_receipt():
    assert [len(compact_size(x)) for x in (252, 253, 65535, 65536)] == [1, 3, 3, 5]
    assert len(stripped_transaction()) == 137
    assert sf_size(1) == 548 and sf_size(255) == 4619
    assert sf_size(8) == 660 and sf_size(9) == 677
    profiles = [("earliest_unbalanced", 548, None, 1)]
    profiles += [("balanced_" + str(k), sf_size(k.bit_length() - 1), k,
                  k.bit_length() - 1) for k in (2, 4, 16, 64, 256)]
    profiles.append(("stateless", 5777, None, None))
    rows = [size_row(name, n, k, d, outer) for name, n, k, d in profiles
            for outer in (0, 1)]
    boundary = size_row("control_boundary", 548, None, 1, 8)
    assert boundary["control_bytes"] == 257
    assert boundary["control_length_prefix_bytes"] == 3
    assert rows[0]["weight_units"] == 1157 and rows[0]["vbytes"] == 290
    assert rows[1]["weight_units"] == 1189 and rows[1]["vbytes"] == 298
    return {
        "schema": "utxo-hbs-01-size-accounting-v1",
        "status": "PASS: synthetic byte serialization and arithmetic selfchecks",
        "scope": "Hypothetical P2MR plus CHECKSIGMUX PQ authorization; no activated scheme flag.",
        "warning": "Dummy keys, signatures, outpoint and commitments; no valid spend, verification or broadcast.",
        "sources": [
            "https://github.com/SHRINCS/shrincs-bip/blob/" + SHRINCS_COMMIT + "/SHRINCS.md",
            "https://raw.githubusercontent.com/pqc-workgroup/CHECKSIGMUX/main/leaf-version-0xc2.mediawiki",
            "https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki"],
        "formulas": {
            "stateful_signature": "531 + ceil(min(internal_depth,64)/8) + 16*internal_depth; depth >= 1",
            "stripped": "4+1+(36+1+4)+1+2*(8+1+34)+4 = 137",
            "witness": "1 + CS(sig+1)+(sig+1) + CS(51)+51 + CS(1+32*d)+(1+32*d)",
            "weight": "4*137 + witness_stack_bytes + 2",
            "vbytes": "ceil(weight_units/4)"},
        "assumptions": [
            "Two outputs each have a 34-byte script; both values are dummy 1000 sat.",
            "One 48-byte SHRINCS public key, one scheme flag, push opcode and verifier opcode: 51-byte leaf.",
            "Mandatory one-byte hash_type is additional to SHRINCS signature bytes.",
            "Three witness items, empty scriptSig, no annex or other witness data.",
            "Internal nodes are 16 bytes; P2MR outer script-tree nodes are 32 bytes.",
            "Signature sizes are derived from upstream format, not produced by this script."],
        "rows": rows, "compactsize_boundary_row": boundary,
    }


if __name__ == "__main__":
    receipt = build_receipt()
    Path(__file__).with_suffix(".json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(receipt["status"])
    for row in receipt["rows"]:
        print(row["profile"], "outer", row["outer_depth"], "sig", row["signature_bytes"],
              "weight", row["weight_units"], "vB", row["vbytes"])
