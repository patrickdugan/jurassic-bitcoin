#!/usr/bin/env python3
"""Build the REGVM-01 two-outcome settlement using the pinned assembler.

Every opening below is a public, deterministic test fixture. There are no
production keys, oracle secrets, or funded outpoints in this module.
"""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import subprocess

UPSTREAM_COMMIT = "ed47cbc31d41388149563d86713e9a997f738e2d"
UPSTREAM_TREE = "924147f13e3f5a3f4e5b51ca97dd16e1d6182338"
BASE_COMMIT = "f9514778c06dbbf51660067cc4f05dda561d2ec6"
LEAF_VERSION = 0xE8
FEE = 1_000
SEQUENCE = 0xFFFFFFFD
SITE = 0xFFFFFFFF
ORACLE_OPENINGS = tuple(sha256(f"REGVM-01/public/oracle/{name}".encode()).digest()
                        for name in ("alice", "carol"))
RECIPIENT_OPENINGS = tuple(sha256(f"REGVM-01/public/recipient/{name}".encode()).digest()
                           for name in ("alice", "carol", "outside-policy"))


def compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative CompactSize")
    if n < 253:
        return bytes([n])
    for prefix, width in ((253, 2), (254, 4), (255, 8)):
        if n < 1 << (width * 8):
            return bytes([prefix]) + n.to_bytes(width, "little")
    raise ValueError("oversized CompactSize")


def tagged_hash(tag: bytes, data: bytes) -> bytes:
    prefix = sha256(tag).digest()
    return sha256(prefix + prefix + data).digest()


def tapleaf(program: bytes) -> bytes:
    return tagged_hash(b"TapLeaf", bytes([LEAF_VERSION]) + compact_size(len(program)) + program)


def p2mr(program: bytes, siblings: tuple[bytes, ...] = ()) -> tuple[bytes, bytes]:
    root = tapleaf(program)
    for sibling in siblings:
        if len(sibling) != 32:
            raise ValueError("P2MR sibling size")
        root = tagged_hash(b"TapBranch", b"".join(sorted((root, sibling))))
    return b"\x52\x20" + root, b"\xe9" + b"".join(siblings)


def assemble(source: str, upstream: Path) -> bytes:
    compiler = """
import {readFileSync} from 'node:fs';
import {assemble} from './editor/assembly.mjs';
process.stdout.write(assemble(readFileSync(0, 'utf8')));
"""
    return subprocess.run(["node", "--input-type=module", "-e", compiler],
                          input=source.encode(), stdout=subprocess.PIPE,
                          cwd=upstream / "web", check=True).stdout


def recipient_source(opening: bytes) -> str:
    return f"""# Public fixture recipient: a depth-zero P2MR hashlock.
READ r0 32
HASH r1 32 r0
CONST r2 0x{sha256(opening).hexdigest()}
VERIFY_EQUAL r1 r2
"""


def settlement_source(recipient_roots: tuple[bytes, bytes]) -> str:
    alice, carol = (root.hex() for root in recipient_roots)
    oracle_alice, oracle_carol = (sha256(x).hexdigest() for x in ORACLE_OPENINGS)
    return f"""# REGVM-01: one reserve input, one payout, two oracle outcomes.
# Read the real input opening: outpoint, amount, length-prefixed P2MR,
# and the executing TapLeaf hash. Digest equality authenticates these bytes.
READ r0 36
READ r1 8
READ r2 35
READ r4 32
# Accept selector 00 or 01 exactly. IF consumes the canonical EQUAL result.
READ r9 1
EQUAL r10 r9 b0
EQUAL r11 r9 b1
BOOLOR r12 r10 r11
VERIFY r12
READ r9 32
HASH r9 32 r9
IF r11
  CONST r8 0x{carol}
  CONST r10 0x{oracle_carol}
ELSE
  CONST r8 0x{alice}
  CONST r10 0x{oracle_alice}
END
VERIFY_EQUAL r9 r10
# Compute a positive payout from the authenticated funding value.
CONST r7 0x{FEE.to_bytes(2, 'little').hex()}
LT r6 r7 r1
VERIFY r6
SUB r6 r1 r7
JOIN r6 r6 z8
SLICE r6 bytes r6 0 8 8
# Output serialization: LE64(value) || 22 || OP_2 || PUSH32 || recipient root.
CONST r9 0x225220
HASH r5 32 r6 r9 r8
# Reconstruct DEFAULT: v2, locktime0, one input at index0, no annex,
# fixed sequence, key_version0, site ffffffff. All outputs are covered.
HASH r0 32 r0
HASH r1 32 r1
HASH r2 32 r2
CONST r3 0x{SEQUENCE.to_bytes(4, 'little').hex()}
HASH r3 32 r3
CONST r11 0x{sha256(b'TapSighash').hexdigest()}
CONST r12 0x00000200000000000000
CONST r13 0xffffffff
HASH r13 32 r11 r11 r12 r0 r1 r2 r3 r5 b2 z4 r4 b0 r13
SIGHASH r14 DEFAULT
VERIFY_EQUAL r14 r13
"""


def build(upstream: Path) -> dict:
    recipient_sources = tuple(recipient_source(x) for x in RECIPIENT_OPENINGS)
    recipients = tuple(assemble(x, upstream) for x in recipient_sources)
    roots = tuple(tapleaf(x) for x in recipients)
    source = settlement_source(roots[:2])
    program = assemble(source, upstream)
    fail_leaf = assemble("VERIFY b0\n", upstream)
    return dict(source=source, program=program, recipients=recipients,
                recipient_sources=recipient_sources, roots=roots,
                fail_leaf=fail_leaf)
