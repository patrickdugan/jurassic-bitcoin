"""Canonical host, native C/Python RegScript differential runner, and profiler."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Sequence

# Reuse REGVM-01's canonical stripped transaction parser and HostContext verbatim.
_REGVM01_DIR = Path(__file__).resolve().parents[1] / "regvm-01"
if str(_REGVM01_DIR) not in sys.path:
    sys.path.insert(0, str(_REGVM01_DIR))

from strict_host import (  # noqa: E402
    HostContext,
    LEAF_VERSION,
    MAX_MONEY,
    Transaction,
    TxIn,
    TxOut,
    compact_size,
    parse,
    tagged_hash,
    tapbranch,
    tapleaf_hash,
)

UPSTREAM_COMMIT = "ed47cbc31d41388149563d86713e9a997f738e2d"
UPSTREAM_TREE = "924147f13e3f5a3f4e5b51ca97dd16e1d6182338"
BASELINE_COMMIT = "25db15c0a4b715c6079f339214cd4777f153c7ca"
DELEGATION_LEAF_VERSION = 0xEA
STANDARD_MAX_TX_WEIGHT = 400_000
BLOCK_MAX_WEIGHT = 4_000_000
BASE_WORK_ALLOWANCE = 571


def canonical_json(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def le64(amount: int) -> bytes:
    return amount.to_bytes(8, "little")


def le32(value: int) -> bytes:
    return value.to_bytes(4, "little")


def p2mr_output(program: bytes, siblings: Sequence[bytes] = (),
                leaf_version: int = LEAF_VERSION) -> tuple[bytes, bytes, bytes]:
    """Return (scriptPubKey, control_block, merkle_root) for a P2MR tree."""
    leaf = tagged_hash(b"TapLeaf", bytes([leaf_version]) + compact_size(len(program)) + program)
    root = leaf
    for sibling in siblings:
        if len(sibling) != 32:
            raise ValueError("P2MR sibling must be 32 bytes")
        root = tapbranch(root, sibling)
    spk = b"\x52\x20" + root
    control = bytes([leaf_version | 1]) + b"".join(siblings)
    return spk, control, root


def p2mr_root_from_leaves(leaves: Sequence[bytes]) -> bytes:
    """Build a balanced binary P2MR Merkle root from leaf hashes."""
    if not leaves:
        raise ValueError("need at least one leaf")
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for idx in range(0, len(level), 2):
            if idx + 1 < len(level):
                nxt.append(tapbranch(level[idx], level[idx + 1]))
            else:
                nxt.append(level[idx])
        level = nxt
    return level[0]


def p2mr_siblings_for(leaves: Sequence[bytes], target_index: int) -> tuple[bytes, ...]:
    """Return leaf-to-root sibling hashes for leaves[target_index]."""
    if not 0 <= target_index < len(leaves):
        raise ValueError("target_index out of range")
    level = list(leaves)
    idx = target_index
    siblings: list[bytes] = []
    while len(level) > 1:
        if idx % 2 == 0:
            if idx + 1 < len(level):
                siblings.append(level[idx + 1])
        else:
            siblings.append(level[idx - 1])
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(tapbranch(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
        idx //= 2
    return tuple(siblings)


def serialize_witness_stack(items: Sequence[bytes]) -> bytes:
    parts = [compact_size(len(items))]
    for item in items:
        parts.append(compact_size(len(item)))
        parts.append(item)
    return b"".join(parts)


def tx_weight_and_vbytes(tx: Transaction, input_witnesses: Sequence[Sequence[bytes]]) -> tuple[int, int, int]:
    """Compute exact (total_weight_wu, vbytes, total_witness_bytes) for a SegWit tx."""
    if len(input_witnesses) != len(tx.inputs):
        raise ValueError("input witness count must equal input count")
    base_bytes = len(tx.serialize())
    witness_bytes = sum(len(serialize_witness_stack(w)) for w in input_witnesses)
    # SegWit marker (0x00) + flag (0x01) = 2 witness bytes.
    weight = 4 * base_bytes + 2 + witness_bytes
    vbytes = (weight + 3) // 4
    return weight, vbytes, witness_bytes


def required_annex_padding(budget_spent: int, unpadded_witness_bytes: int) -> int:
    """Compute minimum annex bytes (0 or >=1 starting with 0x50) to fund budget_spent.

    RegScript allowance is 571 + W_serialized. Adding an annex of length A >= 1
    increases serialized witness length by len(compact_size(A)) + A (assuming the
    witness count byte stays single-byte 0x04 instead of 0x03).
    """
    natural_allowance = BASE_WORK_ALLOWANCE + unpadded_witness_bytes
    if budget_spent <= natural_allowance:
        return 0
    deficit = budget_spent - natural_allowance
    # Solve len(compact_size(a)) + a >= deficit for minimal a >= 1.
    lo = max(1, deficit - 5)
    while True:
        added = len(compact_size(lo)) + lo
        if added >= deficit:
            return lo
        lo += 1


def make_padding_annex(annex_bytes: int) -> bytes | None:
    if annex_bytes <= 0:
        return None
    return b"\x50" + bytes(annex_bytes - 1)


def ensure_upstream(upstream: Path) -> Path:
    upstream = upstream.resolve()
    def git(*args: str) -> str:
        return subprocess.check_output(["git", "-C", str(upstream), *args], text=True).strip()
    if git("rev-parse", "HEAD") != UPSTREAM_COMMIT:
        raise ValueError(f"upstream commit mismatch; expected {UPSTREAM_COMMIT}")
    if git("rev-parse", "HEAD^{tree}") != UPSTREAM_TREE:
        raise ValueError(f"upstream tree mismatch; expected {UPSTREAM_TREE}")
    for d in (upstream / "demo", upstream / "interpreter"):
        if str(d) not in sys.path:
            sys.path.insert(0, str(d))
    lib = upstream / "interpreter/build/libregister.so"
    if not lib.exists():
        subprocess.run(
            ["make", "-C", str(upstream / "interpreter"), "build/libregister.so"],
            check=True,
            stdout=sys.stderr,
        )
    return lib


def assemble_regasm(source: str, upstream: Path) -> bytes:
    compiler = (
        "import {readFileSync} from 'node:fs';"
        "import {assemble} from './editor/assembly.mjs';"
        "process.stdout.write(assemble(readFileSync(0, 'utf8')));"
    )
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", compiler],
        input=source.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=upstream / "web",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"RegScript assembly failed:\n{proc.stderr.decode('utf-8', 'replace')}")
    return proc.stdout


def scan_program_stats(program: bytes, upstream: Path) -> dict[str, Any]:
    """Static structural scan of assembled RegScript bytecode (registers & op histogram)."""
    ensure_upstream(upstream)
    from register_vm import _scan_success  # type: ignore

    has_success = bool(_scan_success(program, 0, len(program)))
    # Also scan registers referenced from decoded instructions via a lightweight parser
    regs_written: set[int] = set()
    regs_read: set[int] = set()
    op_counts: dict[str, int] = {}

    def _read_cs(buf: bytes, pos: int) -> tuple[int, int]:
        first = buf[pos]
        if first < 253:
            return first, pos + 1
        w = {253: 2, 254: 4, 255: 8}[first]
        return int.from_bytes(buf[pos + 1:pos + 1 + w], "little"), pos + 1 + w

    def _note_src(sel: int) -> None:
        if 0 <= sel <= 14:
            regs_read.add(sel)

    def _note_dst(dst: int) -> None:
        if 0 <= dst <= 14:
            regs_written.add(dst)

    def _walk(start: int, end: int) -> None:
        pos = start
        while pos < end:
            hdr = program[pos]
            pos += 1
            fam = hdr >> 4
            low = hdr & 0x0F
            if fam == 0:  # READ
                _note_dst(low)
                op_counts["READ"] = op_counts.get("READ", 0) + 1
                pos += 1
            elif fam == 1:  # HASH
                _note_dst(low)
                op_counts["HASH"] = op_counts.get("HASH", 0) + 1
                pos += 1  # digest len
                q = program[pos]; pos += 1
                for s in program[pos:pos + q]:
                    _note_src(s)
                pos += q
            elif fam == 3:  # SLICE
                _note_dst(low)
                op_counts["SLICE"] = op_counts.get("SLICE", 0) + 1
                _note_src(program[pos] & 0x3F)
                pos += 4
            elif fam == 4:  # JOIN_BITS
                _note_dst(low)
                op_counts["JOIN_BITS"] = op_counts.get("JOIN_BITS", 0) + 1
                _note_src(program[pos]); _note_src(program[pos + 1])
                pos += 4
            elif fam == 5 and low == 0:  # REPEAT
                op_counts["REPEAT"] = op_counts.get("REPEAT", 0) + 1
                pos += 1  # count
                blen, pos = _read_cs(program, pos)
                _walk(pos, pos + blen)
                pos += blen
            elif fam == 6:  # JOIN
                _note_dst(low)
                op_counts["JOIN"] = op_counts.get("JOIN", 0) + 1
                q = program[pos]; pos += 1
                for s in program[pos:pos + q]:
                    _note_src(s)
                pos += q
            elif fam == 7:  # PATH
                _note_dst(low)
                op_counts["PATH"] = op_counts.get("PATH", 0) + 1
                _note_src(program[pos]); _note_src(program[pos + 1])
                if program[pos + 4] != 0xFF:
                    _note_src(program[pos + 4])
                pos += 5
            elif fam == 9:  # DIGITS
                _note_dst(low)
                op_counts["DIGITS"] = op_counts.get("DIGITS", 0) + 1
                _note_src(program[pos])
                pos += 4
            elif fam == 10:  # SUM_ABS
                _note_dst(low)
                op_counts["SUM_ABS"] = op_counts.get("SUM_ABS", 0) + 1
                _note_src(program[pos])
                pos += 3
            elif fam == 12 and low <= 14:  # VERIFY_EQUAL
                _note_src(low)
                op_counts["VERIFY_EQUAL"] = op_counts.get("VERIFY_EQUAL", 0) + 1
                rhs = program[pos]; pos += 1
                if rhs == 0xFF:
                    llen = program[pos]; pos += 1 + llen
                else:
                    _note_src(rhs)
            elif fam == 13:  # SIGHASH
                _note_dst(low)
                op_counts["SIGHASH"] = op_counts.get("SIGHASH", 0) + 1
                pos += 1
            elif fam == 14:  # CHAIN
                _note_dst(low)
                op_counts["CHAIN"] = op_counts.get("CHAIN", 0) + 1
                _note_src(program[pos]); _note_src(program[pos + 1])
                pos += 4
                q = program[pos]; pos += 1
                for s in program[pos:pos + q]:
                    _note_src(s)
                pos += q
            elif fam == 11:  # POLICY
                sub = program[pos]; pos += 1
                if sub == 0x00:  # CONST
                    _note_dst(low)
                    op_counts["CONST"] = op_counts.get("CONST", 0) + 1
                    llen, pos = _read_cs(program, pos)
                    pos += llen
                elif sub == 0x01:  # ARG
                    _note_dst(low)
                    op_counts["ARG"] = op_counts.get("ARG", 0) + 1
                elif sub == 0x14:  # IF
                    op_counts["IF"] = op_counts.get("IF", 0) + 1
                    _note_src(program[pos]); pos += 1
                    tlen, pos = _read_cs(program, pos)
                    flen, pos = _read_cs(program, pos)
                    _walk(pos, pos + tlen); pos += tlen
                    _walk(pos, pos + flen); pos += flen
                elif sub == 0x20:  # MUL
                    _note_dst(low)
                    _note_dst(program[pos])
                    _note_src(program[pos + 1]); _note_src(program[pos + 2])
                    op_counts["MUL"] = op_counts.get("MUL", 0) + 1
                    pos += 3
                elif sub == 0x23:  # LOADCURVE
                    op_counts["LOADCURVE"] = op_counts.get("LOADCURVE", 0) + 1
                    w = program[pos]; pos += 1
                    if w == 0:
                        _, pos = _read_cs(program, pos)
                    else:
                        pos += 6 * w
                elif sub == 0x24:  # BIP340SCHNORR
                    _note_dst(low)
                    op_counts["BIP340SCHNORR"] = op_counts.get("BIP340SCHNORR", 0) + 1
                    for s in program[pos:pos + 3]:
                        _note_src(s)
                    pos += 3
                elif sub == 0x1B:  # SIGSITE
                    op_counts["SIGSITE"] = op_counts.get("SIGSITE", 0) + 1
                    mode = program[pos]; pos += 1
                    if mode == 0xFE:
                        _note_dst(program[pos]); pos += 1
                    elif mode != 0xFF:
                        _note_src(mode)
                elif sub in (0x16, 0x1A):  # DEPTH, FROMALT
                    _note_dst(low)
                    name = "DEPTH" if sub == 0x16 else "FROMALT"
                    op_counts[name] = op_counts.get(name, 0) + 1
                elif sub in (0x03, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x15, 0x17, 0x18, 0x28, 0x29):
                    _note_dst(low)
                    _note_src(program[pos]); pos += 1
                    op_counts[f"POL_{sub:02x}"] = op_counts.get(f"POL_{sub:02x}", 0) + 1
                elif sub in (0x11, 0x12, 0x13, 0x19, 0x1C, 0x1D, 0x1E, 0x1F):
                    _note_src(program[pos]); pos += 1
                    op_counts[f"EFF_{sub:02x}"] = op_counts.get(f"EFF_{sub:02x}", 0) + 1
                elif sub in (0x02, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x25, 0x26, 0x27):
                    _note_dst(low)
                    _note_src(program[pos]); _note_src(program[pos + 1]); pos += 2
                    names = {0x02: "EQUAL", 0x04: "ADD", 0x05: "SUB", 0x06: "NUMEQUAL",
                             0x07: "LT", 0x08: "BOOLAND", 0x09: "BOOLOR",
                             0x25: "XOR", 0x26: "AND", 0x27: "OR"}
                    nm = names[sub]
                    op_counts[nm] = op_counts.get(nm, 0) + 1
                else:
                    return
            else:
                return

    if not has_success:
        try:
            _walk(0, len(program))
        except IndexError:
            pass
    regs_used = sorted(regs_written | regs_read)
    return {
        "has_success_marker": has_success,
        "program_bytes": len(program),
        "distinct_registers_used": len(regs_used),
        "registers_used": regs_used,
        "static_op_counts": dict(sorted(op_counts.items())),
    }


@dataclass
class ExecutionReceipt:
    name: str
    category: str
    expected_accept: bool
    accepted: bool
    error: str | None
    program_bytes: int
    stream_bytes: int
    control_bytes: int
    annex_bytes: int
    serialized_witness_bytes: int
    base_tx_bytes: int
    tx_weight_wu: int | None
    tx_vbytes: int | None
    distinct_registers_used: int
    budget_spent: int | None
    budget_available: int | None
    budget_remaining: int | None
    decoded_positions: int | None
    hash_calls: int | None
    hash_compression_blocks: int | None
    elapsed_ms: float


class DifferentialRunner:
    """Thin wrapper around RegScript's C11 + Python Differential engine."""

    def __init__(self, upstream: Path, *, use_openssl: bool = False,
                 native_curve: bool = False, prealloc: int = 1000):
        self.upstream = upstream.resolve()
        self.library = ensure_upstream(self.upstream)
        from conformance import Differential  # type: ignore
        self._vm = Differential(
            self.library,
            use_openssl=use_openssl,
            native_curve=native_curve,
            prealloc=prealloc,
        )

    def close(self) -> None:
        self._vm.close()

    def __enter__(self) -> DifferentialRunner:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def execute_case(
        self,
        *,
        name: str,
        category: str,
        expected_accept: bool,
        program: bytes,
        control: bytes,
        tx: Transaction,
        spent: tuple[TxOut, ...],
        stream: bytes,
        input_index: int = 0,
        annex: bytes | None = None,
        all_input_witnesses: Sequence[Sequence[bytes]] | None = None,
    ) -> ExecutionReceipt:
        from script_vm import ScriptFailure, serialize_witness  # type: ignore

        ctx = HostContext(tx.serialize(), spent, input_index, annex)
        stats = scan_program_stats(program, self.upstream)
        t0 = time.perf_counter()
        try:
            res = self._vm.execute(
                program, [stream], control, sighash_context=ctx, annex=annex
            )
            accepted = True
            counters = asdict(res)
            err = None
        except ScriptFailure as exc:
            accepted = False
            counters = None
            err = str(exc)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if accepted != expected_accept:
            raise AssertionError(
                f"Case {name!r}: expected accept={expected_accept}, got {accepted} (err={err})"
            )

        wire = [stream, program, control]
        if annex is not None:
            wire.append(annex)
        wit_bytes = len(serialize_witness(wire))
        base_bytes = len(tx.serialize())
        if all_input_witnesses is not None:
            weight, vbytes, _ = tx_weight_and_vbytes(tx, all_input_witnesses)
        elif len(tx.inputs) == 1:
            weight = 4 * base_bytes + 2 + wit_bytes
            vbytes = (weight + 3) // 4
        else:
            weight = None
            vbytes = None

        return ExecutionReceipt(
            name=name,
            category=category,
            expected_accept=expected_accept,
            accepted=accepted,
            error=err,
            program_bytes=len(program),
            stream_bytes=len(stream),
            control_bytes=len(control),
            annex_bytes=0 if annex is None else len(annex),
            serialized_witness_bytes=wit_bytes,
            base_tx_bytes=base_bytes,
            tx_weight_wu=weight,
            tx_vbytes=vbytes,
            distinct_registers_used=stats["distinct_registers_used"],
            budget_spent=None if counters is None else counters["budget_spent"],
            budget_available=None if counters is None else (
                counters["budget_spent"] + counters["budget_remaining"]
            ),
            budget_remaining=None if counters is None else counters["budget_remaining"],
            decoded_positions=None if counters is None else counters["decoded_positions"],
            hash_calls=None if counters is None else counters["hash_calls"],
            hash_compression_blocks=None if counters is None else counters["hash_compression_blocks"],
            elapsed_ms=round(elapsed_ms, 3),
        )
