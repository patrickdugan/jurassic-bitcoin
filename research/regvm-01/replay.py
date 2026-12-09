#!/usr/bin/env python3
"""Replay REGVM-01 against the pinned native C and Python interpreters.

Run from the repository root. The input UTXOs are synthetic host records.
This program does not contact a node, broadcast transactions, or assert that
the candidate RegScript rules have activated on Bitcoin.
"""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes as C
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from build_program import (BASE_COMMIT, FEE, ORACLE_OPENINGS, RECIPIENT_OPENINGS,
                           SEQUENCE, SITE, UPSTREAM_COMMIT, UPSTREAM_TREE,
                           assemble, build, compact_size, p2mr, tapleaf)
from strict_host import HostContext, MAX_MONEY, Transaction, TxIn, TxOut

HERE = Path(__file__).resolve().parent


def canonical_json(value) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def pin_upstream(upstream: Path) -> dict:
    def git(*args):
        return subprocess.check_output(["git", "-C", str(upstream), *args], text=True).strip()
    if git("rev-parse", "HEAD") != UPSTREAM_COMMIT:
        raise ValueError("upstream commit differs from the source pin")
    if git("rev-parse", "HEAD^{tree}") != UPSTREAM_TREE:
        raise ValueError("upstream tree differs from the source pin")
    if git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("upstream has modified tracked files")
    names = git("ls-files", "demo", "interpreter", "web/editor/assembly.mjs").splitlines()
    hashes = {name: sha256((upstream / name).read_bytes()).hexdigest() for name in names}
    return {"repository": "JeremyRubin/regscript", "commit": UPSTREAM_COMMIT,
            "git_tree": UPSTREAM_TREE, "files": hashes}


def opening(ctx: HostContext, program: bytes, choice: int) -> bytes:
    return (ctx.input_outpoint + ctx.input_amount.to_bytes(8, "little")
            + compact_size(len(ctx.input_scriptpubkey)) + ctx.input_scriptpubkey
            + tapleaf(program) + bytes([choice]) + ORACLE_OPENINGS[choice])


@dataclass(frozen=True)
class Case:
    name: str
    category: str
    expected: bool
    program: bytes
    control: bytes
    tx: Transaction
    spent: tuple[TxOut, ...]
    stream: bytes
    index: int = 0
    annex: bytes | None = None

    def context(self) -> HostContext:
        return HostContext(self.tx.serialize(), self.spent, self.index, self.annex)

    def exported(self) -> dict:
        return {"name": self.name, "category": self.category, "expected_accept": self.expected,
                "program_hex": self.program.hex(), "control_hex": self.control.hex(),
                "stripped_transaction_hex": self.tx.serialize().hex(),
                "spent_outputs": [{"amount": o.amount, "script_pubkey_hex": o.script_pubkey.hex()}
                                  for o in self.spent],
                "stream_hex": self.stream.hex(), "input_index": self.index,
                "annex_hex": None if self.annex is None else self.annex.hex()}


def fixtures(parts: dict, upstream: Path) -> tuple[list[Case], dict]:
    code = parts["program"]
    sibling = tapleaf(parts["fail_leaf"])
    destinations = tuple(b"\x52\x20" + root for root in parts["roots"])
    outpoint = sha256(b"REGVM-01/synthetic/reserve-outpoint").digest() + bytes(4)

    def valid(name, *, choice=0, amount=100_000, depth=1, point=outpoint, program=code):
        spent_script, control = p2mr(program, (sibling,) * depth)
        tx = Transaction(2, (TxIn(point, SEQUENCE),),
                         (TxOut(max(amount - FEE, 0), destinations[choice]),), 0)
        spent = (TxOut(amount, spent_script),)
        context = HostContext(tx.serialize(), spent)
        return Case(name, "valid_settlement", True, program, control, tx, spent,
                    opening(context, program, choice))

    alice = valid("alice")
    carol = valid("carol", choice=1)
    cases = [alice, carol]
    for amount in (FEE + 1, FEE + 127, FEE + 128, FEE + 32767, FEE + 32768, MAX_MONEY):
        cases.append(valid(f"funding_amount_{amount}", amount=amount))
    for depth in (0, 2, 128):
        cases.append(valid(f"control_depth_{depth}", depth=depth))
    other_point = sha256(b"REGVM-01/other-synthetic-reserve").digest() + b"\x01\x00\x00\x00"
    cases.append(valid("fresh_funding_outpoint", point=other_point))

    def add(name, *, base=alice, category="vm_rejection", **updates):
        cases.append(replace(base, name=name, category=category, expected=False, **updates))

    def output_case(name, outputs, base=alice):
        add(name, base=base, tx=replace(base.tx, outputs=tuple(outputs)))

    output_case("recipient_outside_policy", [TxOut(99_000, destinations[2])])
    output_case("recipient_other_allowed_branch", [TxOut(99_000, destinations[1])])
    output_case("payout_minus_one", [TxOut(98_999, destinations[0])])
    output_case("payout_plus_one", [TxOut(99_001, destinations[0])])
    output_case("payout_zero", [TxOut(0, destinations[0])])
    output_case("extra_zero_value_output", [*alice.tx.outputs, TxOut(0, b"\x6a")])
    output_case("split_payout", [TxOut(49_500, destinations[0]), TxOut(49_500, destinations[0])])
    output_case("prepend_zero_output", [TxOut(0, b"\x6a"), *alice.tx.outputs])
    for name, tx in (
        ("transaction_version", replace(alice.tx, version=3)),
        ("lock_time", replace(alice.tx, lock_time=1)),
        ("input_sequence", replace(alice.tx, inputs=(TxIn(outpoint, SEQUENCE - 1),))),
        ("input_outpoint_stale_opening", replace(alice.tx, inputs=(TxIn(other_point, SEQUENCE),))),
    ):
        add(name, tx=tx)
    add("spent_amount_stale_opening", spent=(replace(alice.spent[0], amount=100_001),))
    raised_amount = valid("unused", amount=100_001)
    add("spent_amount_updated_opening_wrong_fee", base=raised_amount,
        tx=replace(raised_amount.tx, outputs=alice.tx.outputs))
    add("spent_script_root", spent=(TxOut(100_000, destinations[2]),))

    extra_input = TxIn(other_point, SEQUENCE)
    extra_spent = TxOut(50_000, alice.spent[0].script_pubkey)
    add("additional_input", tx=replace(alice.tx, inputs=alice.tx.inputs + (extra_input,)),
        spent=alice.spent + (extra_spent,))
    add("current_input_index_one", tx=replace(alice.tx, inputs=(extra_input,) + alice.tx.inputs),
        spent=(extra_spent,) + alice.spent, index=1)
    add("annex_added", annex=b"\x50REGVM-01")

    for name, offset in (("opening_outpoint", 0), ("opening_amount", 36),
                         ("opening_script_length", 44), ("opening_spent_root", 48),
                         ("opening_leaf_hash", 79), ("oracle_preimage", 112)):
        data = bytearray(alice.stream)
        data[offset] ^= 1
        add(name, stream=bytes(data))
    for selector in (2, 0x80, 0x81, 0xFF):
        add(f"selector_{selector:02x}", stream=alice.stream[:111] + bytes([selector]) + alice.stream[112:])
    add("carol_selector_alice_opening", stream=alice.stream[:111] + b"\x01" + alice.stream[112:])
    add("alice_selector_carol_opening", base=carol,
        stream=carol.stream[:111] + b"\x00" + carol.stream[112:])
    add("stream_truncated", stream=alice.stream[:-1])
    add("stream_trailing_byte", stream=alice.stream + b"\x00")
    add("control_header", control=b"\xe8" + alice.control[1:])
    add("control_sibling", control=alice.control[:-1] + bytes([alice.control[-1] ^ 1]))
    add("control_bad_length", control=alice.control + b"\x00")
    add("control_too_deep", control=b"\xe9" + sibling * 129)
    add("uncommitted_success_program", program=b"\xf0")

    for amount in (0, FEE - 1, FEE):
        bad = valid("unused", amount=amount)
        add(f"funding_at_or_below_fee_{amount}", base=bad)

    # These controls deliberately fund DIFFERENT programs. They expose why
    # leaf authentication and the digest comparison are necessary.
    no_bind_source = parts["source"].removesuffix("VERIFY_EQUAL r14 r13\n")
    if no_bind_source == parts["source"]:
        raise AssertionError("missing comparison for guard-removal control")
    no_bind = valid("guard_removed_redirect_accepts", program=assemble(no_bind_source, upstream))
    no_bind = replace(no_bind, category="unsafe_program_positive_control",
                      tx=replace(no_bind.tx, outputs=(TxOut(99_000, destinations[2]),)))
    cases.append(no_bind)
    permissive = valid("authenticated_success_marker_accepts", program=b"\xf0")
    cases.append(replace(permissive, category="unsafe_program_positive_control", stream=b""))

    # Spend each resulting payout with its independent recipient hashlock.
    for choice, name in enumerate(("alice", "carol")):
        parent = cases[choice]
        txid_wire = sha256(sha256(parent.tx.serialize()).digest()).digest()
        dest_program = parts["recipients"][choice]
        tx = Transaction(2, (TxIn(txid_wire + bytes(4), SEQUENCE),),
                         (TxOut(98_000, destinations[choice]),), 0)
        recipient_case = Case(f"{name}_payout_redeemable", "recipient_hashlock", True,
                              dest_program, b"\xe9", tx, parent.tx.outputs,
                              RECIPIENT_OPENINGS[choice])
        cases.append(recipient_case)
        add(f"{name}_payout_wrong_opening", base=recipient_case, stream=RECIPIENT_OPENINGS[2])
    return cases, {"oracle_openings_are_public_fixtures": True,
                   "oracle_openings_hex": [x.hex() for x in ORACLE_OPENINGS],
                   "recipient_openings_hex": [x.hex() for x in RECIPIENT_OPENINGS],
                   "recipient_roots_hex": [x.hex() for x in parts["roots"]],
                   "fee_sats": FEE, "sequence": SEQUENCE,
                   "funding_outpoint_is_synthetic": True}


def reference_context(ctx):
    # This reference reconstructs aggregates from parsed fields with the
    # upstream serializer. It never copies strict_host's cached hashes.
    from test_strict_host import reference
    return reference(ctx)


def run_case(vm, case: Case) -> dict:
    from script_vm import ScriptFailure, serialize_witness
    ctx = case.context()
    expected_context = reference_context(ctx)
    # The independent host and upstream hash implementation must agree for
    # each mode/site. Hash inputs originate in parsed transaction fields.
    hash_checks = 0
    for flag in (0, 1, 2, 3, 0x81, 0x82, 0x83):
        if flag & 3 == 3 and ctx.sha_single_output is None:
            continue
        for site in (0, SITE):
            assert ctx.preimage(case.program, site, flag) == expected_context.preimage(case.program, site, flag)
            assert ctx.digest(case.program, site, flag) == expected_context.digest(case.program, site, flag)
            hash_checks += 1
    try:
        result = vm.execute(case.program, [case.stream], case.control,
                            sighash_context=ctx, annex=case.annex)
        accepted, counters, error = True, asdict(result), None
    except ScriptFailure as exc:
        accepted, counters, error = False, None, str(exc)
    if accepted != case.expected:
        raise AssertionError(f"{case.name}: expected {case.expected}, got {accepted}: {error}")
    wire = [case.stream, case.program, case.control]
    if case.annex is not None:
        wire.append(case.annex)
    witness_bytes = len(serialize_witness(wire))
    base_bytes = len(case.tx.serialize())
    weight = 4 * base_bytes + 2 + witness_bytes
    # Full weight/vsize applies to one input. Other inputs' witnesses are
    # intentionally absent in the invalid multi-input fixtures.
    return {"name": case.name, "category": case.category, "expected_accept": case.expected,
            "native_accept": accepted, "python_accept": accepted,
            "native_python_counters_equal": True if accepted else None,
            "python_rejection": error, "host_sighash_comparisons": hash_checks,
            "program_bytes": len(case.program), "stream_bytes": len(case.stream),
            "control_bytes": len(case.control), "serialized_witness_bytes": witness_bytes,
            "base_transaction_bytes": base_bytes,
            "transaction_weight": weight if len(case.tx.inputs) == 1 else None,
            "transaction_vbytes": (weight + 3) // 4 if len(case.tx.inputs) == 1 else None,
            "counters": counters,
            "default_sighash": ctx.digest(case.program, SITE).hex(),
            "fixture_sha256": sha256(canonical_json(case.exported()).encode()).hexdigest()}


def callback_failures(vm, case):
    from conformance import (Authenticate, Chain, Digest, Domain, Host, Result,
                             Schnorr, Sighash, Span, Verifier, python_digest)
    records = []
    for failed in ("authenticate", "sighash", "digest"):
        host = Host(case.context())
        def fail(*_):
            return False
        verifier = Verifier(None, host.context.version, host.context.lock_time, SEQUENCE,
                            host.callback(Authenticate, fail if failed == "authenticate" else host.authenticate),
                            host.callback(Sighash, fail if failed == "sighash" else host.sighash),
                            host.callback(Digest, fail if failed == "digest" else python_digest),
                            Chain(), Domain(), Schnorr())
        wire = (Span * 3)(Span.of(case.stream), Span.of(case.program), Span.of(case.control))
        result = Result()
        valid = vm.verify(verifier, wire, C.byref(result))
        if valid or host.error is not None or any(getattr(result, name) for name, _ in result._fields_):
            raise AssertionError(f"callback failure did not abort cleanly: {failed}")
        records.append({"callback": failed, "native_accept": False, "failure_counters_zero": True})
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--write", action="store_true", help="write the committed public fixture and receipt files")
    parser.add_argument("--check", action="store_true", help="require exact committed replay files")
    args = parser.parse_args()
    upstream = args.upstream.resolve()
    source_lock = pin_upstream(upstream)
    for directory in (upstream / "demo", upstream / "interpreter"):
        sys.path.insert(0, str(directory))
    from conformance import Differential
    from register_vm import _scan_success
    parts = build(upstream)
    if _scan_success(parts["program"], 0, len(parts["program"])):
        raise AssertionError("settlement program contains a SUCCESS marker")
    for recipient in parts["recipients"]:
        if _scan_success(recipient, 0, len(recipient)):
            raise AssertionError("recipient program contains a SUCCESS marker")
    cases, public_parameters = fixtures(parts, upstream)
    library = upstream / "interpreter/build/libregister.so"
    # Ignored build artifacts can outlive a checkout. Rebuild every core
    # object so a clean source pin cannot accidentally reuse an older VM.
    subprocess.run(["make", "-B", "-C", str(upstream / "interpreter"), "build/libregister.so"],
                   check=True, stdout=sys.stderr)
    vm = Differential(library, use_openssl=False, native_curve=False, prealloc=1000)
    try:
        records = [run_case(vm, case) for case in cases]
        callbacks = callback_failures(vm, cases[0])
    finally:
        vm.close()
    fixture = {"schema": "regvm-01-fixtures-v1", "upstream_commit": UPSTREAM_COMMIT,
               "public_parameters": public_parameters, "cases": [case.exported() for case in cases]}
    receipt = {
        "schema": "regvm-01-receipt-v1", "upstream_commit": UPSTREAM_COMMIT,
        "repository_base": BASE_COMMIT, "candidate_rules_only": True,
        "host": "strict canonical stripped transaction parser plus trusted synthetic UTXOs",
        "native_crypto": "Python hashlib callbacks; C VM instructions; no curve callbacks needed",
        "settlement_program_sha256": sha256(parts["program"]).hexdigest(),
        "settlement_program_bytes": len(parts["program"]),
        "settlement_has_success_marker": False, "settlement_uses_signatures": False,
        "fixture_file_sha256": sha256(canonical_json(fixture).encode()).hexdigest(),
        "totals": {"vm_cases": len(records), "vm_accepts": sum(r["native_accept"] for r in records),
                   "vm_rejects": sum(not r["native_accept"] for r in records),
                   "unexpected_results": 0,
                   "host_sighash_comparisons": sum(r["host_sighash_comparisons"] for r in records),
                   "callback_failures_rejected": len(callbacks),
                   "categories": dict(sorted(Counter(r["category"] for r in records).items()))},
        "cases": records, "callback_failures": callbacks,
        "limits": ["P2MR/register leaf activation is assumed by the VM",
                   "Oracle outcome truth and authentic UTXO lookup are external assumptions",
                   "Two precommitted destinations; no arbitrary destination proof verifier",
                   "One reserve input; cross-input delegation is excluded by this policy",
                   "Lean lemmas model commitment binding; no end-to-end proof of these C bytecode executions",
                   "No Bitcoin Core block admission or public-chain execution"],
    }
    artifacts = {"UPSTREAM.json": canonical_json(source_lock), "fixtures.json": canonical_json(fixture),
                 "receipt.json": canonical_json(receipt), "settlement.regasm": parts["source"],
                 "settlement.hex": parts["program"].hex() + "\n"}
    for name, contents in artifacts.items():
        path = HERE / name
        if args.write:
            path.write_text(contents)
        if args.check and (not path.exists() or path.read_text() != contents):
            raise AssertionError(f"committed replay artifact differs: {name}")
    print(canonical_json({"totals": receipt["totals"],
                          "program_bytes": len(parts["program"]),
                          "alice": records[0], "carol": records[1]}), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
