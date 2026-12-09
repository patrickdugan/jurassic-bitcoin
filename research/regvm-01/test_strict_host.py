"""Canonical host boundaries and independent upstream digest comparisons.

Run with: python3 research/regvm-01/test_strict_host.py /path/to/regscript
"""

from __future__ import annotations

import argparse
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import sys
import unittest

from strict_host import (HostContext, MAX_MONEY, MAX_TX_BYTES, Transaction,
                         TxIn, TxOut, parse, tapbranch, tapleaf_hash)


PROGRAM = bytes.fromhex("b01311")
ROOT = tapleaf_hash(PROGRAM)
SPENT_SCRIPT = b"\x52\x20" + ROOT


def fixture(inputs=1, outputs=1):
    ins = tuple(TxIn(sha256(bytes((i,))).digest() + i.to_bytes(4, "little"),
                     0xFFFFFFFD - i) for i in range(inputs))
    outs = tuple(TxOut(9000 + i, b"\x52\x20" + sha256(b"output" + bytes((i,))).digest())
                 for i in range(outputs))
    spent = tuple(TxOut(100000 + i, SPENT_SCRIPT) for i in range(inputs))
    return Transaction(2, ins, outs, 0), spent


def reference(context):
    """Assemble upstream context directly from parsed fields, avoiding host hashes."""
    from inline_repeat import compact_size as upstream_compact
    from script_vm import SighashContext

    tx, spent = context.tx, context.spent_outputs
    current = tx.inputs[context.input_index]
    source = spent[context.input_index]

    def output_bytes(output):
        return (output.amount.to_bytes(8, "little")
                + upstream_compact(len(output.script_pubkey)) + output.script_pubkey)

    return SighashContext(
        tx.version, tx.lock_time,
        sha256(b"".join(item.outpoint for item in tx.inputs)).digest(),
        sha256(b"".join(item.amount.to_bytes(8, "little") for item in spent)).digest(),
        sha256(b"".join(upstream_compact(len(item.script_pubkey)) + item.script_pubkey
                        for item in spent)).digest(),
        sha256(b"".join(item.sequence.to_bytes(4, "little") for item in tx.inputs)).digest(),
        sha256(b"".join(output_bytes(item) for item in tx.outputs)).digest(),
        context.input_index, 0xE8, context.annex, current.outpoint, source.amount,
        source.script_pubkey, current.sequence.to_bytes(4, "little"),
        (sha256(output_bytes(tx.outputs[context.input_index])).digest()
         if context.input_index < len(tx.outputs) else None),
    )


class CanonicalHostTests(unittest.TestCase):
    def test_all_sighash_modes_match_independent_reference(self):
        comparisons = 0
        for input_count, output_count in ((1, 1), (2, 3), (3, 2)):
            tx, spent = fixture(input_count, output_count)
            for index in range(input_count):
                for annex in (None, b"\x50" + bytes(range(255))):
                    context = HostContext(tx.serialize(), spent, index, annex)
                    other = reference(context)
                    for site in (0xFFFFFFFF, 0, 31):
                        for flag in (0, 1, 2, 3, 0x81, 0x82, 0x83):
                            with self.subTest(inputs=input_count, index=index,
                                              flag=flag, site=site, annex=annex is not None):
                                if index >= output_count and flag & 3 == 3:
                                    with self.assertRaises(ValueError):
                                        context.digest(PROGRAM, site, flag)
                                    with self.assertRaises(ValueError):
                                        other.digest(PROGRAM, site, flag)
                                else:
                                    self.assertEqual(context.preimage(PROGRAM, site, flag),
                                                     other.preimage(PROGRAM, site, flag))
                                    self.assertEqual(context.digest(PROGRAM, site, flag),
                                                     other.digest(PROGRAM, site, flag))
                                comparisons += 1
        self.assertEqual(comparisons, 252)

    def test_compact_size_threshold_roundtrips(self):
        tx, _ = fixture()
        for length in (0, 1, 252, 253, 65535, 65536):
            with self.subTest(length=length):
                changed = replace(tx, outputs=(TxOut(1, bytes(length)),))
                self.assertEqual(parse(changed.serialize()), changed)

    def test_every_truncated_prefix_and_trailing_bytes_rejected(self):
        tx, _ = fixture()
        raw = tx.serialize()
        for length in range(len(raw)):
            with self.subTest(length=length):
                with self.assertRaises(ValueError):
                    parse(raw[:length])
        with self.assertRaisesRegex(ValueError, "trailing"):
            parse(raw + b"\x00")

    def test_nonminimal_counts_and_lengths_rejected(self):
        tx, _ = fixture()
        raw = tx.serialize()
        # The one-input fixture has empty scriptSig and a 34-byte output script.
        sites = ((4, b"\xfd\x01\x00"), (41, b"\xfd\x00\x00"),
                 (46, b"\xfd\x01\x00"), (55, b"\xfd\x22\x00"))
        for offset, replacement in sites:
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "nonminimal"):
                    parse(raw[:offset] + replacement + raw[offset + 1:])
        with self.assertRaises(ValueError):
            parse(raw[:4] + b"\x00\x01" + raw[4:])  # SegWit frame, outside this API.

    def test_oversized_and_advertised_huge_vectors_rejected(self):
        with self.assertRaises(ValueError):
            parse(bytes(MAX_TX_BYTES + 1))
        with self.assertRaises(ValueError):
            parse(b"\x02\x00\x00\x00\xff" + b"\xff" * 8)

    def test_duplicate_outpoints_and_money_ranges_rejected(self):
        tx, spent = fixture()
        with self.assertRaises(ValueError):
            replace(tx, inputs=tx.inputs * 2)
        with self.assertRaises(ValueError):
            TxOut(-1, b"")
        with self.assertRaises(ValueError):
            TxOut(MAX_MONEY + 1, b"")
        with self.assertRaises(ValueError):
            replace(tx, outputs=(TxOut(MAX_MONEY, b""), TxOut(1, b"")))
        with self.assertRaises(ValueError):
            HostContext(tx.serialize(), (TxOut(0, SPENT_SCRIPT),))
        two, _ = fixture(2, 1)
        with self.assertRaises(ValueError):
            HostContext(two.serialize(), (TxOut(MAX_MONEY, SPENT_SCRIPT),
                                          TxOut(1, SPENT_SCRIPT)))
        with self.assertRaises(ValueError):
            HostContext(tx.serialize(), spent * 2)

    def test_input_index_and_p2mr_context_enforced(self):
        tx, spent = fixture()
        for index in (-1, 1, True):
            with self.subTest(index=index), self.assertRaises(ValueError):
                HostContext(tx.serialize(), spent, index)
        with self.assertRaises(ValueError):
            HostContext(tx.serialize(), (TxOut(100000, b"\x51\x20" + ROOT),))
        with self.assertRaises(ValueError):
            changed = replace(tx, inputs=(replace(tx.inputs[0], script_sig=b"\x00"),))
            HostContext(changed.serialize(), spent)

    def test_authentication_at_path_depth_boundaries(self):
        tx, _ = fixture()
        for depth in (0, 1, 128):
            siblings = tuple(sha256(i.to_bytes(4, "little")).digest() for i in range(depth))
            root = ROOT
            for sibling in siblings:
                root = tapbranch(root, sibling)
            context = HostContext(tx.serialize(), (TxOut(100000, b"\x52\x20" + root),))
            control = b"\xe9" + b"".join(siblings)
            with self.subTest(depth=depth):
                self.assertEqual(context.authenticate_leaf(PROGRAM, control), ROOT)
                self.assertEqual(reference(context).authenticate_leaf(PROGRAM, control), ROOT)
                with self.assertRaises(ValueError):
                    context.authenticate_leaf(PROGRAM + b"\x00", control)
                with self.assertRaises(ValueError):
                    context.authenticate_leaf(PROGRAM, b"\xe8" + control[1:])
        context = HostContext(tx.serialize(), (TxOut(100000, SPENT_SCRIPT),))
        for malformed in (b"", b"\xe9\x00", b"\xe9" + bytes(32 * 129)):
            with self.assertRaises(ValueError):
                context.authenticate_leaf(PROGRAM, malformed)

    def test_annex_cannot_be_overridden(self):
        tx, spent = fixture()
        with self.assertRaises(ValueError):
            HostContext(tx.serialize(), spent, annex=b"\x51")
        no_annex = HostContext(tx.serialize(), spent)
        with self.assertRaises(ValueError):
            no_annex.sigmsg(annex_digest=bytes(32))
        context = HostContext(tx.serialize(), spent, annex=b"\x50\x01")
        with self.assertRaises(ValueError):
            context.sigmsg(annex_digest=bytes(32))

    def test_sighash_field_scope_controls(self):
        tx, spent = fixture(2, 2)
        initial = HostContext(tx.serialize(), spent)
        output_changed = replace(tx, outputs=(tx.outputs[0], replace(tx.outputs[1], amount=9002)))
        changed = HostContext(output_changed.serialize(), spent)
        for flag in (0, 1, 0x81):
            self.assertNotEqual(initial.digest(PROGRAM, 0, flag), changed.digest(PROGRAM, 0, flag))
        for flag in (2, 3, 0x82, 0x83):
            self.assertEqual(initial.digest(PROGRAM, 0, flag), changed.digest(PROGRAM, 0, flag))
        input_changed = replace(tx, inputs=(tx.inputs[0], replace(tx.inputs[1], sequence=0)))
        changed = HostContext(input_changed.serialize(), spent)
        for flag in (0, 1, 2, 3):
            self.assertNotEqual(initial.digest(PROGRAM, 0, flag), changed.digest(PROGRAM, 0, flag))
        for flag in (0x81, 0x82, 0x83):
            self.assertEqual(initial.digest(PROGRAM, 0, flag), changed.digest(PROGRAM, 0, flag))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.upstream.resolve() / "demo"))
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(CanonicalHostTests))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
