#!/usr/bin/env python3
"""Capture public block evidence from the existing isolated hybrid fixture.

This observer adds only read RPCs and writes public synthetic-regtest block
bytes plus separately identified fixture pins/chain observations. It does
not export setup secrets, wallet data, or unreleased witness material.
The local node and expected fixture plan are the trust roots of this test.
"""
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "jb-pqvm-04"))
from hybrid_option_b_dispute import run_hybrid_dispute_suite
from core_node import CoreNode

NAMES = ("safe_holding", "terminal_holding", "terminal_spent", "reorg_to_reserve")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def write_fields(path, fields):
    with path.open("x", encoding="ascii", newline="\n") as f:
        for key, val in fields.items():
            value = str(val)
            if "\n" in value or "\t" in value or "\r" in value:
                raise ValueError("noncanonical field")
            f.write(f"{key}\t{value}\n")


def sats(v):
    x = Decimal(str(v)) * 100_000_000
    if x != x.to_integral_value():
        raise ValueError("nonintegral satoshis")
    return int(x)


class Observer:
    def __init__(self, dest):
        self.dest = Path(dest)
        self.dest.mkdir(parents=True, exist_ok=False)
        self.pins = None
        self.terminal_block = None
        self.captures = []
        self.blocks = {}

    @staticmethod
    def require_isolated(node):
        info = node.call("getblockchaininfo")
        if info["chain"] != "regtest":
            raise RuntimeError("private regtest required")
        if node.call("getnetworkinfo")["connections"] != 0:
            raise RuntimeError("isolated node required")

    def register(self, node, safe_txid, safe_vout, safe_block, safe_sats, safe_spk,
                 terminal_txid, terminal_vout, terminal_sats, terminal_spk, reserve_sats,
                 reserve_info=None, dispute_info=None):
        self.require_isolated(node)
        if self.pins is not None:
            raise RuntimeError("pins already registered")
        self.safe_block = safe_block
        self.reserve_block = None
        recovery_debit = reserve_sats - safe_sats
        self.pins = {
            "schema": "jb-pqvm04-native-capture-v1",
            "profile": "reduced_cpu_fixture",
            "genesis": node.call("getblockhash", 0),
            "reserve_sats": reserve_sats,
            "safe_txid": safe_txid, "safe_vout": safe_vout,
            "safe_sats": safe_sats, "safe_script_sha256": sha(safe_spk),
            "terminal_txid": terminal_txid, "terminal_vout": terminal_vout,
            "terminal_sats": terminal_sats, "terminal_script_sha256": sha(terminal_spk),
            "recovery_debit": recovery_debit,
            "sweep_fee": safe_sats - terminal_sats,
        }
        if reserve_info is not None:
            r_txid, r_vout, r_block, r_spk = reserve_info
            self.reserve_block = r_block
            self.anchor(node, r_block)
            self.pins.update({
                "reserve_txid": r_txid,
                "reserve_vout": r_vout,
                "reserve_script_sha256": sha(r_spk),
                "reserve_block": r_block,
            })
        if dispute_info is not None:
            a_txid, a_vout, a_sats, a_spk, anc_sats, anc_spk = dispute_info
            assert_fee = reserve_sats - a_sats
            disprove_fee = a_sats - safe_sats - anc_sats
            if assert_fee < 0 or disprove_fee < 0 or assert_fee + disprove_fee + anc_sats != recovery_debit:
                raise RuntimeError("nonconserving dispute fee/anchor breakdown")
            self.pins.update({
                "assert_txid": a_txid,
                "assert_vout": a_vout,
                "assert_sats": a_sats,
                "assert_script_sha256": sha(a_spk),
                "assert_fee_sats": assert_fee,
                "anchor_vout": 1,
                "anchor_sats": anc_sats,
                "anchor_script_sha256": sha(anc_spk),
                "disprove_fee_sats": disprove_fee,
            })
        write_fields(self.dest / "pins.tsv", self.pins)

    def set_terminal_block(self, block):
        if self.terminal_block is not None:
            raise RuntimeError("terminal block already set")
        self.terminal_block = block

    def anchor(self, node, block):
        header = node.call("getblockheader", block)
        if header["confirmations"] <= 0 or node.call("getblockhash", header["height"]) != block:
            raise RuntimeError("creation block not on current chain")
        if block not in self.blocks:
            raw = bytes.fromhex(node.call("getblock", block, 0))
            file = self.dest / (block + ".block")
            with file.open("xb") as f:
                f.write(raw)
            self.blocks[block] = {"sha256": sha(raw), "bytes": len(raw)}
        return header["height"]

    def output(self, node, prefix, block, tip_height):
        p = self.pins
        utxo = node.call("gettxout", p[prefix+"_txid"], p[prefix+"_vout"], False)
        if utxo is None:
            return {}
        height = self.anchor(node, block)
        if utxo["confirmations"] != tip_height-height+1:
            raise RuntimeError("inconsistent confirmation count")
        amount = sats(utxo["value"])
        spk_hash = sha(bytes.fromhex(utxo["scriptPubKey"]["hex"]))
        if amount != p[prefix+"_sats"] or spk_hash != p[prefix+"_script_sha256"]:
            raise RuntimeError("UTXO differs from fixture plan")
        return {prefix+"_hash": block, prefix+"_height": height,
                prefix+"_sats": amount, prefix+"_script_sha256": spk_hash}

    def capture(self, node, name):
        self.require_isolated(node)
        if name != NAMES[len(self.captures)]:
            raise RuntimeError("unexpected observation order")
        tip = node.call("getbestblockhash")
        h = node.call("getblockheader", tip)["height"]
        safe = self.output(node, "safe", self.safe_block, h)
        terminal = self.output(node, "terminal", self.terminal_block, h)
        if (bool(safe), bool(terminal)) != {
            "safe_holding": (True, False),
            "terminal_holding": (False, True),
            "terminal_spent": (False, False),
            "reorg_to_reserve": (False, False),
        }[name]:
            raise RuntimeError("unexpected custody state")
        fields = {"name": name, "tip_hash": tip, "tip_height": h,
                  "safe_present": int(bool(safe)), "terminal_present": int(bool(terminal))}
        fields.update(safe)
        fields.update(terminal)
        if terminal:
            fields.update(spent_safe_hash=self.safe_block,
                          spent_safe_height=self.anchor(node, self.safe_block))
        if name == "reorg_to_reserve" and self.reserve_block is not None:
            res = self.output(node, "reserve", self.reserve_block, h)
            if not res:
                raise RuntimeError("original reserve UTXO not restored on reorg_to_reserve")
            fields["reserve_present"] = 1
            fields.update(res)
        if node.call("getbestblockhash") != tip:
            raise RuntimeError("chain tip changed during observation")
        write_fields(self.dest / (name+".tsv"), fields)
        self.captures.append(name)

    def finish(self, result):
        if tuple(self.captures) != NAMES or not all(result["checks"].values()):
            raise RuntimeError("incomplete source fixture")
        report = {
            "schema": "jb-pqvm04-native-capture-v1",
            "scope": "isolated stock Core synthetic test coins, read-only observation",
            "profile": "reduced_cpu_fixture",
            "captures": self.captures,
            "source_checks": len(result["checks"]),
            "source_passed": sum(result["checks"].values()),
            "blocks": self.blocks,
            "production_ready": False,
        }
        (self.dest/"receipt.json").write_text(json.dumps(report,indent=2)+"\n")
        files = sorted(p for p in self.dest.iterdir() if p.is_file())
        (self.dest/"SHA256SUMS").write_text("".join(f"{sha(p.read_bytes())}  {p.name}\n" for p in files))
        print(json.dumps(report))


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: capture_hybrid.py UPSTREAM_APP NEW_OUTPUT_DIRECTORY")
    observer = Observer(sys.argv[2])
    node = CoreNode(port=18883, acceptnonstdtxn=0, extra=("-connect=0", "-networkactive=0"))
    try:
        observer.require_isolated(node)
        if not node.verify_standardness_enforced()["nonstd_probe_rejected"]:
            raise RuntimeError("standardness probe did not reject")
        result = run_hybrid_dispute_suite(Path(sys.argv[1]).resolve(), node, observer=observer)
        observer.finish(result)
    finally:
        node.stop()


if __name__ == "__main__":
    main()
