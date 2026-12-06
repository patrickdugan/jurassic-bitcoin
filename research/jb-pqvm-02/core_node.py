#!/usr/bin/env python3
"""Bitcoin Core 31.1 isolated regtest harness with explicit -acceptnonstdtxn=0.

Synthetic regtest only. Never connects to mainnet/testnet or handles real funds.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def find_bitcoind() -> str:
    env_bin = os.environ.get("BITCOIN_BIN")
    if env_bin:
        for name in ("bitcoind", "bitcoind.exe"):
            cand = Path(env_bin) / name
            if cand.exists():
                return str(cand)
    for name in ("bitcoind", "bitcoind.exe"):
        found = shutil.which(name)
        if found:
            return found
    raise SystemExit("bitcoind not found: set BITCOIN_BIN or add bitcoind to PATH")


def merkle_branch(hashes_le: list[bytes], index: int) -> list[bytes]:
    """Compute Bitcoin Merkle branch (internal byte order) for leaf at `index`."""
    assert 0 <= index < len(hashes_le)
    level = list(hashes_le)
    idx = index
    branch: list[bytes] = []
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        sibling = idx ^ 1
        branch.append(level[sibling])
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        idx //= 2
    return branch


def verify_merkle_branch(leaf_le: bytes, branch: list[bytes], index: int) -> bytes:
    """Recompute Merkle root (internal byte order) from leaf, branch, and index."""
    cur = leaf_le
    idx = index
    for sib in branch:
        if idx & 1:
            cur = sha256d(sib + cur)
        else:
            cur = sha256d(cur + sib)
        idx >>= 1
    return cur


class CoreNode:
    """Throwaway Bitcoin Core regtest node with explicit policy flags."""

    def __init__(self, port: int = 18871, acceptnonstdtxn: int = 0, extra: tuple[str, ...] = ()):
        self.dir = tempfile.mkdtemp(prefix="jb-pqvm02-regtest-")
        self.port = port
        self.acceptnonstdtxn = acceptnonstdtxn
        self.bitcoind_path = find_bitcoind()
        self.flags = [
            "-regtest",
            f"-datadir={self.dir}",
            f"-rpcport={port}",
            "-listen=0",
            "-server=1",
            "-fallbackfee=0.0002",
            "-printtoconsole=0",
            f"-acceptnonstdtxn={acceptnonstdtxn}",
            *extra,
        ]
        self.proc = subprocess.Popen(
            [self.bitcoind_path, *self.flags],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cookie = Path(self.dir) / "regtest" / ".cookie"
        self.wallet: str | None = None
        for _ in range(240):
            if cookie.exists():
                try:
                    self.auth = base64.b64encode(cookie.read_bytes()).decode()
                    self.call("getblockcount")
                    break
                except Exception:
                    pass
            time.sleep(0.25)
        else:
            self.stop()
            raise SystemExit("bitcoind did not start")

        info = self.call("getblockchaininfo")
        if info["chain"] != "regtest":
            self.stop()
            raise RuntimeError(f"Refusing non-regtest chain: {info['chain']}")

        self.call("createwallet", "w")
        self.wallet = "w"
        self.addr = self.call("getnewaddress", "miner", "bech32")
        self.call("generatetoaddress", 110, self.addr)

    def call(self, method: str, *params):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=600)
        path = f"/wallet/{self.wallet}" if self.wallet else "/"
        payload = json.dumps({"method": method, "params": list(params), "id": 1})
        headers = {"Authorization": "Basic " + self.auth, "Content-Type": "application/json"}
        conn.request("POST", path, payload, headers)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        parsed = json.loads(body)
        if parsed.get("error"):
            raise RuntimeError(f"{method}: {parsed['error']['message']}")
        return parsed["result"]

    def metadata(self) -> dict:
        net = self.call("getnetworkinfo")
        mem = self.call("getmempoolinfo")
        bc = self.call("getblockchaininfo")
        return {
            "chain": bc["chain"],
            "subversion": net["subversion"],
            "version": net["version"],
            "protocolversion": net["protocolversion"],
            "acceptnonstdtxn": self.acceptnonstdtxn,
            "mempoolminfee": mem["mempoolminfee"],
            "minrelaytxfee": mem["minrelaytxfee"],
            "blocks": bc["blocks"],
            "genesis": self.call("getblockhash", 0),
        }

    def new_spk(self, label: str = "", addr_type: str = "bech32") -> tuple[str, bytes]:
        addr = self.call("getnewaddress", label, addr_type)
        spk = bytes.fromhex(self.call("getaddressinfo", addr)["scriptPubKey"])
        return addr, spk

    def spk(self, addr: str) -> bytes:
        return bytes.fromhex(self.call("getaddressinfo", addr)["scriptPubKey"])

    def fund_p2wsh(self, script: bytes, amount_sats: int, p2wsh_address_fn, parse_tx_fn) -> tuple[str, int, bytes, bytes, str]:
        spk = b"\x00\x20" + sha256(script)
        addr = p2wsh_address_fn("regtest", script)
        txid = self.call("sendtoaddress", addr, amount_sats / 1e8)
        block = self.call("generatetoaddress", 1, self.addr)[0]
        raw_hex = self.call("getrawtransaction", txid, False, block)
        raw_bytes = bytes.fromhex(raw_hex)
        tx = parse_tx_fn(raw_bytes)
        matches = [j for j, o in enumerate(tx.outputs) if o == (amount_sats, spk)]
        if len(matches) != 1:
            raise RuntimeError(f"Expected 1 matching P2WSH output, got {len(matches)}")
        return txid, matches[0], spk, raw_bytes, block

    def fund_raw_spk(self, spk: bytes, amount_sats: int, parse_tx_fn) -> tuple[str, int, bytes, str]:
        """Fund an arbitrary scriptPubKey (e.g., P2TR or custom witness program) via wallet + mine."""
        utxos = [u for u in self.call("listunspent") if u["spendable"] and int(round(u["amount"] * 1e8)) > amount_sats + 5000]
        if not utxos:
            self.call("generatetoaddress", 1, self.addr)
            utxos = [u for u in self.call("listunspent") if u["spendable"] and int(round(u["amount"] * 1e8)) > amount_sats + 5000]
        u = utxos[0]
        in_sats = int(round(u["amount"] * 1e8))
        fee = 2000
        change = in_sats - amount_sats - fee
        _, change_spk = self.new_spk("change", "bech32")
        # Build raw unsigned tx
        raw = bytearray(struct.pack("<i", 2))
        raw += b"\x01" + bytes.fromhex(u["txid"])[::-1] + struct.pack("<I", u["vout"]) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
        raw += b"\x02"
        raw += struct.pack("<q", amount_sats) + bytes([len(spk)]) + spk
        raw += struct.pack("<q", change) + bytes([len(change_spk)]) + change_spk
        raw += struct.pack("<I", 0)
        signed = self.call("signrawtransactionwithwallet", raw.hex())
        assert signed["complete"], "wallet failed to sign funding tx"
        block = self.call("generateblock", self.addr, [signed["hex"]])["hash"]
        tx = parse_tx_fn(bytes.fromhex(signed["hex"]))
        return tx.txid(), 0, bytes.fromhex(signed["hex"]), block

    def relay(self, tx_or_hex) -> dict:
        h = tx_or_hex if isinstance(tx_or_hex, str) else tx_or_hex.serialize().hex()
        return self.call("testmempoolaccept", [h])[0]

    def relay_package(self, txs_or_hexes: list) -> dict:
        hexes = [t if isinstance(t, str) else t.serialize().hex() for t in txs_or_hexes]
        return self.call("testmempoolaccept", hexes)

    def submit_package(self, txs_or_hexes: list) -> dict:
        hexes = [t if isinstance(t, str) else t.serialize().hex() for t in txs_or_hexes]
        return self.call("submitpackage", hexes)

    def mine(self, tx_or_hex) -> str | None:
        h = tx_or_hex if isinstance(tx_or_hex, str) else tx_or_hex.serialize().hex()
        tip = self.call("getbestblockhash")
        try:
            res = self.call("generateblock", self.addr, [h])
            return res["hash"]
        except RuntimeError:
            assert self.call("getbestblockhash") == tip
            return None

    def mine_many(self, txs_or_hexes: list) -> str | None:
        hexes = [t if isinstance(t, str) else t.serialize().hex() for t in txs_or_hexes]
        tip = self.call("getbestblockhash")
        try:
            res = self.call("generateblock", self.addr, hexes)
            return res["hash"]
        except RuntimeError:
            assert self.call("getbestblockhash") == tip
            return None

    def mine_empty(self, n: int = 1) -> list[str]:
        return [self.call("generateblock", self.addr, [])["hash"] for _ in range(n)]

    def invalidate(self, blockhash: str) -> None:
        self.call("invalidateblock", blockhash)

    def verify_standardness_enforced(self) -> dict:
        """Prove -acceptnonstdtxn=0 is active by testing a bare non-standard output tx."""
        utxos = [u for u in self.call("listunspent") if u["spendable"] and int(round(u["amount"] * 1e8)) > 50_000]
        u = utxos[0]
        in_sats = int(round(u["amount"] * 1e8))
        # Bare OP_1 OP_1 OP_ADD OP_2 OP_EQUAL (non-standard bare scriptPubKey)
        bare_spk = bytes([0x51, 0x51, 0x93, 0x52, 0x87])
        _, change_spk = self.new_spk("stdprobe", "bech32")
        raw = bytearray(struct.pack("<i", 2))
        raw += b"\x01" + bytes.fromhex(u["txid"])[::-1] + struct.pack("<I", u["vout"]) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
        raw += b"\x02"
        raw += struct.pack("<q", 10_000) + bytes([len(bare_spk)]) + bare_spk
        raw += struct.pack("<q", in_sats - 12_000) + bytes([len(change_spk)]) + change_spk
        raw += struct.pack("<I", 0)
        signed = self.call("signrawtransactionwithwallet", raw.hex())
        assert signed["complete"]
        r = self.relay(signed["hex"])
        return {
            "nonstd_probe_rejected": (not r["allowed"]) and ("scriptpubkey" in r.get("reject-reason", "")),
            "relay_result": r,
        }

    def get_block_proof_bundle(self, txid: str, blockhash: str, parse_tx_fn) -> dict:
        """Extract raw block header, coinbase, payment tx, txid & wtxid Merkle proofs for BIP141 verification."""
        header_hex = self.call("getblockheader", blockhash, False)
        block_obj = self.call("getblock", blockhash, 2)
        txs = block_obj["tx"]
        txids_le = [bytes.fromhex(t["txid"])[::-1] for t in txs]
        wtxids_le = [bytes(32)] + [bytes.fromhex(t["hash"])[::-1] for t in txs[1:]]
        idx = next(i for i, t in enumerate(txs) if t["txid"] == txid)
        cb_raw = bytes.fromhex(txs[0]["hex"])
        pay_raw = bytes.fromhex(txs[idx]["hex"])
        cb_parsed = parse_tx_fn(cb_raw)
        witness_reserved = cb_parsed.inputs[0].witness[0] if cb_parsed.inputs[0].witness else b""
        return {
            "blockhash": blockhash,
            "header_hex": header_hex,
            "tx_index": idx,
            "tx_count": len(txs),
            "coinbase_hex": cb_raw.hex(),
            "payment_tx_hex": pay_raw.hex(),
            "txid_merkle_branch": [b.hex() for b in merkle_branch(txids_le, idx)],
            "coinbase_merkle_branch": [b.hex() for b in merkle_branch(txids_le, 0)],
            "wtxid_merkle_branch": [b.hex() for b in merkle_branch(wtxids_le, idx)],
            "witness_reserved_hex": witness_reserved.hex(),
        }

    def stop(self) -> None:
        try:
            self.call("stop")
        except Exception:
            pass
        try:
            self.proc.wait(timeout=30)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        shutil.rmtree(self.dir, ignore_errors=True)
