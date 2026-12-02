"""Stock Core node qualification. Owns a fresh, peerless regtest datadir."""
import argparse
import hashlib
import json
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def qualify(daemon, cli):
    with tempfile.TemporaryDirectory(prefix="jb-pqb01-") as tmp:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        flags = ["-regtest", f"-datadir={tmp}", f"-rpcport={port}"]
        proc = subprocess.Popen([str(daemon), *flags, "-listen=0", "-connect=0", "-dnsseed=0",
                                 "-acceptnonstdtxn=0", "-disablewallet", "-par=1", "-dbcache=32",
                                 "-rpcthreads=1", "-nosettings"], stdout=subprocess.DEVNULL)

        def rpc(method, *args):
            inputs = "\n".join(a if isinstance(a, str) else json.dumps(a) for a in args)
            out = subprocess.run([str(cli), *flags, "-rpcwait", "-rpcwaittimeout=15",
                                  "-stdin", method], input=inputs, text=True, encoding="utf-8",
                                 capture_output=True, timeout=30)
            if out.returncode:
                raise RuntimeError(out.stderr)
            try:
                return json.loads(out.stdout)
            except ValueError:
                return out.stdout.strip()

        try:
            deadline = time.monotonic() + 15
            while not (Path(tmp) / "regtest" / ".cookie").exists():
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("regtest startup failed")
                time.sleep(0.1)
            assert rpc("getblockchaininfo")["chain"] == "regtest"
            payout = b"\x00\x20" + hashlib.sha256(b"\x51").digest()
            descriptor = rpc("getdescriptorinfo", f"raw({payout.hex()})")["descriptor"]
            blocks = rpc("generatetodescriptor", 101, descriptor)
            coinbase = rpc("getblock", blocks[0], 2)["tx"][0]
            seed = b"JB-PQB01 public preimage"
            redeem = b"\xa8\x20" + hashlib.sha256(seed).digest() + b"\x88\x51"
            sh = hashlib.new("ripemd160", hashlib.sha256(redeem).digest()).digest()
            historic = rpc("decoderawtransaction", (HERE / "fixtures/v1-lock.hex").read_text().strip())
            script = bytes.fromhex(historic["vout"][0]["scriptPubKey"]["hex"])

            def push(data):
                return bytes([len(data)]) + data

            def tx(prev, index, unlock, outputs, witness=b""):
                ins = bytes.fromhex(prev)[::-1] + struct.pack("<I", index) + push(unlock) + b"\xff"*4
                outs = bytearray([len(outputs)])
                for amount, spk in outputs:
                    size = push(spk) if len(spk) < 253 else b"\xfd" + struct.pack("<H", len(spk)) + spk
                    outs.extend(struct.pack("<Q", amount) + size)
                marker = b"\x00\x01" if witness else b""
                return (b"\x02\x00\x00\x00" + marker + b"\x01" + ins + outs + witness + bytes(4)).hex()

            input_sats = round(coinbase["vout"][0]["value"] * 100_000_000)
            raw = tx(coinbase["txid"], 0, b"", [(17730, script), (input_sats-17730-30000, b"\xa9\x14"+sh+b"\x87")],
                     witness=b"\x01\x01\x51")
            policy = rpc("testmempoolaccept", [raw])[0]
            assert not policy["allowed"] and policy["reject-reason"] == "scriptpubkey", policy
            block = rpc("generateblock", descriptor, [raw])["hash"]
            funding = rpc("decoderawtransaction", raw)["txid"]
            assert funding in rpc("getblock", block)["tx"]
            def spend(unlock):
                return tx(funding, 1, unlock, [(input_sats-17730-40000, payout)])
            minimal = push(seed) + push(redeem)
            control = rpc("testmempoolaccept", [spend(minimal)])[0]
            assert control["allowed"], control
            padded = spend(b"\x00"+minimal)
            refused = rpc("testmempoolaccept", [padded])[0]
            assert not refused["allowed"] and "stack" in str(refused).lower(), refused
            included = rpc("generateblock", descriptor, [padded])["hash"]
            assert rpc("decoderawtransaction", padded)["txid"] in rpc("getblock", included)["tx"]
            return dict(engine=rpc("getnetworkinfo")["subversion"], chain="regtest",
                        daemon_sha256=hashlib.sha256(Path(daemon).read_bytes()).hexdigest(),
                        actual_locking_script_bytes=len(script), lock_policy=policy["reject-reason"],
                        lock_confirmed=block, synthetic_positive_control=control["allowed"],
                        synthetic_spend_policy=refused["reject-reason"],
                        synthetic_spend_details=refused.get("reject-details"), synthetic_spend_confirmed=included)
        finally:
            if proc.poll() is None:
                try:
                    rpc("stop")
                finally:
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("daemon", type=Path)
    ap.add_argument("cli", type=Path)
    print(json.dumps(qualify(**vars(ap.parse_args())), indent=2))
