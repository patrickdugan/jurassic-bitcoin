#!/usr/bin/env python3
"""Exercise pinned SHRINCS on public synthetic fixtures, outside Bitcoin consensus."""
import argparse
import hashlib
import json
import platform
import subprocess
import sys
import time
from pathlib import Path

PIN = "4a01ad55578d83931ffa4b29f6a8931691725a12"
CTX = b"UTXO-HBS-01 synthetic intents v1"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def timed(function, *args):
    start = time.perf_counter_ns()
    result = function(*args)
    return result, (time.perf_counter_ns() - start) / 1e6


def message(key_id, counter):
    intent = {"network": "synthetic-only", "outpoint": f"public-fixture-{key_id}:0",
              "input_sats": 100000, "version": 2, "sequence": 0xfffffffd,
              "locktime": 0, "attempt": counter,
              "outputs": [[10000, "payee-commitment"], [89000, "fresh-successor-commitment"]]}
    return hashlib.sha256(json.dumps(intent, sort_keys=True, separators=(",", ":")).encode()).digest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    root = args.upstream.resolve()
    git = lambda *cmd: subprocess.check_output(["git", "-C", str(root), *cmd], text=True).strip()
    require(git("rev-parse", "HEAD") == PIN, "upstream pin mismatch")
    require(not git("status", "--porcelain", "--untracked-files=all"), "upstream must be clean")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(root))
    from impl import shrincs as s
    require(Path(s.__file__).resolve() == root / "impl/shrincs.py", "wrong module")
    rows, keys = [], []
    cases = [("balanced", d, [0, (1 << d) - 1]) for d in [1, 2, 4, 6, 8]]
    cases += [("unbalanced", 16, [0, 1, 7, 15, 16])]
    for key_id, (shape, depth, counters) in enumerate(cases):
        seed = hashlib.shake_256(b"UTXO-HBS-01 PUBLIC TEST SEED " + bytes([key_id])).digest(48)
        flag = s.FXMSS_SHAPE_BALANCED if shape == "balanced" else s.FXMSS_SHAPE_UNBALANCED
        structure = bytes([flag, depth])
        pair, ms = timed(s.shrincs_keygen, seed, structure)
        require(not isinstance(pair, s.Err), "keygen failed")
        sk, pk = pair
        require(len(pk) == 48 and s.shrincs_pubkey_from_seckey(sk) == pk, "key format mismatch")
        keys.append({"shape": shape, "depth": depth, "keygen_ms": ms})
        print(f"keygen {shape} depth={depth}: {ms:.1f} ms", flush=True)
        allocated = set()
        if key_id == 0:
            counters += [1 << depth, None]
        for counter in counters:
            position = s.shrincs_sf_leaf_select(structure, counter)
            if position is not None:
                require(position not in allocated, "fixture reused a one-time key")
                allocated.add(position)  # Abstract reservation only; not durable storage.
            msg = message(key_id, counter)
            sig, sign_ms = timed(s.shrincs_sign, msg, CTX, sk, counter, None)
            require(not isinstance(sig, s.Err), "sign failed")
            leaf_depth = None if position is None else s.FXMSS_HEIGHT - position[1]
            expected = 5777 if leaf_depth is None else 531 + (min(leaf_depth, 64) + 7) // 8 + 16 * leaf_depth
            require(len(sig) == expected, "unexpected signature size")
            ok, verify_ms = timed(s.shrincs_verify, msg, sig, CTX, pk)
            require(ok, "honest signature rejected")
            changed = lambda value: value[:-1] + bytes([value[-1] ^ 1])
            mutations = [
                (changed(msg), sig, CTX, pk), (msg, sig, CTX + b"!", pk),
                (msg, changed(sig), CTX, pk), (msg, sig[:-1], CTX, pk),
                (msg, sig, CTX, changed(pk)), (msg, sig + b"\0", CTX, pk),
            ]
            for m, z, c, k in mutations:
                require(not s.shrincs_verify(m, z, c, k), "mutation accepted")
            rows.append({"shape": shape, "tree_depth": depth, "counter": counter,
                         "mode": "stateless" if position is None else "stateful",
                         "leaf_depth": leaf_depth, "signature_bytes": len(sig),
                         "public_key_bytes": len(pk), "signature_sha256": hashlib.sha256(sig).hexdigest(),
                         "sign_ms": sign_ms, "verify_ms": verify_ms,
                         "valid": True, "mutation_rejections": len(mutations)})
            print(f"  counter={counter}: {len(sig)} B; sign {sign_ms:.1f} ms; verify {verify_ms:.2f} ms", flush=True)
    zero_depth = s.shrincs_keygen(bytes(48), bytes([s.FXMSS_SHAPE_BALANCED, 0]))
    require(isinstance(zero_depth, s.Err), "depth-zero keygen unexpectedly accepted")
    receipt = {"status": "PASS", "upstream_commit": PIN,
               "upstream_impl_sha256": hashlib.sha256((root / "impl/shrincs.py").read_bytes()).hexdigest(),
               "python": platform.python_version(), "platform": platform.platform(),
               "scope": "Real unoptimized SHRINCS Python reference on synthetic digests. No Bitcoin sighash, native Script execution, wallet persistence, or production timing claim.",
               "seed_policy": "Public deterministic test seeds; never fund these keys.",
               "keygens": keys, "samples": rows, "valid_signatures": len(rows),
               "mutation_rejections": sum(row["mutation_rejections"] for row in rows),
               "depth_zero_rejected": True,
               "reproduction": "All signature sizes and signature hashes deterministic; timing and platform fields vary."}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({k: receipt[k] for k in ["status", "valid_signatures", "mutation_rejections"]}))


if __name__ == "__main__":
    main()
