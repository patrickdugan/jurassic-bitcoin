#!/usr/bin/env python3
"""Pinned upstream executable-spec benchmark. Synthetic fixtures only; never use these keys."""
import argparse
import hashlib
import json
import platform
import subprocess
import sys
import time
from pathlib import Path

PIN = "f6ec72bce4835a4b881a759c464c34c1aeb6d7a8"
CTX = b"PQ-MIGRATE-02 synthetic contract v1"

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def timed(fn, *args):
    start = time.perf_counter_ns()
    result = fn(*args)
    return result, (time.perf_counter_ns() - start) / 1e6

def digest(outcome, fee):
    payouts = {"a": [80000, 20000], "b": [20000, 80000], "timeout": [50000, 50000]}
    body = {"contract": "synthetic-contract-02", "outpoint": "fixture:0", "outcome": outcome,
            "maturity": 120 if outcome == "timeout" else 100, "fee": fee,
            "payouts": [v - fee // 2 for v in payouts[outcome]]}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).digest()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--keys", type=int, default=1, choices=range(1, 5))
    args = ap.parse_args()
    root = args.upstream.resolve()
    git = lambda *cmd: subprocess.check_output(["git", "-C", str(root), *cmd], text=True).strip()
    require(git("rev-parse", "HEAD") == PIN, "upstream commit mismatch")
    require(not git("status", "--porcelain", "--untracked-files=all"), "upstream worktree dirty")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(root))
    from impl import shrincs as s
    require(Path(s.__file__).resolve() == root / "impl/shrincs.py", "wrong imported implementation")
    rows, keygens = [], []
    for i in range(args.keys):
        # Two usable leaves, then fallback. Fixed public test seed, no production secrets.
        seed = hashlib.shake_256(b"PQ-MIGRATE-02 public test key" + i.to_bytes(4, "big")).digest(48)
        pair, ms = timed(s.shrincs_keygen, seed, bytes([s.FXMSS_SHAPE_BALANCED, 1]))
        require(not isinstance(pair, s.Err), "keygen")
        sk, pk = pair
        require(len(pk) == 48 and s.shrincs_pubkey_from_seckey(sk) == pk, "key format")
        keygens.append(ms)
        cases = [(0, "a", 1000), (1, "b", 1000), (2, "timeout", 1000), (None, "a", 2000)]
        for ctr, outcome, fee in cases:
            msg = digest(outcome, fee)
            sig, sign_ms = timed(s.shrincs_sign, msg, CTX, sk, ctr, None)
            require(not isinstance(sig, s.Err), "sign")
            expected = 548 if ctr in (0, 1) else s.SHRINCS_SL_SIGNATURE_SIZE
            require(len(sig) == expected, f"unexpected length: {len(sig)}")
            valid, verify_ms = timed(s.shrincs_verify, msg, sig, CTX, pk)
            require(valid, "valid signature rejected")
            other = digest("b" if outcome == "a" else "a", fee)
            fee_change = digest(outcome, fee + 2)
            altered = sig[:-1] + bytes([sig[-1] ^ 1])
            pk_altered = pk[:-1] + bytes([pk[-1] ^ 1])
            mutations = [
                (other, sig, CTX, pk), (fee_change, sig, CTX, pk),
                (msg, altered, CTX, pk), (msg, sig[:-1], CTX, pk),
                (msg, sig, CTX + b"!", pk), (msg, sig, CTX, pk_altered)
            ]
            for m, z, c, k in mutations:
                require(not s.shrincs_verify(m, z, c, k), "mutation accepted")
            rows.append({"key": i, "counter": ctr, "outcome": outcome, "fee_sats": fee,
                         "bytes": len(sig), "sign_ms": sign_ms, "verify_ms": verify_ms,
                         "mutation_rejections": len(mutations)})
        # Exact replay is byte reuse; no stateful re-signing after counter consumption.
    result = {"status": "PASS", "upstream": PIN, "python": sys.version,
              "platform": platform.platform(), "cpu": platform.processor(),
              "keygen_ms": keygens, "samples": rows,
              "scope": "unoptimized Python executable specification; synthetic digest, not Bitcoin sighash; no state manager or Core"}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
