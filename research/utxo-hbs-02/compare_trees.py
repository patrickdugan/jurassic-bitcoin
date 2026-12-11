#!/usr/bin/env python3
"""Real reference hash-work samples plus explicitly symbolic wallet traces."""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

PIN = "4a01ad55578d83931ffa4b29f6a8931691725a12"
CTX = b"UTXO-HBS-02 tree comparison v1"
PROFILES = [("balanced4", 1, 2), ("balanced16", 1, 4), ("balanced64", 1, 6),
            ("balanced256", 1, 8), ("unbalanced16", 0, 15), ("unbalanced64", 0, 63)]


def load_reference(root):
    root = Path(root).resolve()
    git = lambda *a: subprocess.check_output(["git", "-C", str(root), *a], text=True).strip()
    if git("rev-parse", "HEAD") != PIN or git("status", "--porcelain"):
        raise ValueError("reference checkout must be clean and pinned")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(root))
    from impl import shrincs
    assert Path(shrincs.__file__).resolve() == root / "impl/shrincs.py"
    return shrincs


def measured(s, function, *args):
    original = s.sha256
    counts = {"sha256_calls": 0, "uncached_compression_blocks": 0}
    def counted(message):
        counts["sha256_calls"] += 1
        counts["uncached_compression_blocks"] += (len(message) + 72) // 64
        return original(message)
    s.sha256 = counted
    try:
        value = function(*args)
    finally:
        s.sha256 = original
    return value, counts


def sig_size(s, shape, depth, counter):
    pos = s.shrincs_sf_leaf_select(bytes([shape, depth]), counter)
    if pos is None:
        return 5777
    d = s.FXMSS_HEIGHT - pos[1]
    return 531 + (min(d, 64) + 7) // 8 + 16 * d


def tx_vbytes(n):
    # HBS01 hypothetical P2MR/CHECKSIGMUX: one input, two outputs, outer depth0.
    wire = n + 1
    cs = 1 if wire < 253 else 3 if wire <= 65535 else 5
    witness = 1 + cs + wire + 1 + 51 + 1 + 1
    return (4 * 137 + 2 + witness + 3) // 4


def traces():
    return {
        "one_intent_with_retry": [("sign", "a"), ("retry", "a"), ("confirm", "a")],
        "three_distinct_attempts": [("sign", "a"), ("sign", "b"), ("retry", "a"),
                                    ("sign", "c"), ("confirm", "c")],
        "two_crashes_six_intents": [("burn", "crash0"), ("sign", "a"), ("burn", "crash1")]
                                   + [("sign", x) for x in "bcdef"] + [("confirm", "f")],
        "twenty_distinct_attempts": [("sign", str(i)) for i in range(20)]
                                    + [("retry", "19"), ("confirm", "19")],
        "uncertain_restore": [("sign", "a"), ("uncertain", "restore"),
                              ("sign", "b"), ("retry", "b"), ("confirm", "b")],
    }


def account_trace(s, profile, events):
    name, shape, depth = profile
    capacity = (1 << depth) if shape == 1 else depth + 1
    counter, trusted, retries = 0, True, 0
    cache, reserved, signatures, confirmed = {}, [], [], []
    for action, intent in events:
        if action == "uncertain":
            trusted = False
        elif action == "burn":
            if trusted and counter < capacity:
                reserved.append(counter)
                counter += 1
        elif action in ("sign", "retry"):
            if intent in cache:
                retries += 1
                continue
            assert action == "sign", "retry needs cached bytes"
            leaf = counter if trusted and counter < capacity else None
            if leaf is not None:
                reserved.append(leaf)
                counter += 1
            cache[intent] = {"intent": intent, "counter": leaf,
                             "signature_bytes": sig_size(s, shape, depth, leaf),
                             "mode": "stateless" if leaf is None else "stateful"}
            signatures.append(cache[intent])
        elif action == "confirm":
            confirmed.append(cache[intent])
        else:
            raise AssertionError(action)
    assert len(reserved) == len(set(reserved))
    sf = sum(x["mode"] == "stateful" for x in signatures)
    return {"profile": name, "capacity": capacity, "new_signatures": len(signatures),
            "stateful_signatures": sf, "stateless_signatures": len(signatures) - sf,
            "cached_retries": retries, "stateful_reservations": len(reserved),
            "unused_burned_slots": len(reserved) - sf,
            "new_signature_payload_bytes": sum(x["signature_bytes"] for x in signatures),
            "confirmed_transaction_vbytes": sum(tx_vbytes(x["signature_bytes"]) for x in confirmed),
            "final_signature_bytes": confirmed[-1]["signature_bytes"], "trace_signatures": signatures}


def run(upstream):
    s, samples = load_reference(upstream), []
    for name, shape, depth in PROFILES:
        seed = hashlib.shake_256(b"PUBLIC HBS02 independent profile " + name.encode()).digest(48)
        pair, key_work = measured(s, s.shrincs_keygen, seed, bytes([shape, depth]))
        assert not isinstance(pair, s.Err)
        sk, pk = pair
        capacity = (1 << depth) if shape == 1 else depth + 1
        used = set()
        for counter in [x for x in (0, 1, 3, 5, 19) if x < capacity]:
            position = s.shrincs_sf_leaf_select(bytes([shape, depth]), counter)
            assert position not in used
            used.add(position)
            msg = hashlib.sha256(b"PUBLIC HBS02 shared intent " + counter.to_bytes(4, "big")).digest()
            sig, sign_work = measured(s, s.shrincs_sign, msg, CTX, sk, counter, None)
            assert not isinstance(sig, s.Err)
            ok, verify_work = measured(s, s.shrincs_verify, msg, sig, CTX, pk)
            assert ok and len(sig) == sig_size(s, shape, depth, counter)
            assert not s.shrincs_verify(msg[:-1] + bytes([msg[-1] ^ 1]), sig, CTX, pk)
            samples.append({"profile": name, "capacity": capacity, "counter": counter,
                            "signature_bytes": len(sig), "signature_sha256": hashlib.sha256(sig).hexdigest(),
                            "keygen_work": key_work, "sign_work": sign_work,
                            "verify_work": verify_work, "verified": True, "changed_intent_rejected": True})
        print("sampled", name, flush=True)
    accounting = [{"trace": label, **account_trace(s, p, events)}
                  for label, events in traces().items() for p in PROFILES]
    assert tx_vbytes(548) == 290 and tx_vbytes(596) == 302 and tx_vbytes(5777) == 1597
    return {"experiment": "UTXO-HBS-02 tree comparison", "upstream_commit": PIN,
            "crypto_samples": len(samples), "samples": samples, "trace_accounting": accounting,
            "traces": traces(), "scope": {
                "crypto": "Actual pinned reference signatures, verification and SHA256 work instrumentation.",
                "work": "Compression blocks of individual unoptimized SHA256 calls including padding; no midstate reuse; samples are not worst-case bounds.",
                "traces": "Symbolic allocation and byte accounting on declared synthetic traces; complete traces are not cryptographically executed.",
                "fees": "Only confirmed transactions contribute on-chain vbytes. Abandoned signatures contribute separate payload bytes.",
                "consensus": "Conditional native format from HBS01; no Core validation."}}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--upstream", required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    result = run(a.upstream)
    a.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print("PASS", result["crypto_samples"], "crypto samples;", len(result["trace_accounting"]), "symbolic scenarios")
