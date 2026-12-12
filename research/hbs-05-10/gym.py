"""Shared synthetic-only fixtures. Dependencies are sibling checkouts."""

import hashlib
import json
import os
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from pathlib import Path
from time import perf_counter

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REF = Path(os.environ.get("HBS_REF", ROOT / "shrincs")).resolve()
EV = Path(os.environ.get("HBS_EV", ROOT / "espresso")).resolve()
sys.path[:0] = [str(HERE.parent / "utxo-hbs-04"), str(EV / "src")]
import compact_cached as cc

cc.MAX_DEPTH = 8  # HBS03 cache already permits balanced height eight
if not __debug__:
    raise RuntimeError("run with assertions enabled")


def digest(data):
    return hashlib.sha256(data).digest()


def emit(name, obj):
    path = Path(os.environ.get("OUT", "results")) / name
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_bytes((json.dumps(obj, indent=2, sort_keys=True) + "\n").encode())


def pin(path, commit):
    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(path), *args], text=True
        ).strip()

    assert git("rev-parse", "HEAD") == commit and not git("status", "--porcelain")


@lru_cache(None)
def profile(b, d):
    return cc.load_profile(REF, b, d)


def fixture(b, d, label):
    p = profile(b, d)
    times = {}
    work = {}

    def timed(k, fn, *args, **kw):
        t = perf_counter()
        v, counts = cc.measured(p.module, fn, *args, **kw)
        times[k] = round(perf_counter() - t, 6)
        work[k] = counts["uncached_compression_blocks"]
        return v

    sk, pk = timed("keygen", cc.fixture_key, p, label)
    binding = cc.KeyBinding(p.commitment, pk)
    cache = timed("precompute", cc.build_profile_cache, p, sk, binding)
    signer = timed(
        "import",
        cc.ProfileCachedSigner,
        p,
        sk,
        binding,
        cache,
        trusted_binding_commitment=binding.commitment,
    )
    return (
        signer,
        dict(
            bits=b,
            slots=2**d,
            blocks=work,
            cache=len(cache.to_bytes()),
            pk=len(pk),
            manifest_bytes=len(cc.canonical(p.manifest)),
            binding=binding.commitment.hex(),
        ),
        times,
    )


def sample(task):
    b, i = task
    signer, row, times = fixture(b, 8, f"HBS06/independent/{i}")
    acc = hashlib.sha256()
    args = dict(binding_commitment=signer.binding.commitment)
    for k in ["sign", "verify"]:
        times[k] = 0
        row["blocks"][k] = 0
    for leaf in range(256):
        msg = digest(b"HBS06/payment/" + args["binding_commitment"] + bytes([leaf]))
        t = perf_counter()
        sig, c = cc.measured(signer.s, signer.sign, msg, leaf, **args)
        times["sign"] += perf_counter() - t
        row["blocks"]["sign"] += c["uncached_compression_blocks"]
        t = perf_counter()
        ok, c = cc.measured(signer.s, signer.verifier.verify, msg, sig, **args)
        times["verify"] += perf_counter() - t
        assert ok and sig[17] == leaf
        row["blocks"]["verify"] += c["uncached_compression_blocks"]
        acc.update(sig)
    return dict(row, verified=256, wire=len(sig), transcript=acc.hexdigest()), times


if __name__ == "__main__":
    tasks = [
        (b, i) for i in range(40) for b in [4 if i % 4 < 2 else 6 if i % 4 == 2 else 7]
    ]
    with ProcessPoolExecutor(max_workers=int(os.getenv("WORKERS", "3"))) as pool:
        rows = []
        clocks = []
        for row, clock in pool.map(
            sample, tasks[:1] if "calibrate" in sys.argv else tasks
        ):
            rows.append(row)
            clocks.append(clock)
            assert len(set(r["binding"] for r in rows)) == len(rows)
            print(len(rows), row["bits"], clock, flush=True)
            emit("samples.json", rows)
            emit("timing.json", clocks)
