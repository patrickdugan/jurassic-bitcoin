"""Mixed-radix WOTS+C with implicit zero counter and a full 128-bit rank domain."""

import sys, types, hashlib, json
from study import HERE, balanced, minimum, count
from gym import REF, pin, cc, digest, ProcessPoolExecutor
from frontier import D, rank, unrank


def run(case):
    n, v = case
    sign = minimum(n, v, D)
    assert sign is not None
    rad = balanced(n, sign + v)
    pin(REF, cc.PIN)
    src = (REF / "impl/shrincs.py").read_text(encoding="utf8")
    a = src.index("WOTS_C_CHAIN_COUNT            = ceildiv(")
    z = src.index("\n)", src.index("WOTS_C_CONSTANT_SUM           = ceildiv(", a)) + 2
    src = (
        src[:a]
        + f"WOTS_C_CHAIN_COUNT = {n}\nWOTS_C_CHAINS_SIZE = {16 * n}\nWOTS_C_CONSTANT_SUM = {sign}\nRAD = {rad}"
        + src[z:]
    )
    old = ", 2**WOTS_C_CHAIN_BITS - 1, pk_seed"
    assert src.count(old) == 2
    src = src.replace(old, ", RAD[i]-1, pk_seed").replace(
        "assert start <= stop < 2**WOTS_C_CHAIN_BITS", "assert start <= stop < max(RAD)"
    )
    s = types.ModuleType("direct" + str(n))
    sys.modules[s.__name__] = s
    exec(compile(src, "<direct>", "exec"), s.__dict__)

    def decode(seed, msg, h, i, c):
        if c != 0:
            return None
        label = int.from_bytes(s.H_grind(seed, s.WotsCGrind(h, i), msg, 0), "big")
        word = unrank(rad, v, label)
        assert rank(rad, v, word) == label
        return [r - 1 - x for r, x in zip(rad, word)]

    s.wots_c_map_digest = decode
    profile = digest(
        b"HBS06/direct/v1" + digest(src.encode()) + cc.canonical([rad, v, 4])
    )
    seed = hashlib.shake_256(profile).digest(48)
    (sk, pk), kg = cc.measured(
        s, s.shrincs_keygen, seed, bytes([s.FXMSS_SHAPE_BALANCED, 4])
    )
    ctx = profile + pk
    cache = cc.build_cache(s, sk, pk)
    cache.validate(s, pk, sk[64:66])
    signer = types.SimpleNamespace(s=s, secret_key=sk, public_key=pk, cache=cache)

    def verify(msg, wire):
        return len(wire) == 82 + 16 * n and s.shrincs_verify(
            msg, wire[:18] + bytes(2) + wire[18:], ctx, pk
        )

    acc = hashlib.sha256()
    for i in range(16):
        msg = digest(profile + bytes([i]))
        sig, online = cc.measured(s, cc.CachedSigner.sign, signer, msg, ctx, i)
        assert sig[18:20] == bytes(2)
        wire = sig[:18] + sig[20:]
        ok, check = cc.measured(s, verify, msg, wire)
        assert ok and not verify(msg, sig) and not verify(msg + b"x", wire)
        acc.update(wire)
    return dict(
        n=n,
        radices=rad,
        verify=v,
        sign=sign,
        capacity=count(n, sign, v),
        wire=len(wire),
        transcript=acc.hexdigest(),
        verified=16,
        blocks=[a["uncached_compression_blocks"] for a in (kg, online, check)],
    )


if __name__ == "__main__":
    cases = [(32, 300), (31, 300), (20, 1200), (16, 3200)]
    with ProcessPoolExecutor(2) as pool:
        rows = list(pool.map(run, cases))
    data = (json.dumps(rows, sort_keys=True, indent=2) + "\n").encode()
    output = HERE / "direct.json"
    if "--write" in sys.argv:
        output.write_bytes(data)
    else:
        assert output.read_bytes() == data
    for r in rows:
        print(r["n"], r["wire"], r["sign"], r["verify"], r["blocks"])
