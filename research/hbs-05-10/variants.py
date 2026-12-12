"""In-memory experimental variants, never change the dependency or its pins."""

import hashlib
import sys
import types

from frontier import padded, rank, search, unrank
from gym import REF, ProcessPoolExecutor, cc, digest, emit, pin


def variant(k):
    pin(REF, cc.PIN)
    source = (REF / "impl/shrincs.py").read_text(encoding="utf8")
    enum = k > 10
    row = search(k)[0] if enum else padded(k)
    if enum:
        radix = row["radix"]
        changes = {
            "WOTS_C_CHAIN_COUNT            = ceildiv(128, WOTS_C_CHAIN_BITS)": f"WOTS_C_CHAIN_COUNT            = {k}",
            "assert start <= stop < 2**WOTS_C_CHAIN_BITS": f"assert start <= stop < {radix}",
            ", 2**WOTS_C_CHAIN_BITS - 1, pk_seed": f", {radix - 1}, pk_seed",
        }
        # Remove the power-of-two sum derivation (including its padding exponent).
        a = source.index("WOTS_C_CONSTANT_SUM           = ceildiv(")
        z = source.index("\n)", a) + 2
        source = source[:a] + f"WOTS_C_CONSTANT_SUM = {row['sign']}" + source[z:]
    else:
        changes = {
            "WOTS_C_CHAIN_BITS  = 4": f"WOTS_C_CHAIN_BITS  = {k}",
            "2 + WOTS_C_CHAINS_SIZE": "3 + WOTS_C_CHAINS_SIZE",
            "2+WOTS_C_CHAINS_SIZE": "3+WOTS_C_CHAINS_SIZE",
            "zeros(8) + to_bytes(counter, 2)": "zeros(7) + to_bytes(counter, 3)",
            "return to_bytes(counter, 2)": "return to_bytes(counter, 3)",
            "range(2**16)": "range(2**24)",
            "signature[0:2]": "signature[0:3]",
            "signature[2+i*16 : 2+(i+1)*16]": "signature[3+i*16 : 3+(i+1)*16]",
        }
    for old, new in changes.items():
        assert old in source
        source = source.replace(old, new)
    s = types.ModuleType("experimental" + str(k))
    sys.modules[s.__name__] = s
    exec(compile(source, "<variant>", "exec"), s.__dict__)
    if enum:

        def decode(seed, msg, h, i, c):
            label = int.from_bytes(s.H_grind(seed, s.WotsCGrind(h, i), msg, c), "big")
            if label >= row["accepted"]:
                return None
            word = unrank((radix,) * k, row["verify"], label)
            assert rank((radix,) * k, row["verify"], word) == label
            return [radix - 1 - x for x in word]

        s.wots_c_map_digest = decode
    assert s.WOTS_C_CONSTANT_SUM == row["sign"]
    return s, row, digest(source.encode())


def run(k):
    s, row, src = variant(k)
    out = []
    for d in (4, 6):
        profile = digest(
            b"HBS06/experimental/v1" + src + cc.canonical(row) + bytes([d])
        )
        seed = hashlib.shake_256(profile).digest(48)
        (sk, pk), kg = cc.measured(
            s, s.shrincs_keygen, seed, bytes([s.FXMSS_SHAPE_BALANCED, d])
        )
        ctx = profile + pk
        msg = digest(b"HBS06 test")
        sig, sign = cc.measured(s, s.shrincs_sign, msg, ctx, sk, 0, None)
        ok, verify = cc.measured(s, s.shrincs_verify, msg, sig, ctx, pk)
        assert (
            ok
            and len(sig) == row["wire"][d // 2 - 2]
            and not s.shrincs_verify(msg + b"x", sig, ctx, pk)
        )
        out.append(
            dict(
                profile=k,
                slots=1 << d,
                binding=digest(ctx).hex(),
                wire=len(sig),
                sig_hash=digest(sig).hex(),
                keygen=kg,
                uncached_sign=sign,
                verify=verify,
                counter=int.from_bytes(sig[18 : 18 + row["counter"]], "big"),
            )
        )
    return out


if __name__ == "__main__":
    with ProcessPoolExecutor(2) as pool:
        rows = []
        for results in pool.map(run, [20, 8, 16, 9, 10, 31]):
            rows.extend(results)
            print([(r["profile"], r["wire"]) for r in results], flush=True)
            emit("variants.json", rows)
