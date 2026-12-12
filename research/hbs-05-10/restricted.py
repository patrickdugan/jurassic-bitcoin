"""Prototype pre-distribution of leaf-specific starts. No master seed at device API."""

import hmac
from pathlib import Path
from tempfile import TemporaryDirectory

from gym import cc, digest, emit, profile
from leases import Device


def provision(p):
    sk, pk = cc.fixture_key(p, "HBS08 restricted")
    cache = cc.build_cache(p.module, sk, pk)
    s = p.module
    h = s.FXMSS_HEIGHT - p.depth
    material = {}
    for i in range(4):
        starts = [
            s.PRF(pk[:16], sk[:16], s.WotsCPrf(h, i, *p.structure, j))
            for j in range(s.WOTS_C_CHAIN_COUNT)
        ]
        sk_prf = hmac.digest(sk[16:32], b"HBS08 leaf prf" + bytes([i]), "sha256")[:16]
        material[i] = (starts, sk_prf, cache.authenticated_path(s, pk, p.structure, i))
    return pk, material


def local(p, pk, device, msg):
    i, (starts, random_key, path) = device.claim()
    s = p.module
    h = s.FXMSS_HEIGHT - p.depth
    ctx = b"HBS08/restricted" + p.commitment + pk
    bound = bytes([0, len(ctx)]) + ctx + pk[16:32] + msg
    r = s.PRF_msg_sf(random_key, pk[:16], h, i, bound)
    md = s.H_msg_sf(r, pk[:16], pk[32:], h, i, bound)
    c, digits = s.wots_c_grind_to_constant_sum(pk[:16], md, h, i)
    chains = b"".join(
        s.wots_c_chain_iter(x, 0, digits[j], pk[:16], h, i, j)
        for j, x in enumerate(starts)
    )
    sig = bytes([h]) + r + bytes([i]) + c.to_bytes(2, "big") + chains + path
    assert s.shrincs_verify(msg, sig, ctx, pk)
    return digest(sig).hex()


if __name__ == "__main__":
    p = profile(7, 4)
    pk, material = provision(p)
    with TemporaryDirectory() as tmp:
        sigs = []
        for j in range(4):
            d = Device(Path(tmp) / "lease.db", 0, 4, material)
            sigs.append(local(p, pk, d, digest(bytes([j]))))
            d.db.close()
        emit(
            "restricted.json",
            dict(
                signatures=sigs,
                secret_input_bytes_per_leaf=16 * (1 + p.module.WOTS_C_CHAIN_COUNT),
                path_bytes=64,
                changed_randomizer_derivation=True,
            ),
        )
