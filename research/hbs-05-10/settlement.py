"""Optional isolated Core 31.1 replay, aggregate receipts only."""

import json
import os
import sys
from pathlib import Path
from time import perf_counter

from gym import EV, ROOT, digest, emit, fixture, pin

# gym installs the pinned checkout path before importing EspressoVM.
from espressovm import regtest


def run():
    pin(EV, "07cb0048101ba7749f17a1217bd5df0972eab818")
    pqsb = Path(os.getenv("HBS_PQSB", ROOT / "pqsb"))
    pins = json.loads((EV / "manifests/dependencies.json").read_bytes())
    sha = pins["bitcoin_core"][
        "windows_x86_64_bitcoind_sha256"
        if sys.platform == "win32"
        else "linux_x86_64_bitcoind_sha256"
    ]
    assert digest(regtest.find_bitcoind().read_bytes()).hex() == sha
    controls = regtest.run_core31_boundary_controls(pqsb, sha)
    emit("core.json", {k: controls[k] for k in ("core", "summary", "upstream_commit")})
    s, _, _ = fixture(7, 4, "HBS10/regtest")
    node = regtest.IsolatedRegtestNode(sha)
    try:
        rows = []
        for i in range(2):
            addr, _ = node.new_spk("destination")
            u = node.call("listunspent")[0]
            unsigned = node.call(
                "createrawtransaction",
                [dict(txid=u["txid"], vout=u["vout"])],
                {addr: round(u["amount"] - 0.00002, 8)},
            )
            t = perf_counter()
            if i:
                # Fresh single-use fixture. This host gate is invisible to Bitcoin.
                msg = digest(b"HBS10/regtest/v1" + bytes.fromhex(unsigned))
                args = dict(binding_commitment=s.binding.commitment)
                sig = s.sign(msg, 0, **args)
                assert s.verifier.verify(msg, sig, **args)
                assert not s.verifier.verify(digest(msg), sig, **args)
            a = perf_counter()
            signed = node.call("signrawtransactionwithwallet", unsigned)
            assert signed["complete"]
            raw = signed["hex"]
            b = perf_counter()
            assert node.call("testmempoolaccept", [raw])[0]["allowed"]
            c = perf_counter()
            tx = node.call("decoderawtransaction", raw)
            assert node.mine_tx(raw)[0]
            rows.append(
                dict(
                    weight=tx["weight"],
                    vbytes=tx["vsize"],
                    external_bytes=len(sig) if i else 0,
                    scope="stock P2WPKH",
                    host_gate_ms=1000 * (a - t),
                    wallet_rpc_ms=1000 * (b - a),
                    mempool_rpc_ms=1000 * (c - b),
                )
            )
        node.check_isolation_still_holds()
        emit("core-timing.json", rows)
    finally:
        node.stop()
    wrapper = regtest.run_core31_wrapper_refinement(pqsb, sha)
    print(wrapper.keys(), flush=True)
    emit(
        "wrapper.json",
        dict(
            controls=[
                {
                    k: r[k]
                    for k in (
                        "name",
                        "core_mempool_accepted",
                        "core_block_accepted",
                        "script_bytes",
                        "script_ops",
                    )
                }
                for r in wrapper["controls"]
            ],
            qualification="UNVERIFIED",
        ),
    )


if __name__ == "__main__":
    run()
