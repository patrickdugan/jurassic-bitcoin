"""Authenticated one-grant batches. SHA256 Merkle membership, no succinct proof claim."""

import json
import time
import tracemalloc
from functools import lru_cache

from gym import EV, digest, emit, pin
from live import auth, encode, keys, pq, require, verify
from recovery import State

SIZES = (1, 16, 32, 64, 128, 256, 512, 1024, 4096, 8192)


def parent(a, b):
    return digest(b"N" + a + b)


def tree(records):
    layers = [[digest(b"L" + x) for x in records]]
    while len(layers[-1]) > 1:
        v = layers[-1]
        layers.append([parent(x, y) for x, y in zip(v[::2], v[1::2])])
    return layers


def proof(t, i):
    return [v[(i >> j) ^ 1] for j, v in enumerate(t[:-1])]


def included(record, i, path, root):
    x = digest(b"L" + record)
    for y in path:
        x = parent(y, x) if i & 1 else parent(x, y)
        i >>= 1
    return i == 0 and x == root


def sparse(records):
    # 32-bit coordinate inside one key. Store only nonempty nodes.
    nodes = {i: digest(b"L" + v) for i, v in enumerate(records)}
    empty = digest(b"E")
    siblings = []
    for j in range(32):
        siblings.append(nodes.get(1, empty))
        nodes = {
            k: parent(nodes.get(2 * k, empty), nodes.get(2 * k + 1, empty))
            for k in {i >> 1 for i in nodes}
        }
        empty = parent(empty, empty)
    assert included(records[0], 0, siblings, nodes[0])
    return nodes[0]


def transition(before, grant, owner, records, device):
    verify(keys("batch-owner")[0], b"grant/", grant, owner)
    n = len(records)
    require(
        grant
        == ["regtest", 1, "fixture", 8192, "d", keys("batch-device")[0].hex(), 0, n]
        and n in SIZES
    )
    s = State("fixture", 8192)
    require(s.root() == before)
    t = tree(records)
    batch = t[-1][0].hex()
    verify(bytes.fromhex(grant[5]), b"batch/", [before, grant, batch], device)
    s.apply(["grant", "d", 0, n, 1])
    s.apply(["lease", "d", 0, n, [1]])
    for expected, raw in enumerate(records):
        op, i, intent = json.loads(raw)
        require(type(i) == int and i == expected)
        require(
            encode([op, i, intent]) == raw
            and op in ("burn", "sign")
            and type(intent) == str
            and len(bytes.fromhex(intent)) == 32
        )
        if op == "sign":
            s.apply(["pending", "d", i, i + 1, [1, intent]])
        s.apply([op, "d", i, i + 1, [1, intent]])
    return s.root(), batch


def replay(records):
    # Independent closed-form final map for this ordered full-prefix grammar.
    burns = []
    used = []
    for i, raw in enumerate(records):
        op, j, msg = json.loads(raw)
        require(j == i)
        if op == "burn":
            burns.append(i)
        else:
            used.append([i, [1, msg]])
    n = len(records)
    snapshot = [
        "fixture",
        8192,
        {"d": [0, n, 1]},
        [],
        [[i, "d"] for i in range(n)],
        used,
        burns,
        [],
    ]
    return digest(b"HBS09/state/" + encode(snapshot)).hex()


@lru_cache(None)
def voter(scheme, i):
    return pq.derive_scheme_keypair(scheme, digest(encode(["batch-voter", scheme, i])))


def vote(scheme, msg):
    start = time.perf_counter()
    sigs = [pq.scheme_sign_hex(scheme, voter(scheme, i)[1], msg) for i in range(3)]
    middle = time.perf_counter()
    assert all(
        pq.scheme_verify_hex(scheme, voter(scheme, i)[0], msg, sig)
        for i, sig in enumerate(sigs)
    )
    assert not pq.scheme_verify_hex(scheme, voter(scheme, 0)[0], msg + b"x", sigs[0])
    return sum(len(sig) // 2 for sig in sigs), [
        middle - start,
        time.perf_counter() - middle,
    ]


def benchmark(n):
    records = [
        encode(
            ["burn" if i % 17 == 16 else "sign", i, digest(encode(["intent", i])).hex()]
        )
        for i in range(n)
    ]
    grant = ["regtest", 1, "fixture", 8192, "d", keys("batch-device")[0].hex(), 0, n]
    owner = auth("batch-owner", b"grant/", grant)
    before = State("fixture", 8192).root()
    t = tree(records)
    root = t[-1][0]
    device = auth("batch-device", b"batch/", [before, grant, root.hex()])
    tracemalloc.start()
    start = time.perf_counter()
    after, batch = transition(before, grant, owner, records, device)
    middle = time.perf_counter()
    assert replay(records) == after and batch == root.hex()
    for i, v in enumerate(records):
        assert included(v, i, proof(t, i), root)
    assert not included(records[0] + b"x", 0, proof(t, 0), root)
    end = time.perf_counter()
    ram = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    sparse_root = sparse(records)
    timings = dict(
        transition=middle - start,
        independent_and_paths=end - middle,
        peak_traced_python=ram,
    )
    arms = {}
    for scheme in ("ML-DSA-44", "SLH-DSA-SHA2-128f"):
        msg = encode(["HBS09/v1", scheme, [0, 1, 2], before, grant, batch, after])
        votes, timings[scheme] = vote(scheme, msg)
        path = len(proof(t, 0)) * 32
        da = sum(len(r) + 4 for r in records)
        # versioned header (length prefixed), fixed-size signatures and framed records.
        header = 4 + len(msg) + len(owner) // 2 + len(device) // 2 + votes
        arms[scheme] = dict(
            header=header,
            votes=votes,
            da=da,
            path=path,
            full_all_paths=header + da + n * path,
            per_item=(header + da) / n + path,
            standalone_first=header + 4 + len(records[0]) + path,
            sparse_path=32 * 32,
        )
    return dict(
        n=n,
        burns=n // 17,
        before=before,
        after=after,
        batch=batch,
        sparse=sparse_root.hex(),
        arms=arms,
    ), timings


def history():
    p = EV / "receipts/recursive_whir_batch_v6.json"
    x = json.loads(p.read_bytes())
    assert not x["recursion_architecture_honesty_boundary"][
        "in_circuit_recursive_whir_verifier_arithmetized_inside_fold_nodes"
    ]
    assert x["security_parameter_distinction"]["spartan_whir_max_security_bits"] == 123
    fields = "batch_size_K security_level_bits root_proof_bytes total_tree_proof_bytes total_proving_and_tree_verify_wall_seconds root_native_verify_ms peak_rss_mib outer_verifier_nonfree_gates outer_garble_eval_seconds".split()
    return dict(
        source=digest(p.read_bytes()).hex(),
        relation="historical trade conservation only",
        pins=x["pinned_verifier"],
        controls=[
            {k: v for k, v in r.items() if "tamper" in k or "bits" in k}
            for r in x["security_parameter_frontier_measured"]
        ],
        rows=[
            {k: r[k] for k in fields}
            for r in x["binary_tree_recursive_whir_measured_K32_to_K8192"]
        ],
    )


if __name__ == "__main__":
    pin(EV, "07cb0048101ba7749f17a1217bd5df0972eab818")
    emit("historical.json", history())
    rows = []
    times = []
    for n in SIZES:
        row, clock = benchmark(n)
        rows.append(row)
        times.append(clock)
        emit("batches.json", rows)
        emit("batch-timing.json", times)
        print(n, row["arms"]["ML-DSA-44"]["per_item"], flush=True)
