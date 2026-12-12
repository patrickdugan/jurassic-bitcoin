"""Synthetic IPC. One serialized request stream per replica and one releasing signer."""

import json
import shutil
import sqlite3
from functools import lru_cache
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory

from gym import EV, cc, digest, emit, fixture, pin

# gym installs the pinned checkout path before importing EspressoVM.
from espressovm import pq_bft_disclosure as ev
from espressovm import pq_sigs as pq

encode = cc.canonical
SCHEME = "ML-DSA-44"
CLUSTER = "hbs05/synthetic"


def H(x):
    return digest(encode(x)).hex()


def require(ok):
    if not ok:
        raise ValueError("rejected")


@lru_cache(None)
def keys(name):
    return pq.ml_dsa_44_keygen_from_seed(digest(b"HBS05/fixture/" + name.encode()))


def auth(label, domain, data):
    return pq.ml_dsa_44_sign(keys(label)[1], domain + encode(data)).hex()


def verify(pk, domain, data, sig):
    require(pq.ml_dsa_44_verify(pk, domain + encode(data), bytes.fromhex(sig)))


def grant(s, n):
    g = dict(
        key=s.public_key.hex(),
        manifest=s.profile.manifest,
        binding=s.binding.commitment.hex(),
        network="regtest",
        policy=H(["policy", 1]),
        epoch=1,
        committee=CLUSTER,
        n=n,
        device=keys("device")[0].hex(),
        start=0,
        stop=1 << s.profile.depth,
    )
    return g, auth("owner", b"grant/", g)


def request(provision, leaf, op="reserve", outpoint="synthetic:0", intent="pay"):
    g, _ = provision
    body = dict(
        grant=H(g), leaf=leaf, op=op, outpoint=outpoint, intent=H([intent, outpoint])
    )
    return [body, auth("owner" if op == "burn" else "device", b"request/", body)]


def check(provision, req):
    g, _ = provision
    body, sig = req
    require(
        set(body) == {"grant", "leaf", "op", "outpoint", "intent"}
        and body["grant"] == H(g)
    )
    require(type(body["leaf"]) is int and g["start"] <= body["leaf"] < g["stop"])
    require(
        type(body["outpoint"]) == str
        and body["op"] in ("reserve", "burn")
        and len(bytes.fromhex(body["intent"])) == 32
    )
    verify(
        keys("owner")[0] if body["op"] == "burn" else bytes.fromhex(g["device"]),
        b"request/",
        body,
        sig,
    )


def slot(provision, req):
    # Root identity and actual coordinate only. Trusted enrollment forbids seed aliases.
    return H(["leaf", provision[0]["key"], req[0]["leaf"]])


def lock(provision, req):
    return H([req[0]["op"], slot(provision, req)])


def serve(pipe, root, rid, n, registry):
    store = ev.PqBftReplicaStore(
        cluster_id=CLUSTER,
        config_epoch=1,
        replica_id=rid,
        scheme=SCHEME,
        data_dir=root,
        seed_hex=digest(encode(["HBS05", n, rid])).hex(),
        nv_counter=ev.SimulatedMonotonicCounterBackend(root / f"nv{rid}"),
    )
    for g, sig in registry.values():
        verify(keys("owner")[0], b"grant/", g, sig)
        require(
            g["n"] == n
            and g["epoch"] == 1
            and g["committee"] == CLUSTER
            and g["network"] == "regtest"
        )
    pipe.send_bytes(bytes.fromhex(store.pub_hex))
    while True:
        buf = pipe.recv_bytes(65536)
        if not buf:
            break
        result = None
        try:
            req = json.loads(buf)
            require(encode(req) == buf)
            provision = registry[req[0]["grant"]]
            check(provision, req)
            if req[0]["op"] == "reserve":
                require(not store.handle_read(H(["burn", slot(provision, req)]))["ok"])
            response = store.handle_reserve(
                reservation_id=lock(provision, req),
                policy_digest=provision[0]["policy"],
                raw_payload_hex=buf.hex(),
            )
            if response["ok"]:
                result = response["vote"]
                result.pop("sign_ms", None)
        except (KeyError, ValueError, IndexError, TypeError):
            pass
        pipe.send_bytes(encode(result))
    store.conn.close()


class Cluster:
    def __init__(self, root, n, registry):
        self.root = root
        self.n = n
        self.q = 2 * (n // 3) + 1
        self.registry = registry
        self.start()

    def start(self):
        self.ps = []
        self.channels = []
        ctx = get_context("spawn")
        for i in range(self.n):
            a, b = ctx.Pipe()
            p = ctx.Process(
                target=serve, args=(b, self.root, i, self.n, self.registry), daemon=True
            )
            p.start()
            b.close()
            self.ps.append(p)
            self.channels.append(a)
        self.pub = {str(i): a.recv_bytes().hex() for i, a in enumerate(self.channels)}

    def stop(self):
        for a in self.channels:
            a.send_bytes(b"")
        for p in self.ps:
            p.join(30)
            assert p.exitcode == 0
        for a in self.channels:
            a.close()

    def collect(self, req, ids=None):
        active = self.channels if ids is None else [self.channels[i] for i in ids]
        for a in active:
            a.send_bytes(encode(req))
        return [v for a in active if (v := json.loads(a.recv_bytes()))]

    def certificate(self, provision, req, votes):
        check(provision, req)
        cert = dict(
            cluster_id=CLUSTER,
            config_epoch=1,
            reservation_id=lock(provision, req),
            signature_scheme=SCHEME,
            policy_digest=provision[0]["policy"],
            payload_sha256=digest(encode(req)).hex(),
            votes=votes,
        )
        require(
            ev.verify_pq_bft_certificate(
                cert,
                pubkeys_by_id=self.pub,
                expected_scheme=SCHEME,
                expected_n=self.n,
                expected_q=self.q,
                expected_f=self.n // 3,
            )[0]
        )


class Gate:
    """One non-clonable serialized boundary assumed. Acknowledgement at return."""

    def __init__(self, path, cluster, signer, provision):
        self.c = cluster
        self.s = signer
        self.g = provision
        self.calls = []
        g = provision[0]
        require(
            g["binding"] == signer.binding.commitment.hex()
            and cluster.registry[H(g)] == provision
        )
        require(
            g["key"] == signer.public_key.hex()
            and encode(g["manifest"]) == encode(signer.profile.manifest)
        )
        require(g["start"] == 0 and g["stop"] == 1 << signer.profile.depth)
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS gate(slot PRIMARY KEY,msg,state,sig)"
        )

    def apply(self, req, votes, interrupt=False, relax=False):
        self.c.certificate(self.g, req, votes)
        key = slot(self.g, req)
        msg = digest(b"HBS05/authorize/" + encode(req[0]))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            old = self.db.execute(
                "SELECT msg,state,sig FROM gate WHERE slot=?", (key,)
            ).fetchone()
            if req[0]["op"] == "burn":
                require(not old or old[1] != "pending" or relax)
                self.db.execute(
                    "INSERT OR REPLACE INTO gate VALUES(?,?,?,NULL)",
                    (key, old[0] if old else None, "retired" if relax else "fenced"),
                )
                return
            if old:
                require(old[:2] == (msg, "done"))
                return old[2]
            self.db.execute("INSERT INTO gate VALUES(?,?,'pending',NULL)", (key, msg))
        finally:
            self.db.commit()
        self.calls.append((key, msg))
        sig = self.s.sign(
            msg, req[0]["leaf"], binding_commitment=self.s.binding.commitment
        )
        if interrupt:
            raise InterruptedError
        require(
            self.db.execute(
                "UPDATE gate SET state='done',sig=? WHERE slot=? AND state='pending'",
                (sig, key),
            ).rowcount
            == 1
        )
        return sig


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("unexpected acceptance")


def exercise(c, s, g, extended):
    path = c.root / "gate.db"
    gate = Gate(path, c, s, g)
    r = request(g, 0)
    malformed = [r[0], auth("device", b"request/", dict(r[0], op="burn"))]
    assert not c.collect(malformed)
    v = c.collect(r)
    assert len(v) == c.n and c.collect(r) == v
    assert not c.collect(request(g, 0, outpoint="synthetic:1"))
    reject(gate.apply, r, v[: c.q - 1])
    sig = gate.apply(r, v[: c.q])
    assert sig == gate.apply(r, v) and len(gate.calls) == 1
    burn = request(g, 0, "burn")
    assert not c.collect([burn[0], auth("device", b"request/", burn[0])])
    bv = c.collect(burn)
    assert len(bv) == c.n
    gate.apply(burn, bv)
    reject(gate.apply, r, v)
    assert not c.collect(r)
    msg = gate.calls[0][1]
    assert s.verifier.verify(msg, sig, binding_commitment=s.binding.commitment)
    bad = bytearray(s.bound_cache.to_bytes())
    bad[-1] ^= 1
    reject(cc.ProfileCache.from_bytes, s.profile, s.binding, bytes(bad))
    if extended:
        pending = request(g, 1)
        pv = c.collect(pending)
        try:
            gate.apply(pending, pv, interrupt=True)
        except InterruptedError:
            pass
        else:
            raise AssertionError
        gate.db.close()
        gate = Gate(path, c, s, g)
        reject(gate.apply, pending, pv)
        abandon = request(g, 1, "burn")
        av = c.collect(abandon)
        reject(gate.apply, abandon, av)
        gate.apply(abandon, av, relax=True)
        reject(gate.apply, pending, pv)
        fresh = request(g, 2)
        fv = c.collect(fresh)
        assert gate.apply(fresh, fv) and len(gate.calls) == 1
        delayed = request(g, 3)
        a = c.collect(delayed, [0, 1])
        b = c.collect(delayed, [2])
        fence = request(g, 3, "burn")
        gate.apply(fence, c.collect(fence))
        c.certificate(g, delayed, a + b)
        reject(gate.apply, delayed, a + b)
        c.stop()
        c.start()
        assert not c.collect(r) and c.collect(burn) == bv and c.collect(fresh) == fv
        c.stop()
        db = c.root / "pq_replica_0.sqlite3"
        shutil.copyfile(db, c.root / "old")
        c.start()
        x = request(g, 4)
        assert len(c.collect(x)) == c.n
        c.stop()
        shutil.copyfile(c.root / "old", db)
        c.start()
        assert not c.collect(x, [0]) and len(c.collect(x)) == c.n - 1
    gate.db.close()
    return dict(
        n=c.n,
        q=c.q,
        wire=len(sig),
        signatureHash=digest(sig).hex(),
        messages_leaf0=1,
        calls_leaf0=1,
        exact_retry=True,
        blocked_after_fence=True,
        previous_valid=True,
        corrupt_cache_rejected=True,
        restart_delayed_snapshot_pending_relaxed=extended,
    )


def main():
    pin(EV, "07cb0048101ba7749f17a1217bd5df0972eab818")
    rows = []
    signers = [
        fixture(b, d, f"HBS05/live/{b}/{d}")[0] for d in (4, 6, 8) for b in (4, 6, 7)
    ]
    for n in (4, 7, 10):
        with TemporaryDirectory() as tmp:
            items = [
                (s, grant(s, n))
                for s in (signers if n == 4 else [fixture(4, 4, f"HBS05/n/{n}")[0]])
            ]
            c = Cluster(Path(tmp), n, {H(g[0]): g for _, g in items})
            try:
                for s, g in items:
                    # Restoring an old DB quarantines replica zero until repair.
                    row = exercise(c, s, g, n == 4 and s is signers[-1])
                    rows.append(
                        dict(row, bits=s.profile.chain_bits, slots=1 << s.profile.depth)
                    )
                    emit("live.json", rows)
                    print(rows[-1], flush=True)
            finally:
                c.stop()


if __name__ == "__main__":
    main()
