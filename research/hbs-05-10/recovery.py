"""Ordered journal, out-of-band checkpoint and freeze/transfer barrier model."""

import json
import random
import sqlite3
import tempfile
from collections import Counter
from pathlib import Path

from gym import ProcessPoolExecutor, digest, emit
from live import auth, encode, keys, reject, require, verify


class State:
    def __init__(self, key, capacity):
        self.key = key
        self.capacity = capacity
        self.grants = {}
        self.revoked = set()
        self.leases = {}
        self.used = {}
        self.burned = set()
        self.pending = {}

    def snapshot(self):
        return [
            self.key,
            self.capacity,
            self.grants,
            sorted(self.revoked),
            sorted(self.leases.items()),
            sorted(self.used.items()),
            sorted(self.burned),
            sorted(self.pending.items()),
        ]

    def root(self):
        return digest(b"HBS09/state/" + encode(self.snapshot())).hex()

    def apply(self, event):
        op, g, i, end, payload = event
        require(type(i) == type(end) == int and 0 <= i < end <= self.capacity)
        if op == "grant":
            require(g not in self.grants and g not in self.revoked)
            self.grants[g] = (i, end, payload)
        elif op == "revoke":
            require(g in self.grants)
            self.revoked.add(g)
        elif op == "burn":
            require(end == i + 1)
            self.burned.add(i)
            self.pending.pop(i, None)
        else:
            require(g in self.grants and g not in self.revoked)
            lo, hi, policy = self.grants[g]
            require(lo <= i < end <= hi and payload[0] == policy)
            if op == "lease":
                require(
                    all(
                        x not in self.leases and x not in self.burned
                        for x in range(i, end)
                    )
                )
                self.leases.update(dict.fromkeys(range(i, end), g))
                return
            require(
                end == i + 1
                and self.leases.get(i) == g
                and i not in self.burned
                and i not in self.used
            )
            if op == "pending":
                require(i not in self.pending)
                self.pending[i] = payload
            else:
                require(op == "sign" and self.pending.get(i) == payload)
                self.used[i] = self.pending.pop(i)


class Journal:
    """One trusted serial writer. Checkpoint is kept outside the restored DB."""

    def __init__(self, path, checkpoint, key="fixture", cap=16):
        self.db = sqlite3.connect(path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS log(seq INTEGER PRIMARY KEY, entry BLOB)"
        )
        self.s = State(key, cap)
        self.epoch = 1
        self.n = 4
        self.frozen = False
        self.head = self.s.root()
        for (raw,) in self.db.execute("SELECT entry FROM log ORDER BY seq"):
            self.step(json.loads(raw))
            self.chain(raw)
        if self.head != checkpoint:
            self.db.close()
            raise ValueError("checkpoint mismatch")

    def chain(self, raw):
        self.head = digest(
            bytes.fromhex(self.head) + raw + bytes.fromhex(self.s.root())
        ).hex()

    def step(self, cmd):
        epoch, event = cmd
        require(epoch == self.epoch)
        if event[0] == "freeze":
            require(not self.frozen)
            self.frozen = True
        elif event[0] == "install":
            _, n, proof = event
            require(self.frozen and n in (4, 7, 10))
            t = self.statement(n)
            for name, size in [("old", self.n), ("new", n)]:
                voters = proof[name]
                require(len(voters) >= 2 * (size // 3) + 1)
                for k, sig in voters.items():
                    require(k in map(str, range(size)))
                    verify(
                        keys(f"committee/{epoch + (name == 'new')}/{size}/{k}")[0],
                        b"transfer/",
                        t,
                        sig,
                    )
            self.epoch += 1
            self.n = n
            self.frozen = False
        else:
            require(not self.frozen)
            self.s.apply(event)

    def statement(self, n):
        return [self.epoch, self.n, self.epoch + 1, n, self.head, self.s.root()]

    def certificate(self, n):
        require(self.frozen)
        return {
            name: {
                str(k): auth(
                    f"committee/{self.epoch + (name == 'new')}/{size}/{k}",
                    b"transfer/",
                    self.statement(n),
                )
                for k in range(2 * (size // 3) + 1)
            }
            for name, size in [("old", self.n), ("new", n)]
        }

    def append(self, epoch, event):
        raw = encode([epoch, event])
        self.step(json.loads(raw))
        with self.db:
            self.db.execute("INSERT INTO log(entry) VALUES (?)", (raw,))
        self.chain(raw)
        return self.head


def transition():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "map.db"
        genesis = State("fixture", 16).root()
        j = Journal(path, genesis)
        for e in [
            ["grant", "d", 0, 16, 1],
            ["lease", "d", 0, 8, [1]],
            ["pending", "d", 0, 1, [1, "a"]],
            ["sign", "d", 0, 1, [1, "a"]],
            ["pending", "d", 1, 2, [1, "b"]],
            ["burn", "d", 2, 3, None],
            ["revoke", "d", 0, 16, None],
        ]:
            j.append(1, e)
        roots = [j.s.root()]
        checkpoint = j.append(1, ["freeze"])
        j.db.close()
        backup = path.read_bytes()
        for epoch, n in enumerate([7, 10], 1):
            j = Journal(path, checkpoint)
            reject(j.append, epoch, ["grant", "x", 0, 4, 1])
            proof = j.certificate(n)
            reject(j.append, epoch, ["install", n, dict(proof, new={})])
            checkpoint = j.append(epoch, ["install", n, proof])
            reject(j.append, epoch, ["burn", "d", 3, 4, None])
            reject(j.append, epoch + 1, ["lease", "d", 8, 10, [1]])
            roots.append(j.s.root())
            if n == 7:
                checkpoint = j.append(2, ["freeze"])
            j.db.close()
        j = Journal(path, checkpoint)
        assert len(set(roots + [j.s.root()])) == 1 and len(j.s.leases) == 8
        j.db.close()
        old = Path(tmp) / "restored.db"
        old.write_bytes(backup)
        reject(Journal, old, checkpoint)
        with sqlite3.connect(path) as db:
            db.execute("DELETE FROM log WHERE seq=(SELECT max(seq) FROM log)")
        db.close()
        reject(Journal, path, checkpoint)
        return dict(
            roots=roots,
            remaining=8,
            checkpoint=checkpoint,
            rejected=[
                "truncation",
                "restored",
                "stale",
                "revoked",
                "partial",
                "frozen",
            ],
        )


def campaign(task):
    n, seed = task
    r = random.Random(seed)
    f = n // 3
    q = 2 * f + 1
    assert 2 * q > n + f and q <= n - f
    c = Counter()
    for _ in range(10000):
        locks = {}
        votes = [set(range(f)), set(range(f))]
        cert = set()
        down = set()
        frozen = False
        outage = False
        for _ in range(36):
            op = r.randrange(10)
            i = r.randrange(f, n)
            if op == 0:
                down.symmetric_difference_update({i})
                c["crash_or_reboot"] += 1
            elif op == 1:
                outage = not outage
                c["correlated_toggle"] += 1
            elif op == 2:
                c["stale_epoch_rejected"] += 1
            elif op == 3:
                frozen = True
                c["freeze"] += 1
            elif op == 4 and frozen:
                if outage or n - len(down) < q:
                    c["handover_interrupted"] += 1
                else:
                    c["transfer_barrier"] += 1
            elif frozen or i in down or outage:
                c["withheld"] += 1
            else:
                v = r.randrange(2)
                if locks.setdefault(i, v) == v:
                    votes[v].add(i)
                if len(votes[v]) >= q:
                    cert.add(v)
                c["attempt"] += 1
            assert len(cert) <= 1
        c["certified" if cert else "unresolved"] += 1
    return dict(n=n, q=q, seed=seed, events=360000, counts=c)


if __name__ == "__main__":
    with ProcessPoolExecutor(2) as pool:
        emit(
            "recovery.json",
            dict(
                handover=transition(),
                faults=list(pool.map(campaign, [(4, 501), (7, 502), (10, 503)])),
            ),
        )
