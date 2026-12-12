"""Irreversible local ranges and paired synthetic workload projections."""

import heapq
import random
import sqlite3
import tempfile
from collections import Counter
from pathlib import Path

from gym import digest, emit
from live import reject, require
from recovery import State


class Device:
    """Trusted initial provisioning. Device holds no master seed."""

    def __init__(self, path, lo, hi, material):
        require(set(material) == set(range(lo, hi)))
        self.db = sqlite3.connect(path)
        self.material = material
        self.db.execute("CREATE TABLE IF NOT EXISTS scope(id PRIMARY KEY,lo,hi,pos)")
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO scope VALUES (0,?,?,?)", (lo, hi, lo)
            )
        require(self.db.execute("SELECT lo,hi FROM scope").fetchone() == (lo, hi))

    def claim(self):
        with self.db:
            item = self.db.execute(
                "UPDATE scope SET pos=pos+1 WHERE pos<hi RETURNING pos-1"
            ).fetchone()
            require(item)
        return item[0], self.material[item[0]]


def controls():
    s = State("fixture", 16)
    for g in ["a", "b"]:
        s.apply(["grant", g, 0, 16, 1])
    s.apply(["lease", "a", 0, 4, [1]])
    # Public derivation stands in for a trusted offline provisioner.
    mat = {i: digest(b"synthetic leaf" + bytes([i])) for i in range(4)}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "local.db"
        a = Device(path, 0, 4, mat)
        assert a.claim()[0] == 0
        a.db.close()
        a = Device(path, 0, 4, mat)
        assert a.claim()[0] == 1
        a.db.close()
    s.apply(["revoke", "a", 0, 16, None])
    reject(s.apply, ["lease", "b", 2, 6, [1]])
    s.apply(["lease", "b", 4, 8, [1]])
    return dict(restart_next=1, unused_lost=2, overlap_rejected=True, next_start=4)


def workload():
    rng = random.Random(508)
    wallets = []
    counts = Counter()
    for w in range(10000):
        kind = rng.choices(["payment", "lightning", "dlc"], [85, 10, 5])[0]
        events = []
        for _ in range(
            rng.randint(1, {"payment": 18, "lightning": 300, "dlc": 100}[kind])
        ):
            event = rng.choices(
                [kind, "rbf", "cpfp", "duplicate", "reorg", "replace"],
                [79, 7, 4, 4, 4, 2],
            )[0]
            counts[event] += 1
            events.append((event, rng.random() < 0.04))
        wallets.append(events)
    return wallets, counts


def depths(freq):
    heap = [(v + 1, [i]) for i, v in enumerate(freq)]
    heapq.heapify(heap)
    d = [0] * len(freq)
    while len(heap) > 1:
        a, x = heapq.heappop(heap)
        b, y = heapq.heappop(heap)
        for i in x + y:
            d[i] += 1
        heapq.heappush(heap, (a + b, x + y))
    return d


def simulate(wallets, mode):
    totals = Counter()
    freq = [[0] * 1024 for _ in range(2)]
    for w, events in enumerate(wallets):
        pos = stop = recent = 0
        recover = False
        loss = 0
        for j, (event, offline) in enumerate(events):
            if event == "replace":
                loss += stop - pos
                pos = stop
                recent = 0
                recover = True
                continue
            if event == "duplicate":
                continue  # same transaction bytes from archive
            if pos == stop and pos < 1024 and not offline:
                if mode == "adaptive":
                    k = min(64, 1 << min(6, recent.bit_length()))
                elif mode == "hybrid":
                    k = 16
                elif mode == "batch":
                    # Only already-queued intents in a contiguous online session
                    k = 1
                    for e, o in events[j + 1 : j + 16]:
                        if e in ("replace", "duplicate") or o:
                            break
                        k += 1
                else:
                    k = int(mode)
                stop = min(1024, pos + k)
                totals["requests"] += 1
                totals["bytes"] += (
                    7260 + 4840 + 256 + 32 * (k if mode == "batch" else 1)
                )
                totals["latency_us"] += 75000
                totals["journal_bytes"] += 128 + 32 * (k if mode == "batch" else 1)
            totals["complete"] += 1
            if recover:
                totals["recoveries"] += 1
                totals["recovered_compact"] += pos < stop
                recover = False
            if pos < stop:
                freq[w % 2][pos] += 1
                pos += 1
                recent += 1
                totals["offline_compact"] += int(offline)
                totals["latency_us"] += 7000 + (1500 if mode == "hybrid" else 0)
                totals["journal_bytes"] += 64
            else:
                totals["fallback"] += 1
                totals["latency_us"] += 250000
        totals["lost"] += loss
        totals["idle"] += stop - pos
        totals["allocated"] += stop
    m = totals["complete"]
    f = totals["fallback"]
    assert totals["allocated"] == m - f + totals["lost"] + totals["idle"]
    d = depths(freq[0])
    avg = sum(v * x for v, x in zip(freq[1], d)) / sum(freq[1])
    # Hypothetical 10-bit index (two bytes), seven-bit chains.
    return dict(
        mode=mode,
        counts=totals,
        per_completed={
            k: round(totals[k] / m, 6)
            for k in ("requests", "bytes", "latency_us", "journal_bytes", "fallback")
        },
        stateful_recovery=totals["recovered_compact"] / totals["recoveries"],
        witness=(485 * (m - f) + 5777 * f) / m,
        held_out_path=avg,
        max_depth=max(d),
        auth_saving_bytes=16 * (10 - avg),
    )


if __name__ == "__main__":
    wallets, counts = workload()
    emit(
        "leases.json",
        dict(
            controls=controls(),
            wallets=len(wallets),
            events=counts,
            projected_cache_bytes=16 * 2047 + 165,
            endpoint_steps=1024 * 19 * 127,
            rows=[
                simulate(wallets, x)
                for x in (
                    "1",
                    "4",
                    "16",
                    "64",
                    "256",
                    "1024",
                    "adaptive",
                    "batch",
                    "hybrid",
                )
            ],
        ),
    )
