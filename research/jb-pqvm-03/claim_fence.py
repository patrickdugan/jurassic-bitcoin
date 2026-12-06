"""Defensive public-artifact journal for a fixed claim domain.

This is a custody-side prototype, not Bitcoin enforcement or a signer.
The caller must independently retain authenticated checkpoints and refuse
to authorize external work until the reservation checkpoint is durable.
"""
from dataclasses import dataclass
import hashlib
import json
import sqlite3


class FenceError(ValueError):
    pass


@dataclass(frozen=True)
class Checkpoint:
    seq: int
    digest: str


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def hash_event(deployment, previous, event):
    return hashlib.sha256(b"PQVM03/journal/v1\x00" +
                          canonical([deployment, previous, event])).hexdigest()


def identifier(value):
    if not isinstance(value, str) or not value or len(value) > 256:
        raise FenceError("invalid identifier")
    return value


def digest(value):
    if not isinstance(value, str) or len(value) != 64 or any(
        c not in "0123456789abcdef" for c in value
    ):
        raise FenceError("expected lowercase SHA256 identifier")
    return value


class ClaimFence:
    def __init__(self, path, deployment):
        self.deployment = identifier(deployment)
        self.genesis = Checkpoint(0, hash_event(deployment, "", {"kind": "genesis"}))
        self.db = sqlite3.connect(path, timeout=15, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS journal ("
                        "seq INTEGER PRIMARY KEY, payload TEXT NOT NULL, "
                        "digest TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS metadata ("
                        "name TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.db.execute("INSERT OR IGNORE INTO metadata VALUES ('deployment', ?)",
                        (self.deployment,))
        stored = self.db.execute(
            "SELECT value FROM metadata WHERE name='deployment'").fetchone()
        if stored != (self.deployment,):
            self.close()
            raise FenceError("deployment mismatch")

    def close(self):
        self.db.close()

    @staticmethod
    def _apply(states, e, seq):
        kind, domain = e["kind"], e["domain"]
        identifier(domain)
        if kind == "register":
            if domain in states:
                raise FenceError("duplicate domain")
            states[domain] = {"claim": digest(e["claim"]),
                              "successor": digest(e["successor"]),
                              "registered": seq}
            return
        if domain not in states:
            raise FenceError("unregistered domain")
        s = states[domain]
        if kind == "reserve":
            if "reserved" in s or e["claim"] != s["claim"]:
                raise FenceError("reservation conflict")
            s["reserved"] = seq
        elif kind == "seal":
            if "reserved" not in s or "sealed" in s:
                raise FenceError("invalid seal transition")
            s["artifact"] = digest(e["artifact"])
            s["sealed"] = seq
        elif kind == "release":
            if "sealed" not in s or "released" in s:
                raise FenceError("invalid disclosure transition")
            s["audience"] = identifier(e["audience"])
            s["released"] = seq
        elif kind == "chain":
            if "released" not in s:
                raise FenceError("unreleased domain")
            s["block"] = None if e["block"] is None else digest(e["block"])
        else:
            raise FenceError("unknown event")

    def _read(self, anchor):
        if not isinstance(anchor, Checkpoint):
            raise FenceError("external checkpoint required")
        states, hashes = {}, [self.genesis.digest]
        for seq, payload, stored_hash in self.db.execute(
                "SELECT seq,payload,digest FROM journal ORDER BY seq"):
            if seq != len(hashes):
                raise FenceError("journal sequence gap")
            event = json.loads(payload)
            computed = hash_event(self.deployment, hashes[-1], event)
            if computed != stored_hash or canonical(event).decode() != payload:
                raise FenceError("journal integrity failure")
            self._apply(states, event, seq)
            hashes.append(stored_hash)
        if not 0 <= anchor.seq < len(hashes) or hashes[anchor.seq] != anchor.digest:
            raise FenceError("independent checkpoint mismatch")
        return states, Checkpoint(len(hashes) - 1, hashes[-1])

    def _transaction(self, anchor, callback):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            states, head = self._read(anchor)
            result, event = callback(states)
            if event is not None:
                seq = head.seq + 1
                self._apply(states, event, seq)
                h = hash_event(self.deployment, head.digest, event)
                self.db.execute("INSERT INTO journal VALUES (?,?,?)",
                                (seq, canonical(event).decode(), h))
                head = Checkpoint(seq, h)
            self.db.execute("COMMIT")
            return result, head
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    @staticmethod
    def _state(states, domain):
        try:
            return states[domain]
        except KeyError as e:
            raise FenceError("unregistered domain") from e

    @staticmethod
    def _covered(anchor, state, field):
        if field not in state or anchor.seq < state[field]:
            raise FenceError("required transition is not independently anchored")

    def inspect(self, domain, anchor):
        return self._transaction(anchor, lambda s: (dict(self._state(s, domain)), None))

    def register(self, domain, claim, successor, anchor):
        identifier(domain)
        digest(claim)
        digest(successor)
        def step(states):
            if domain in states:
                s = states[domain]
                if (s["claim"], s["successor"]) != (claim, successor):
                    raise FenceError("domain cannot change identity")
                return False, None
            return True, {"kind": "register", "domain": domain,
                          "claim": claim, "successor": successor}
        return self._transaction(anchor, step)

    def reserve(self, domain, claim, anchor):
        digest(claim)
        def step(states):
            s = self._state(states, domain)
            self._covered(anchor, s, "registered")
            if claim != s["claim"]:
                raise FenceError("claim mismatch")
            if "reserved" in s:
                return False, None
            return True, {"kind": "reserve", "domain": domain, "claim": claim}
        # A true result records the sole reservation. Persist the returned
        # checkpoint independently BEFORE any external authorization work.
        # A crash before an artifact is sealed freezes the domain.
        return self._transaction(anchor, step)

    def seal(self, domain, artifact_digest, anchor):
        digest(artifact_digest)
        def step(states):
            s = self._state(states, domain)
            self._covered(anchor, s, "reserved")
            if "sealed" in s:
                if s["artifact"] != artifact_digest:
                    raise FenceError("artifact replacement forbidden")
                return False, None
            return True, {"kind": "seal", "domain": domain, "artifact": artifact_digest}
        return self._transaction(anchor, step)

    def release(self, domain, audience, anchor):
        identifier(audience)
        def step(states):
            s = self._state(states, domain)
            self._covered(anchor, s, "sealed")
            if "released" in s:
                if s["audience"] != audience:
                    raise FenceError("first audience cannot change")
                return False, None
            return True, {"kind": "release", "domain": domain, "audience": audience}
        # Release records intent. The actual bytes may be handed out only
        # after replay verifies an independently retained release checkpoint.
        return self._transaction(anchor, step)

    def replay(self, domain, artifact, audience, anchor):
        observed = hashlib.sha256(artifact).hexdigest()
        def step(states):
            s = self._state(states, domain)
            self._covered(anchor, s, "released")
            if observed != s["artifact"] or audience != s["audience"]:
                raise FenceError("artifact or audience mismatch")
            return observed, None
        return self._transaction(anchor, step)

    def note_chain(self, domain, block, anchor):
        if block is not None:
            digest(block)
        def step(states):
            s = self._state(states, domain)
            self._covered(anchor, s, "released")
            if s.get("block") == block:
                return False, None
            return True, {"kind": "chain", "domain": domain, "block": block}
        return self._transaction(anchor, step)
