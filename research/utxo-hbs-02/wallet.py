"""Real SHRINCS research signer with SQLite reservations and cached retries.

Fixture seeds are public. Snapshot rollback defeats a database-only ledger.
Hardware protection, malicious signer software and physical power loss are untested.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
from functools import lru_cache
import hashlib
import importlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import uuid

PIN = "4a01ad55578d83931ffa4b29f6a8931691725a12"
CTX = b"UTXO-HBS-02 synthetic intents v1"


class PendingIntent(RuntimeError):
    pass


class StaleClaim(RuntimeError):
    pass


class StateCorruption(RuntimeError):
    pass


def load_reference(upstream):
    root = Path(upstream).resolve()
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()
    if git("rev-parse", "HEAD") != PIN or git("status", "--porcelain"):
        raise ValueError("SHRINCS checkout must be clean and match the pinned revision")
    sys.dont_write_bytecode = True
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    module = importlib.import_module("impl.shrincs")
    if Path(module.__file__).resolve() != root / "impl/shrincs.py":
        raise ValueError("unexpected SHRINCS module")
    return module


@dataclass(frozen=True)
class FixtureKey:
    secret_key: bytes
    public_key: bytes
    capacity: int
    shape: str
    depth: int

    @property
    def key_id(self):
        return hashlib.sha256(b"UTXO-HBS-02/SHRINCS-v0.2.0/key\x00" + self.public_key).hexdigest()

    @property
    def structure(self):
        return bytes([1 if self.shape == "balanced" else 0, self.depth])


def make_fixture_key(upstream, label="primary", shape="balanced", depth=4):
    s = load_reference(upstream)
    if shape not in ("balanced", "unbalanced") or not 1 <= depth <= 16:
        raise ValueError("unsupported fixture shape or depth")
    flag = s.FXMSS_SHAPE_BALANCED if shape == "balanced" else s.FXMSS_SHAPE_UNBALANCED
    seed = hashlib.shake_256(b"UTXO-HBS-02 PUBLIC FIXTURE " + label.encode()
                            + bytes([flag, depth])).digest(48)
    pair = s.shrincs_keygen(seed, bytes([flag, depth]))
    if isinstance(pair, s.Err):
        raise RuntimeError("fixture key generation failed")
    sk, pk = pair
    return FixtureKey(sk, pk, 2 ** depth if shape == "balanced" else depth + 1, shape, depth)


def canonical_intent(intent):
    return json.dumps(intent, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def intent_digest(intent):
    return hashlib.sha256(b"UTXO-HBS-02/intent\x00" + canonical_intent(intent)).digest()


def example_intent(attempt=0, outpoint="fixture-funding:0"):
    return {"network": "synthetic-only", "outpoint": outpoint, "input_sats": 100000,
            "version": 2, "sequence": 0xfffffffd, "locktime": 0,
            "outputs": [[10000, "recipient-root"], [89000 - attempt, "successor-root"]]}


class SHRINCSBackend:
    def __init__(self, upstream, key):
        self.s, self.key = load_reference(upstream), key
        expected_capacity = 2 ** key.depth if key.shape == "balanced" else key.depth + 1
        if (key.shape not in ("balanced", "unbalanced") or key.capacity != expected_capacity
                or key.secret_key[64:66] != key.structure
                or self.s.shrincs_pubkey_from_seckey(key.secret_key) != key.public_key):
            raise ValueError("fixture key metadata mismatch")
        validate_key_material(str(Path(upstream).resolve()), key)

    def sign(self, digest, counter):
        sig = self.s.shrincs_sign(digest, CTX, self.key.secret_key, counter, None)
        if isinstance(sig, self.s.Err):
            raise RuntimeError("reference signing failed")
        return sig

    def verify(self, digest, signature):
        return self.s.shrincs_verify(digest, signature, CTX, self.key.public_key)


@lru_cache(maxsize=32)
def validate_key_material(upstream, key):
    """Validate stored roots before any signing, including imported fixture keys."""
    s = load_reference(upstream)
    rebuilt = s.shrincs_keygen(key.secret_key[:48], key.structure)
    if isinstance(rebuilt, s.Err) or rebuilt != (key.secret_key, key.public_key):
        raise ValueError("secret-key roots do not match seed and tree structure")


@dataclass(frozen=True)
class Claim:
    claim_id: str
    key_id: str
    digest: bytes
    counter: int | None
    mode: str
    signature: bytes | None = None


@dataclass(frozen=True)
class Authorization:
    digest: bytes
    signature: bytes
    counter: int | None
    mode: str
    cached: bool


class SQLiteLedger:
    """Atomic reservations under an intact DB; a restored DB can reuse counters."""
    def __init__(self, path):
        self.path = str(Path(path).resolve())
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS keys (
                  key_id TEXT PRIMARY KEY, public_key BLOB NOT NULL, structure BLOB NOT NULL,
                  capacity INTEGER NOT NULL, next_counter INTEGER NOT NULL DEFAULT 0,
                  fast_disabled INTEGER NOT NULL DEFAULT 0,
                  CHECK(next_counter >= 0 AND next_counter <= capacity));
                CREATE TABLE IF NOT EXISTS claims (
                  claim_id TEXT PRIMARY KEY, key_id TEXT NOT NULL, digest BLOB NOT NULL,
                  counter INTEGER, mode TEXT NOT NULL, status TEXT NOT NULL,
                  signature BLOB, UNIQUE(key_id,counter));
                CREATE TABLE IF NOT EXISTS intents (
                  key_id TEXT NOT NULL, digest BLOB NOT NULL, claim_id TEXT NOT NULL,
                  PRIMARY KEY(key_id,digest));
            """)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA busy_timeout=30000")
        try:
            with db:
                yield db
        finally:
            db.close()

    def register_key(self, key):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._register(db, key)
            db.commit()

    @staticmethod
    def _register(db, key):
        db.execute("INSERT OR IGNORE INTO keys(key_id,public_key,structure,capacity) VALUES (?,?,?,?)",
                   (key.key_id, key.public_key, key.structure, key.capacity))
        found = db.execute("SELECT public_key,structure,capacity FROM keys WHERE key_id=?",
                           (key.key_id,)).fetchone()
        if found != (key.public_key, key.structure, key.capacity):
            raise StateCorruption("key metadata mismatch")

    def reserve(self, key, digest, trusted_state=True):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._register(db, key)
            if not trusted_state:
                db.execute("UPDATE keys SET fast_disabled=1 WHERE key_id=?", (key.key_id,))
            row = db.execute("""SELECT c.claim_id,c.counter,c.mode,c.status,c.signature
                FROM intents i JOIN claims c ON i.claim_id=c.claim_id
                WHERE i.key_id=? AND i.digest=?""", (key.key_id, digest)).fetchone()
            if row and row[3] == "pending":
                db.commit()
                raise PendingIntent("pending request must finish or be explicitly abandoned")
            if row and row[3] == "complete":
                db.commit()
                if not isinstance(row[4], bytes) or not row[4]:
                    raise StateCorruption("completed claim has no valid cached byte string")
                return Claim(row[0], key.key_id, digest, row[1], row[2], row[4])
            counter, capacity, disabled = db.execute(
                "SELECT next_counter,capacity,fast_disabled FROM keys WHERE key_id=?",
                (key.key_id,)).fetchone()
            mode = "stateful" if not disabled and counter < capacity else "stateless"
            if mode == "stateful":
                db.execute("UPDATE keys SET next_counter=next_counter+1 WHERE key_id=?", (key.key_id,))
            else:
                counter = None
            claim_id = uuid.uuid4().hex
            db.execute("INSERT INTO claims VALUES (?,?,?,?,?,'pending',NULL)",
                       (claim_id, key.key_id, digest, counter, mode))
            db.execute("INSERT OR REPLACE INTO intents VALUES (?,?,?)", (key.key_id, digest, claim_id))
            db.commit()
            return Claim(claim_id, key.key_id, digest, counter, mode)

    def finish(self, claim, signature):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT key_id,digest,counter,mode,status FROM claims WHERE claim_id=?",
                             (claim.claim_id,)).fetchone()
            expected = (claim.key_id, claim.digest, claim.counter, claim.mode, "pending")
            current = db.execute("SELECT claim_id FROM intents WHERE key_id=? AND digest=?",
                                 (claim.key_id, claim.digest)).fetchone()
            if row != expected or current != (claim.claim_id,):
                raise StaleClaim("claim abandoned, replaced, or already completed")
            db.execute("UPDATE claims SET signature=?,status='complete' WHERE claim_id=?",
                       (signature, claim.claim_id))
            db.commit()

    def abandon_pending(self, key_id, digest):
        """Operator recovery action; consumed stateful counters stay consumed."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT claim_id FROM intents WHERE key_id=? AND digest=?",
                             (key_id, digest)).fetchone()
            changed = 0 if row is None else db.execute(
                "UPDATE claims SET status='abandoned' WHERE claim_id=? AND status='pending'",
                row).rowcount
            db.commit()
            return bool(changed)

    def state(self, key_id):
        with self.connect() as db:
            row = db.execute("SELECT next_counter,capacity,fast_disabled FROM keys WHERE key_id=?",
                             (key_id,)).fetchone()
            return {"next_counter": row[0], "capacity": row[1], "fast_disabled": bool(row[2])}

    def claims(self, key_id):
        with self.connect() as db:
            return db.execute("SELECT counter,mode,status FROM claims WHERE key_id=? ORDER BY counter",
                              (key_id,)).fetchall()

    def snapshot(self, destination):
        with self.connect() as source, sqlite3.connect(str(destination)) as dest:
            source.backup(dest)

    @contextmanager
    def signing_lock(self, key_id):
        """POSIX advisory lock: one live DB path and trusted cooperating callers."""
        with open(self.path + "." + key_id + ".lock", "a+b") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


class Wallet:
    def __init__(self, backend, ledger):
        self.backend, self.ledger = backend, ledger
        ledger.register_key(backend.key)

    def sign_intent(self, intent, trusted_state=True, hook=None):
        with self.ledger.signing_lock(self.backend.key.key_id):
            return self._sign_intent(intent, trusted_state, hook)

    def _sign_intent(self, intent, trusted_state=True, hook=None):
        digest = intent_digest(intent)
        claim = self.ledger.reserve(self.backend.key, digest, trusted_state)
        if claim.signature is not None:
            if not self.backend.verify(digest, claim.signature):
                raise StateCorruption("cached signature failed verification")
            return Authorization(digest, claim.signature, claim.counter, claim.mode, True)
        if hook:
            hook("after_reserve", claim)
        signature = self.backend.sign(digest, claim.counter)
        if not self.backend.verify(digest, signature):
            raise StateCorruption("generated signature failed verification")
        if hook:
            hook("after_sign", claim)
        self.ledger.finish(claim, signature)
        if hook:
            hook("after_cache", claim)
        return Authorization(digest, signature, claim.counter, claim.mode, False)
