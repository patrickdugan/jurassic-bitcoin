"""Research-only SQLite release gate; caller must mediate every witness egress."""
import hashlib
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

APP_ID = 0x50515342
SCHEMA = """
CREATE TABLE pools(id TEXT PRIMARY KEY, scope TEXT UNIQUE NOT NULL,
  intent TEXT, quarantined INTEGER NOT NULL DEFAULT 0 CHECK(quarantined IN (0,1)));
CREATE TABLE commitments(c BLOB PRIMARY KEY, pool TEXT NOT NULL REFERENCES pools(id));
CREATE TABLE events(seq INTEGER PRIMARY KEY, pool TEXT NOT NULL REFERENCES pools(id),
  kind TEXT NOT NULL, digest TEXT);
"""

class Denied(Exception):
    pass

def fingerprint(raw):
    if not isinstance(raw, bytes) or not raw:
        raise Denied('expected nonempty canonical bytes')
    return hashlib.sha256(b'PQSB06E/witness/v1\0'+raw).hexdigest()

def create(path):
    # Separate provisioning API: never silently create a lost ledger on restart.
    fd = os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600)
    os.close(fd)
    db = sqlite3.connect(path, isolation_level=None)
    try:
        db.execute('PRAGMA synchronous=FULL')
        db.executescript('BEGIN IMMEDIATE;'+SCHEMA+
                         f'PRAGMA application_id={APP_ID}; PRAGMA user_version=1; COMMIT;')
    finally:
        db.close()

class Ledger:
    def __init__(self, path):
        self.db = sqlite3.connect(Path(path).resolve().as_uri()+'?mode=rw',
                                  uri=True, isolation_level=None, timeout=10)
        try:
            self.db.execute('PRAGMA foreign_keys=ON')
            self.db.execute('PRAGMA synchronous=FULL')
            if (self.db.execute('PRAGMA application_id').fetchone()[0] != APP_ID or
                self.db.execute('PRAGMA user_version').fetchone()[0] != 1 or
                self.db.execute('PRAGMA quick_check').fetchall() != [('ok',)]):
                raise Denied('unrecognized or damaged ledger')
            self.db.execute('SELECT id, scope, intent, quarantined FROM pools LIMIT 0')
            self.db.execute('SELECT c,pool FROM commitments LIMIT 0')
            self.db.execute('SELECT seq,pool,kind,digest FROM events LIMIT 0')
        except BaseException:
            self.db.close()
            raise
    def close(self):
        self.db.close()
    @contextmanager
    def atomic(self):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            yield
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise
    def event(self,pool,kind,digest=None):
        self.db.execute('INSERT INTO events(pool,kind,digest) VALUES(?,?,?)',(pool,kind,digest))
    def state(self,pool):
        row=self.db.execute('SELECT intent,quarantined FROM pools WHERE id=?',(pool,)).fetchone()
        if row is None: raise Denied('unknown pool')
        return row
    def register(self,scope,commitments):
        # Only public HASH160 commitments; global uniqueness catches partial reuse.
        cs=list(commitments)
        if (not isinstance(scope,str) or not scope or not cs or
            any(not isinstance(c,bytes) or len(c)!=20 for c in cs) or len(set(cs))!=len(cs)):
            raise Denied('invalid registration')
        pid=hashlib.sha256(b'PQSB06E/pool/v1\0'+b''.join(cs)).hexdigest()
        try:
            with self.atomic():
                old=self.db.execute('SELECT id FROM pools WHERE scope=?',(scope,)).fetchone()
                if old:
                    if old[0]!=pid: raise Denied('scope already bound')
                    return pid
                self.db.execute('INSERT INTO pools(id,scope) VALUES(?,?)',(pid,scope))
                self.db.executemany('INSERT INTO commitments(c,pool) VALUES(?,?)',[(c,pid) for c in cs])
                self.event(pid,'register')
        except sqlite3.IntegrityError as e:
            raise Denied('commitment or pool already used') from e
        return pid
    def reserve(self,pool,canonical_parent):
        """Call before bytes leave trusted memory. Commit before returning permit."""
        d=fingerprint(canonical_parent)
        with self.atomic():
            old,bad=self.state(pool)
            if bad:raise Denied('quarantined pool')
            if old is not None and old!=d:raise Denied('different parent already reserved')
            if old is None:
                self.db.execute('UPDATE pools SET intent=? WHERE id=?',(d,pool))
                self.event(pool,'reserve',d)
                return 'reserved'
            return 'exact-replay'
    def observe(self,pool,canonical_parent):
        """An externally observed distinct or unreserved release permanently quarantines."""
        d=fingerprint(canonical_parent)
        with self.atomic():
            old,bad=self.state(pool)
            if bad or old!=d:
                self.db.execute('UPDATE pools SET quarantined=1 WHERE id=?',(pool,))
                self.event(pool,'conflict',d)
                return 'quarantined'
            self.event(pool,'observed',d)
            return 'matched'
    def chain_event(self,pool,kind):
        if kind not in ('confirmed','reorg','aborted'):raise Denied('unknown chain event')
        with self.atomic():
            self.state(pool);self.event(pool,kind)
    def cpfp(self,pool,canonical_parent,child):
        """Metadata gate only; caller must verify child spends the actual fee anchor."""
        d=fingerprint(canonical_parent);c=fingerprint(child)
        with self.atomic():
            old,bad=self.state(pool)
            if bad or old!=d:raise Denied('parent not authorized')
            self.event(pool,'cpfp',c)
