"""PQSB-06F research prototype: separate trusted, append-only release authority.
Linux/Unix synthetic fixtures only. Socket permissions are not adversarial authentication.
"""
import hashlib
import json
import os
import re
import secrets
import socket
import socketserver
import sqlite3
from pathlib import Path
from disclosure_ledger import Denied, fingerprint

APP_ID = 0x50515346
MAX_REQUEST = 65536
TABLES = ('identity', 'pools', 'commitments', 'grants', 'quarantine')
SCHEMA = '''
CREATE TABLE identity(id TEXT PRIMARY KEY);
CREATE TABLE pools(id TEXT PRIMARY KEY, scope TEXT UNIQUE NOT NULL);
CREATE TABLE commitments(c BLOB PRIMARY KEY, pool TEXT NOT NULL REFERENCES pools(id));
CREATE TABLE grants(pool TEXT PRIMARY KEY REFERENCES pools(id), digest TEXT NOT NULL);
CREATE TABLE quarantine(pool TEXT PRIMARY KEY REFERENCES pools(id), digest TEXT NOT NULL);
'''

def digest_ok(s):
    return isinstance(s, str) and re.fullmatch(r'[0-9a-f]{64}', s) is not None

def provision(path):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    db = sqlite3.connect(path, isolation_level=None)
    ident = secrets.token_hex(32)
    try:
        db.execute('PRAGMA synchronous=FULL')
        triggers = ''.join(f"CREATE TRIGGER {t}_{op} BEFORE {op} ON {t} BEGIN SELECT RAISE(ABORT,'append only'); END;" for t in TABLES for op in ('UPDATE', 'DELETE'))
        db.executescript('BEGIN IMMEDIATE;' + SCHEMA + triggers + f'PRAGMA application_id={APP_ID};')
        db.execute('INSERT INTO identity VALUES(?)', (ident,))
        db.execute('COMMIT')
    finally:
        db.close()
    return ident

def open_authority(path):
    db = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=rw', uri=True, isolation_level=None, timeout=5)
    try:
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA synchronous=FULL')
        if db.execute('PRAGMA application_id').fetchone()[0] != APP_ID:
            raise Denied('invalid authority database')
        ids = db.execute('SELECT id FROM identity').fetchall()
        if len(ids) != 1 or not digest_ok(ids[0][0]):
            raise Denied('invalid authority identity')
        return db, ids[0][0]
    except BaseException:
        db.close()
        raise

def execute(db, ident, r):
    if not isinstance(r, dict) or r.get('authority') != ident:
        raise Denied('wrong authority')
    op = r.get('op')
    if op == 'ping':
        return {'authority': ident, 'result': 'ready'}
    db.execute('BEGIN IMMEDIATE')
    try:
        if op == 'register':
            scope, vals = r.get('scope'), r.get('commitments')
            if not isinstance(scope, str) or not 0 < len(scope) <= 512 or not isinstance(vals, list) or not 0 < len(vals) <= 1000:
                raise Denied('invalid registration')
            if any(not isinstance(x,str) or not re.fullmatch(r'[0-9a-f]{40}', x) for x in vals) or len(set(vals)) != len(vals):
                raise Denied('invalid commitments')
            cs = [bytes.fromhex(x) for x in vals]
            pool = hashlib.sha256(b'PQSB06E/pool/v1\0' + b''.join(cs)).hexdigest()
            old = db.execute('SELECT id FROM pools WHERE scope=?', (scope,)).fetchone()
            if old is not None:
                if old[0] != pool: raise Denied('scope already registered')
            else:
                db.execute('INSERT INTO pools VALUES(?,?)', (pool, scope))
                db.executemany('INSERT INTO commitments VALUES(?,?)', [(c,pool) for c in cs])
            result = {'pool':pool}
        elif op in ('grant','observe'):
            pool, digest = r.get('pool'), r.get('digest')
            if not digest_ok(pool) or not digest_ok(digest) or db.execute('SELECT 1 FROM pools WHERE id=?',(pool,)).fetchone() is None:
                raise Denied('unknown pool or invalid digest')
            old = db.execute('SELECT digest FROM grants WHERE pool=?',(pool,)).fetchone()
            bad = db.execute('SELECT 1 FROM quarantine WHERE pool=?',(pool,)).fetchone() is not None
            if op == 'grant':
                if bad: raise Denied('quarantined')
                if old is not None and old[0] != digest: raise Denied('conflicting release')
                if old is None: db.execute('INSERT INTO grants VALUES(?,?)',(pool,digest))
                result = {'pool':pool,'digest':digest,'result':'granted' if old is None else 'exact-replay'}
            else:
                if bad or old is None or old[0] != digest:
                    db.execute('INSERT OR IGNORE INTO quarantine VALUES(?,?)',(pool,digest))
                    status = 'quarantined'
                else: status = 'matched'
                result = {'pool':pool,'digest':digest,'result':status}
        else: raise Denied('unknown operation')
        db.execute('COMMIT')
        return {'authority':ident, **result}
    except BaseException:
        if db.in_transaction: db.execute('ROLLBACK')
        raise

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        try:
            raw = self.rfile.readline(MAX_REQUEST+1)
            if len(raw)>MAX_REQUEST or not raw.endswith(b'\n'): raise Denied('invalid frame')
            db, ident = open_authority(self.server.db_path)
            try: reply=execute(db,ident,json.loads(raw))
            finally: db.close()
        except (Denied, ValueError, sqlite3.Error, OSError):
            reply={'error':'authorization denied or unavailable'}
        try: self.wfile.write(json.dumps(reply).encode()+b'\n')
        except OSError: pass  # grant remains durable even if acknowledgment is lost

class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads=True

def serve(db_path, sock_path):
    db, _ = open_authority(db_path)
    try:
        if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]: raise Denied('damaged authority')
    finally: db.close()
    # Refuse existing socket rather than silently replacing a live endpoint.
    old_umask=os.umask(0o177)
    try: server=Server(str(sock_path),Handler)
    finally: os.umask(old_umask)
    server.db_path=db_path
    with server: server.serve_forever()

class Client:
    def __init__(self, sock_path, authority_id):
        self.path=str(sock_path); self.ident=authority_id
        if not digest_ok(authority_id): raise Denied('invalid pinned identity')
    def request(self, op, **fields):
        raw=json.dumps({'authority':self.ident,'op':op,**fields}, separators=(',',':')).encode()+b'\n'
        if len(raw)>MAX_REQUEST: raise Denied('request too large')
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
                s.settimeout(5);s.connect(self.path);s.sendall(raw)
                with s.makefile('rb') as f: data=f.readline(MAX_REQUEST+1)
            if len(data)>MAX_REQUEST or not data.endswith(b'\n'): raise Denied('invalid acknowledgment')
            r=json.loads(data)
            if not isinstance(r,dict) or 'error' in r or r.get('authority')!=self.ident: raise Denied('authority denied')
            return r
        except (OSError,ValueError) as e: raise Denied('authority unavailable') from e
    def register(self,scope,cs):
        return self.request('register',scope=scope,commitments=[c.hex() for c in cs])['pool']
    def grant(self,pool,digest):
        r=self.request('grant',pool=pool,digest=digest)
        if r.get('pool')!=pool or r.get('digest')!=digest or r.get('result') not in ('granted','exact-replay'): raise Denied('invalid grant')
        return r['result']
    def observe(self,pool,digest):
        r=self.request('observe',pool=pool,digest=digest)
        if r.get('pool')!=pool or r.get('digest')!=digest or r.get('result') not in ('matched','quarantined'): raise Denied('invalid observation')
        return r['result']

class ReleaseGate:
    """Remote grant first, local receipt second; no release without both.
    The caller must control and validate every actual witness egress.
    """
    def __init__(self,local,client): self.local=local;self.client=client
    def register(self,scope,cs):
        cs=list(cs);remote=self.client.register(scope,cs);local=self.local.register(scope,cs)
        if remote!=local: raise Denied('pool disagreement')
        return local
    def authorize(self,pool,parent):
        d=fingerprint(parent)
        self.client.grant(pool,d)   # committed at the independent authority
        return self.local.reserve(pool,parent)  # no release on local disagreement
    def observe(self,pool,parent):
        remote=self.client.observe(pool,fingerprint(parent))
        local=self.local.observe(pool,parent)
        if remote!=local: raise Denied('observation disagreement; reconcile offline')
        return remote

if __name__=='__main__':
    import sys
    if len(sys.argv)==4 and sys.argv[1]=='serve': serve(sys.argv[2],sys.argv[3])
    else: raise SystemExit('usage: disclosure_authority.py serve AUTH_DB SOCKET')
