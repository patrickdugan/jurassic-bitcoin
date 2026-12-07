import hashlib
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from disclosure_ledger import Ledger, Denied, create, fingerprint
from disclosure_authority import Client, ReleaseGate, provision

HERE=Path(__file__).resolve().parent

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='pqf-');self.root=Path(self.tmp.name)
        self.db=self.root/'authority.db';self.sock=self.root/'authority.sock';self.ident=provision(self.db)
        self.localpath=self.root/'local.db';create(self.localpath);self.local=Ledger(self.localpath)
        self.proc=None;self.start()
        self.cs=[bytes([i])*20 for i in range(1,5)];self.scope='synthetic:A:outpoint0'
        self.gate=ReleaseGate(self.local,self.client);self.pool=self.gate.register(self.scope,self.cs)
    def start(self,db=None):
        self.proc=subprocess.Popen([sys.executable,str(HERE/'disclosure_authority.py'),'serve',str(db or self.db),str(self.sock)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.client=Client(self.sock,self.ident)
        for _ in range(200):
            if self.proc.poll() is not None:raise RuntimeError('authority exited')
            try:
                if self.client.request('ping')['result']=='ready':return
            except Denied:time.sleep(.01)
        raise RuntimeError('authority not ready')
    def stop(self):
        if self.proc is not None:
            self.proc.kill();self.proc.wait(timeout=5);self.proc=None
        self.sock.unlink(missing_ok=True)
    def tearDown(self):
        self.local.close();self.stop();self.tmp.cleanup()
    def clone(self,name):
        p=self.root/name;db=sqlite3.connect(p);self.local.db.backup(db);db.close();return p
    def backup_authority(self):
        p=self.root/'stale-authority.db';a=sqlite3.connect(self.db);b=sqlite3.connect(p);a.backup(b);b.close();a.close();return p
    def use(self,path):return Ledger(path)
    def test_exact_replay(self):
        self.assertEqual(self.gate.authorize(self.pool,b'A'),'reserved')
        self.assertEqual(self.gate.authorize(self.pool,b'A'),'exact-replay')
        with self.assertRaises(Denied):self.gate.authorize(self.pool,b'B')
    def test_local_rollback(self):
        p=self.clone('stale.db');self.gate.authorize(self.pool,b'A');l=self.use(p)
        try:
            g=ReleaseGate(l,self.client)
            with self.assertRaises(Denied):g.authorize(self.pool,b'B')
            self.assertEqual(g.authorize(self.pool,b'A'),'reserved')
        finally:l.close()
    def test_concurrent_clones(self):
        paths=[self.clone(f'clone{i}.db') for i in range(8)]
        def go(args):
            i,p=args;l=self.use(p)
            try:
                return i,ReleaseGate(l,self.client).authorize(self.pool,bytes([i+1]))
            except Denied:return i,'denied'
            finally:l.close()
        with ThreadPoolExecutor(8) as e:results=list(e.map(go,enumerate(paths)))
        self.assertEqual(sum(r=='reserved' for _,r in results),1)
        self.assertEqual(sum(r=='denied' for _,r in results),7)
    def test_authority_crash_after_commit(self):
        self.gate.authorize(self.pool,b'A');self.stop();self.start()
        with self.assertRaises(Denied):self.gate.authorize(self.pool,b'B')
        self.assertEqual(self.gate.authorize(self.pool,b'A'),'exact-replay')
    def test_worker_crash_between_commits(self):
        code='import os,sys; from disclosure_authority import Client; from disclosure_ledger import fingerprint; Client(sys.argv[1],sys.argv[2]).grant(sys.argv[3],fingerprint(b"A"));os._exit(17)'
        r=subprocess.run([sys.executable,'-c',code,str(self.sock),self.ident,self.pool],cwd=HERE)
        self.assertEqual(r.returncode,17);self.assertEqual(self.local.state(self.pool),(None,0))
        with self.assertRaises(Denied):self.gate.authorize(self.pool,b'B')
        self.assertEqual(self.gate.authorize(self.pool,b'A'),'reserved')
    def test_worker_crash_after_both_commits(self):
        code='import os,sys;from disclosure_authority import Client,ReleaseGate;from disclosure_ledger import Ledger;ReleaseGate(Ledger(sys.argv[1]),Client(sys.argv[2],sys.argv[3])).authorize(sys.argv[4],b"A");os._exit(19)'
        r=subprocess.run([sys.executable,'-c',code,str(self.localpath),str(self.sock),self.ident,self.pool],cwd=HERE)
        self.assertEqual(r.returncode,19)
        self.assertEqual(self.gate.authorize(self.pool,b'A'),'exact-replay')
        with self.assertRaises(Denied):self.gate.authorize(self.pool,b'B')
    def test_authority_unavailable_even_for_replay(self):
        self.gate.authorize(self.pool,b'A');self.stop()
        with self.assertRaises(Denied):self.gate.authorize(self.pool,b'A')
        with self.assertRaises(Denied):self.gate.authorize(self.pool,b'B')
    def test_local_disagreement(self):
        self.local.reserve(self.pool,b'B')
        with self.assertRaises(Denied):self.gate.authorize(self.pool,b'A')
        with self.assertRaises(Denied):self.gate.authorize(self.pool,b'B')
        self.assertEqual(self.client.grant(self.pool,fingerprint(b'A')),'exact-replay')
    def test_reorg(self):
        self.gate.authorize(self.pool,b'A')
        for k in ('confirmed','reorg','aborted'):self.local.chain_event(self.pool,k)
        self.assertEqual(self.gate.authorize(self.pool,b'A'),'exact-replay')
        with self.assertRaises(Denied):self.gate.authorize(self.pool,b'B')
    def test_quarantine_global(self):
        p=self.clone('clone.db');self.gate.authorize(self.pool,b'A')
        self.assertEqual(self.gate.observe(self.pool,b'B'),'quarantined')
        l=self.use(p)
        try:
            with self.assertRaises(Denied):ReleaseGate(l,self.client).authorize(self.pool,b'A')
        finally:l.close()
    def test_registration_isolation(self):
        self.assertEqual(self.gate.register(self.scope,self.cs),self.pool)
        with self.assertRaises(Denied):self.gate.register('B',[self.cs[0],b'x'*20])
        with self.assertRaises(Denied):self.gate.register(self.scope,[b'x'*20])
        p=self.gate.register('B',[b'x'*20]);self.gate.authorize(self.pool,b'A');self.gate.authorize(p,b'B')
    def test_wrong_identity(self):
        with self.assertRaises(Denied):Client(self.sock,'0'*64).grant(self.pool,fingerprint(b'A'))
    def test_append_only_triggers(self):
        self.gate.authorize(self.pool,b'A');db=sqlite3.connect(self.db)
        try:
            with self.assertRaises(sqlite3.IntegrityError):db.execute('DELETE FROM grants')
            db.rollback()
            with self.assertRaises(sqlite3.IntegrityError):db.execute('UPDATE grants SET digest=?',(fingerprint(b'B'),))
        finally:db.close()
    def test_no_raw_witness(self):
        raw=b'synthetic-raw-witness-'+b'Y'*256;self.gate.authorize(self.pool,raw)
        self.assertNotIn(raw,self.db.read_bytes());self.assertNotIn(raw,self.localpath.read_bytes())
    def test_authority_rollback_negative_control(self):
        stale=self.backup_authority();p=self.clone('stale-local.db');self.gate.authorize(self.pool,b'A');self.stop();self.start(stale)
        l=self.use(p)
        try:self.assertEqual(ReleaseGate(l,self.client).authorize(self.pool,b'B'),'reserved')
        finally:l.close()
    def test_independent_authority_negative_control(self):
        p=self.clone('clone.db');self.gate.authorize(self.pool,b'A');self.stop()
        other=self.root/'other.db';self.ident=provision(other);self.start(other);l=self.use(p)
        try:
            g=ReleaseGate(l,self.client);self.assertEqual(g.register(self.scope,self.cs),self.pool);self.assertEqual(g.authorize(self.pool,b'B'),'reserved')
        finally:l.close()

if __name__=='__main__':unittest.main(verbosity=2)
