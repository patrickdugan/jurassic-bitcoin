import os, sqlite3, subprocess, sys, tempfile, unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from disclosure_ledger import Ledger, Denied, create

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name)/'state.db'
        create(self.path); self.l=Ledger(self.path)
        self.cs=[bytes([i])*20 for i in range(1,5)]
        self.p=self.l.register('contract:A:outpoint0',self.cs)
    def tearDown(self): self.l.close();self.tmp.cleanup()
    def restart(self): self.l.close();self.l=Ledger(self.path)
    def test_replay(self):
        self.assertEqual(self.l.reserve(self.p,b'parent-A'),'reserved')
        self.assertEqual(self.l.reserve(self.p,b'parent-A'),'exact-replay')
    def test_replacement(self):
        self.l.reserve(self.p,b'A')
        with self.assertRaises(Denied):self.l.reserve(self.p,b'B')
    def test_reorg_abort_restart(self):
        self.l.reserve(self.p,b'A')
        for k in ('confirmed','reorg','aborted'):self.l.chain_event(self.p,k)
        self.restart();self.assertEqual(self.l.reserve(self.p,b'A'),'exact-replay')
        with self.assertRaises(Denied):self.l.reserve(self.p,b'B')
    def test_crash_after_commit(self):
        code='from disclosure_ledger import Ledger; import os,sys; l=Ledger(sys.argv[1]); l.reserve(sys.argv[2],b"A"); os._exit(7)'
        r=subprocess.run([sys.executable,'-c',code,str(self.path),self.p],cwd=Path(__file__).parent)
        self.assertEqual(r.returncode,7);self.restart()
        self.assertEqual(self.l.reserve(self.p,b'A'),'exact-replay')
        with self.assertRaises(Denied):self.l.reserve(self.p,b'B')
    def test_crash_before_commit(self):
        code='from disclosure_ledger import Ledger; import os,sys; l=Ledger(sys.argv[1]); l.db.execute("BEGIN IMMEDIATE"); l.db.execute("UPDATE pools SET intent=? WHERE id=?",("uncommitted",sys.argv[2])); os._exit(8)'
        r=subprocess.run([sys.executable,'-c',code,str(self.path),self.p],cwd=Path(__file__).parent)
        self.assertEqual(r.returncode,8);self.restart()
        self.assertEqual(self.l.reserve(self.p,b'A'),'reserved')
    def test_concurrent(self):
        def go(x):
            l=Ledger(self.path)
            try:return l.reserve(self.p,x)
            except Denied:return 'denied'
            finally:l.close()
        with ThreadPoolExecutor(2) as e:r=list(e.map(go,[b'A',b'B']))
        self.assertCountEqual(r,['reserved','denied'])
    def test_cpfp(self):
        with self.assertRaises(Denied):self.l.cpfp(self.p,b'A',b'child')
        self.l.reserve(self.p,b'A');self.l.cpfp(self.p,b'A',b'child1');self.l.cpfp(self.p,b'A',b'child2')
        with self.assertRaises(Denied):self.l.cpfp(self.p,b'B',b'child')
        self.assertEqual(self.l.reserve(self.p,b'A'),'exact-replay')
    def test_distinct_observation_quarantines(self):
        self.l.reserve(self.p,b'A');self.assertEqual(self.l.observe(self.p,b'A'),'matched')
        self.assertEqual(self.l.observe(self.p,b'B'),'quarantined');self.restart()
        with self.assertRaises(Denied):self.l.reserve(self.p,b'A')
        with self.assertRaises(Denied):self.l.cpfp(self.p,b'A',b'child')
    def test_unreserved_observation(self):
        self.assertEqual(self.l.observe(self.p,b'A'),'quarantined')
        with self.assertRaises(Denied):self.l.reserve(self.p,b'A')
    def test_scope_and_pool_reuse(self):
        self.assertEqual(self.l.register('contract:A:outpoint0',self.cs),self.p)
        with self.assertRaises(Denied):self.l.register('contract:A:outpoint0',reversed(self.cs))
        with self.assertRaises(Denied):self.l.register('contract:B:outpoint0',self.cs)
        with self.assertRaises(Denied):self.l.register('contract:B:outpoint0',[self.cs[0],b'x'*20])
        with self.assertRaises(Denied):self.l.register('contract:A:outpoint0',[b'x'*20])
        p2=self.l.register('contract:B:outpoint0',[b'x'*20,b'y'*20]);self.assertNotEqual(p2,self.p)
        self.l.reserve(self.p,b'A');self.assertEqual(self.l.reserve(p2,b'B'),'reserved')
    def test_missing_and_corrupt(self):
        with self.assertRaises(sqlite3.Error):Ledger(Path(self.tmp.name)/'absent.db')
        p=Path(self.tmp.name)/'empty.db';p.touch()
        with self.assertRaises(Denied):Ledger(p)
        p.write_bytes(b'broken'*100)
        with self.assertRaises((sqlite3.Error,Denied)):Ledger(p)
    def test_provisioning_no_overwrite(self):
        with self.assertRaises(FileExistsError):create(self.path)
    def test_unknown_pool(self):
        with self.assertRaises(Denied):self.l.reserve('unknown',b'A')
    def test_no_raw_witness_in_db(self):
        raw=b'synthetic-private-buffer-'+b'X'*128
        self.l.reserve(self.p,raw);self.l.observe(self.p,raw)
        self.assertNotIn(raw,self.path.read_bytes())
    def test_backup_rollback_limit(self):
        backup=Path(self.tmp.name)/'old.db';db=sqlite3.connect(backup)
        self.l.db.backup(db);db.close();self.l.reserve(self.p,b'A')
        stale=Ledger(backup)
        try:self.assertEqual(stale.reserve(self.p,b'B'),'reserved')
        finally:stale.close()

if __name__=='__main__':unittest.main(verbosity=2)
