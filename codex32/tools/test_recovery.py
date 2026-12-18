"""Test doubles for the role OS identity and worker only. Ed25519, files, child exit, SQLite are real."""
import tempfile,unittest,os,sys,shutil,secrets,json,subprocess,sqlite3,traceback,contextlib
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import test_roles as f
from core import *
import recovery,lab,worker,actor,witness,drill,offline
from acl import expected

def bind(s):
    s.ask=lambda r,action,d=None:actor.operate(s.base,r,action,d)
    return s

class Site(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=Path(cls.enterClassContext(tempfile.TemporaryDirectory())).resolve()
        cls.seed=cls.temp/'seed'
        cls.seed.mkdir()
        for m,a,fn in [(actor,'identity',lambda *args:None),(actor,'probe',lambda a,b,r:expected(r)),
                       (os,'chown',lambda *args:None),(worker,'launch',f.fixture_launch),
                       (actor,'measurements',lambda:dict(simulation=True)),(lab,'measurements',lambda:dict(simulation=True))]:
            cls.enterClassContext(patch.object(m,a,fn))
        s=bind(lab.Session(cls.seed))
        s.initialize()
        cls.root=s.root
        cls.rid=read(ROOT/'example-rc/public/reports/latest.json')['run_id']
    def setUp(self):
        self.base=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()/'site'
        shutil.copytree(self.seed,self.base)
        self.s=self.resume()
        self.dir=self.base/'transactions'
        self.j=self.dir/'pending.json'
        self.db=self.base/'witness/log.sqlite'
        original=secrets.token_hex
        self.enterContext(patch.object(secrets,'token_hex',lambda n=None:self.rid[4:] if n==16 else original(n)))
    def resume(self):
        s=bind(lab.Session(self.base))
        s.resume(self.root['approver'],self.root['pin'])
        return s
    def counts(self,s,n,pending=False):
        data=recovery.state(s)
        self.assertEqual((data['head']['sequence'],data['permit'] is not None,len(list((self.s.r/'attestations').iterdir()))),(n,pending,n))
    def crash(self,phase,*,recover=False,target=None):
        pid=os.fork()
        if pid==0:
            s=self.resume()
            original=recovery.advance
            request=s.ask
            publish=lab.publish_bytes
            original_write=recovery.write
            def stop(point):
                if point==phase:os._exit(79)
            def hook(*args,**kw):
                original(*args,**kw)
                stop(args[2])
            def ask(r,action,d=None):
                out=request(r,action,d)
                if action!='cancel' or r=='witness':stop('AFTER_'+action.upper())
                return out
            def save(p,x):
                original_write(p,x)
                if p.name.endswith('.cancelled.json'):stop('AFTER_LOCAL')
                if p!=self.j and p.parent==self.dir and x.get('result'):stop('AFTER_SUMMARY')
            def part(p,*args):
                publish(p,*args)
                if p.name=='correct.json':stop('PARTIAL_PUBLIC')
                if p.name=='head.json':stop('AFTER_PUBLIC')
            recovery.advance=hook
            recovery.write=save
            s.ask=ask
            lab.publish_bytes=part
            try:
                if recover:s.recover()
                else:s.issue(target)
            except BaseException:traceback.print_exc()
            os._exit(80)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid,0)[1]),79,phase)
    def sql(self,query,args=()):
        with contextlib.closing(sqlite3.connect(self.db)) as db,db:
            return db.execute(query,args).fetchall()

class Interrupted(Site):
    def run_cut(self,cut,second=None,revoke=False):
        if revoke:self.s.issue()
        self.crash(cut,target=self.rid if revoke else None)
        if second:self.crash(second,recover=True)
        done=self.resume().recover()
        aborted=cut in ('PREFLIGHT_OK','AFTER_BEGIN','RESERVED','AFTER_AUTHORIZE')
        self.assertEqual(done['result'],'ABORTED' if aborted else 'COMPLETED')
        self.assertEqual(self.resume().recover()['result'],'CLEAN')
        self.counts(self.s,int(revoke)+int(not aborted))
        self.assertFalse(self.j.exists())
        if aborted and cut!='PREFLIGHT_OK':
            receipt=read(self.dir/(done['request']+'.cancelled.json'))
            self.assertEqual(done['ticket'],receipt['payload']['ticket'])
            self.assertTrue(done['ticket'])
            self.assertEqual(self.resume().cancellation_audit()['count'],1)

abort=['PREFLIGHT_OK','AFTER_BEGIN','RESERVED','AFTER_AUTHORIZE']
finish=['VERIFIED','AFTER_ISSUE','SIGNED','AFTER_FINISH','REGISTERED','PARTIAL_PUBLIC','AFTER_PUBLIC']
for cut in abort+finish:
    setattr(Interrupted,'test_issue_'+cut,lambda self,c=cut:self.run_cut(c))
    if cut!='PARTIAL_PUBLIC':setattr(Interrupted,'test_revoke_'+cut,lambda self,c=cut:self.run_cut(c,revoke=True))
for cut in abort[1:]:
    for step in ['AFTER_ABANDON','AFTER_CANCEL','AFTER_LOCAL','AFTER_SUMMARY']:
        setattr(Interrupted,'test_twice_'+cut+'_'+step,lambda self,c=cut,s=step:self.run_cut(c,s))
for cut,step in zip(['VERIFIED','SIGNED','AFTER_FINISH','PARTIAL_PUBLIC'],['AFTER_ISSUE','AFTER_FINISH','PARTIAL_PUBLIC','AFTER_PUBLIC']):
    setattr(Interrupted,'test_twice_'+cut,lambda self,c=cut,s=step:self.run_cut(c,s))
if __name__=='__main__':unittest.main(verbosity=2)
