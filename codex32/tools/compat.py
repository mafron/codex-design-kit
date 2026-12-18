"""Local regression cases. --rc2-root loads a trusted external test source instead."""
import sys,unittest,shutil,tempfile,importlib.util,argparse
from pathlib import Path
from unittest.mock import patch
R=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(R/'rc'),str(R/'rc2')]
import history
from history import audit_history,digest,inspect_one
from checkpoints import initialize,previous,advance
from core import read,write,entry
from client import setup,publish,live,serving

class Retention(unittest.TestCase):
    def setUp(self):
        self.base=Path(self.enterContext(tempfile.TemporaryDirectory()))/'data'
        shutil.copytree(R/'example-rc',self.base)
        self.r=self.base/'public/reports'
        self.a,self.b=[read(entry(self.r,i))['payload']['run_id'] for i in (1,2)]
        self.old,self.new=[self.r/'runs'/v for v in (self.a,self.b)]
    def audit(self,**kw):
        x=audit_history(self.base,**kw)
        self.assertEqual(x['status'],'BLOCKED')
        return x
    def test_all_140(self):
        x=self.audit()
        self.assertEqual([x[k] for k in ['history_files','history_replay','replay_eligible','matched_runs','verified_files','cases','code']],
                         ['COMPLETE','MATCH',2,2,34,140,'LIVE_WITNESS_REQUIRED'])
    def test_file_only(self):
        x=self.audit(replay=False)
        self.assertEqual((x['history_replay'],x['cases']),('NOT_RUN',0))
    def test_missing_old(self):
        (self.old/'correct.json').unlink()
        x=self.audit()
        self.assertEqual((x['missing_runs'],x['latest_run'],x['cases']),([self.a],'PASS',70))
    def test_missing_latest(self):
        (self.new/'correct.json').unlink()
        x=self.audit()
        self.assertEqual([x[k] for k in ['latest_signed_status','latest_run','history_files','history_replay']],['PASS','BLOCKED','INCOMPLETE','PARTIAL'])
    def test_missing_both(self):
        for p in (self.old,self.new):
            (p/'correct.json').unlink()
        x=self.audit()
        self.assertEqual((x['missing_runs'],x['matched_runs']),([self.a,self.b],0))
    def test_whole_directory(self):
        shutil.rmtree(self.old)
        self.assertEqual(self.audit()['missing_runs'],[self.a])
    def test_manifest(self):
        (self.old/'manifest.json').write_text('{}')
        self.assertEqual(self.audit()['history_files'],'CORRUPT')
    def test_mixed_run(self):
        shutil.copyfile(self.old/'correct.json',self.new/'correct.json')
        self.assertEqual(self.audit()['affected_runs'],[self.b])
    def test_extra(self):
        (self.old/'extra').touch()
        self.assertEqual(self.audit()['history_files'],'CORRUPT')
    def test_extra_dir(self):
        (self.old.parent/'unknown').mkdir()
        x=self.audit()
        self.assertEqual([x[k] for k in ['code','history_files','history_replay','unexpected_runs']],['UNREGISTERED_RUN','CORRUPT','MATCH',['unknown']])
    def test_link(self):
        p=self.old/'correct.json'
        p.replace(self.base/'copy')
        p.symlink_to((self.base/'copy').resolve())
        self.assertEqual(self.audit()['history_files'],'CORRUPT')
    def test_bad_event(self):
        p=entry(self.r,1)
        x=read(p)
        x['signature']='invalid'
        write(p,x)
        self.assertNotEqual(self.audit()['chain_integrity'],'VALID')
    def test_bad_receipt(self):
        write(self.base/'receipt.json',{})
        self.assertEqual(self.audit()['freshness_basis'],'NONE')
    def test_no_pin(self):
        self.assertEqual(self.audit(port=1)['code'],'TRUST_PIN_REQUIRED')
    def test_wrong_pin(self):
        self.assertEqual(self.audit(pin='0'*64)['code'],'UNTRUSTED_POLICY')
    def test_inflight_change(self):
        def swap(*args):
            result=inspect_one(*args)
            if args[1]['run_id']==self.b and args[-1]:
                (self.old/'correct.json').unlink()
            return result
        with patch('history.inspect_one',side_effect=swap):
            self.assertEqual(self.audit()['code'],'FILES_CHANGED_DURING_AUDIT')
    def test_old_pointer(self):
        write(self.r/'latest-success.json',read(entry(self.r,1))['payload']['pointer'])
        self.assertEqual(self.audit()['code'],'STALE_SUCCESS_POINTER')
    def test_replay_fails(self):
        with patch('history.replay_copy',return_value={}):
            self.assertEqual(self.audit()['history_replay'],'MISMATCH')

class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=Path(cls.enterClassContext(tempfile.TemporaryDirectory())).resolve()
        cls.base,cls.old=tmp/'site',tmp/'old'
        cls.t=setup(cls.base)
        cls.pin=digest((cls.base/'trust.json').read_bytes())
        cls.a=publish(cls.base)
        shutil.copytree(cls.base,cls.old)
        cls.b=publish(cls.base)
        cls.port=cls.enterClassContext(serving(cls.base/'witness'))
        cls.oldport=cls.enterClassContext(serving(cls.old/'witness'))
        cls.receipt=live(cls.port,cls.t)[1]
        cls.first=live(cls.oldport,cls.t)[1]
        cls.reports=cls.base/'public/reports'
    def setUp(self):
        self.tmp=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.store=self.tmp/'store'
        initialize(self.store,self.t)
    def audit(self):
        return audit_history(self.base,port=self.port,pin=self.pin,store=self.store)
    def test_live_basis(self):
        x=self.audit()
        self.assertEqual((x['status'],x['freshness_basis']),('PASS','LIVE_WITNESS'))
    def test_checkpoint_basis(self):
        advance(self.store,self.t,self.first,self.reports)
        x=self.audit()
        self.assertEqual((x['freshness_basis'],x['checkpoint']['minimum_sequence'],x['checkpoint']['saved_sequence']),('LIVE_WITNESS_AND_CHECKPOINT',1,2))
    def test_no_downgrade(self):
        advance(self.store,self.t,self.receipt,self.reports)
        with self.assertRaisesRegex(ValueError,'WITNESS_ROLLBACK'):
            advance(self.store,self.t,self.first,self.reports)
    def test_repeated(self):
        for i in range(2):
            self.assertEqual(self.audit()['status'],'PASS')
        self.assertEqual(len(list((self.store/'receipts').iterdir())),1)
    def test_store_rollback(self):
        advance(self.store,self.t,self.receipt,self.reports)
        x=audit_history(self.old,port=self.oldport,pin=self.pin,store=self.store)
        self.assertEqual(x['code'],'WITNESS_ROLLBACK')
    def test_head_only_rollback(self):
        p=self.store/'current.json'
        old=p.read_bytes()
        advance(self.store,self.t,self.receipt,self.reports)
        p.write_bytes(old)
        self.assertEqual(self.audit()['code'],'CHECKPOINT_LOG_MISMATCH')
    def test_checkpoint_deleted(self):
        advance(self.store,self.t,self.receipt,self.reports)
        next((self.store/'receipts').iterdir()).unlink()
        self.assertEqual(self.audit()['status'],'BLOCKED')
    def test_bound_limit(self):
        x=audit_history(self.old,port=self.oldport,pin=self.pin)
        self.assertEqual((x['status'],x['rollback_protection']['witness_store']),('PASS',False))
    def test_blocked_revoked(self):
        base=self.tmp/'copy'
        shutil.copytree(self.base,base)
        publish(base,negative=True)
        publish(base,target=self.a['run_id'],reason='test')
        with serving(base/'witness') as port:
            x=audit_history(base,port=port,pin=self.pin)
        self.assertEqual([x[k] for k in ('status','run_count','history_replay','revocations','cases')],['BLOCKED',3,'MATCH',1,140])

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--rc2-root',type=Path)
    external=p.parse_args().rc2_root
    if not external:
        print('RECONSTRUCTED regression suite / original RC2 NOT RUN',flush=True)
        unittest.main(argv=['compat'],verbosity=2)
    else:
        folder=external.resolve()/'rc2'
        sys.path.append(str(folder))
        spec=importlib.util.spec_from_file_location('original_rc2_tests',folder/'test_all.py')
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cases=[test for name in ('Retention','Live') for test in unittest.defaultTestLoader.loadTestsFromTestCase(getattr(mod,name))
               if test._testMethodName not in {'test_fail_closed','test_isolation_launch_error'}]
        if len(cases)!=27 or sys.modules['history'] is not history or getattr(mod,'audit_history',None) is not audit_history:
            raise RuntimeError('COMPAT_SCOPE_MISMATCH')
        print('EXTERNAL trusted RC2 test source',spec.origin,'auditor',history.__file__)
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(cases)).wasSuccessful())
