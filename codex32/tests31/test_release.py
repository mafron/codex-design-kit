"""Regression checks for per-attempt publication and cross-case evidence binding."""
from copy import deepcopy
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest

from audit import audit,checked_cases,read
from conformance.comparison import ROOT,assess,binding
from conformance.identity import CODES,new_id
from conformance.publication import Attempt,archive_flat,file_sha
from conformance.runner import run
from mutation.campaign import history
from tests31 import test_integration

NATIVE=None


def invoke(out,config=None,extra=()):
    cmd=[sys.executable,'-B','run.py','--out',str(out)]
    if NATIVE:
        cmd+=['--v3-root',str(NATIVE)]
    if config is not None:
        path=out.parent/'config.json'
        path.write_text(json.dumps(config),encoding='utf-8')
        cmd+=['--history',str(path)]
    return subprocess.run(cmd+list(extra),cwd=ROOT,capture_output=True,text=True)


class Publication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.out=Path(tmp.name)/'reports'
        r=invoke(cls.out)
        if r.returncode:
            raise AssertionError(r.stdout+r.stderr)
        cls.first=read(cls.out/'latest.json')
        cls.original=cls.out/cls.first['summary']
        cls.before={p.name:file_sha(p) for p in cls.original.parent.iterdir()}
        cls.audit=audit(cls.out)
        cls.stops=[]
        for rules in ([],[{'id':'LOCK','trigger':{'phase':'granted'},'freeze':['address']}]):
            process=invoke(cls.out,rules)
            pointer=read(cls.out/'latest.json')
            summary=read(cls.out/'summary.json')
            html=(cls.out/'review.html').read_text(encoding='utf-8')
            cls.stops.append((process,pointer,summary,html,audit(cls.out),read(cls.out/'latest-success.json')))

    def test_succeeded(self):
        self.assertEqual(self.first['status'],'PASS')
        self.assertEqual(self.audit['cases'],70)
        self.assertEqual(self.audit['replay'],'MATCH')

    def test_invalid_history_after_success(self):
        p,ptr,summary,html,a,last=self.stops[0]
        self.assertEqual(p.returncode,2)
        self.assertEqual(summary['code'],'INVALID_HISTORY_CONFIGURATION')
        self.assertEqual(a['status'],'BLOCKED')
        self.assertEqual(last,self.first)

    def test_mismatch_after_success(self):
        p,ptr,summary,html,a,last=self.stops[1]
        self.assertEqual(p.returncode,2)
        self.assertEqual(summary['code'],'DIFFERENTIAL_MISMATCH')
        self.assertEqual(a['status'],'BLOCKED')
        self.assertEqual(last,self.first)

    def test_no_stale_html(self):
        for _,ptr,s,html,_,_ in self.stops:
            self.assertIn(ptr['run_id'],html)
            self.assertIn(s['code'],html)
            self.assertNotIn('PASS_IMPLEMENTATION',html)
            self.assertEqual(html,(self.out/ptr['review']).read_text(encoding='utf-8'))

    def test_unique_ids(self):
        self.assertEqual(len({self.first['run_id'],*(x[1]['run_id'] for x in self.stops)}),3)

    def test_not_run(self):
        self.assertFalse((self.out/'correct.json').exists())
        for _,ptr,s,_,_,_ in self.stops:
            self.assertEqual(s['implementation'],'NOT_RUN')
            self.assertFalse((self.out/ptr['summary']).with_name('correct.json').exists())

    def test_past_preserved(self):
        self.assertEqual({p.name:file_sha(p) for p in self.original.parent.iterdir()},self.before)
        self.assertEqual(audit(self.out,'latest-success.json'),self.audit)

    def test_interrupted_attempt(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            a=Attempt(root)
            self.assertEqual(read(root/'summary.json')['code'],'IN_PROGRESS')
            self.assertFalse(read(root/'latest.json')['final'])
            self.assertFalse((root/'latest-success.json').exists())
            self.assertRaisesRegex(ValueError,'RUN_NOT_FINISHED',audit,root)
            a.publish(dict(status='FAIL',implementation='EXECUTED'))
            self.assertEqual(read(root/'latest.json')['status'],'FAIL')
            self.assertFalse((root/'latest-success.json').exists())

    def test_backend_error(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'reports'
            p=invoke(out,extra=['--v3-root',str(Path(d)/'missing')])
            self.assertEqual(p.returncode,2)
            self.assertEqual(read(out/'summary.json')['code'],'EXECUTION_ERROR')
            self.assertEqual(audit(out)['status'],'BLOCKED')

    def test_legacy_separation(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)
            (out/'summary.json').write_text('{"integration":"BLOCKED"}')
            (out/'correct.json').write_text('{"mode":"correct","scope":"LOCAL_HTTP_SQLITE","cases":[]}')
            (out/'custom.json').write_text('{}')
            archive_flat(out)
            self.assertEqual(len(list((out/'legacy').glob('*/correct.json'))),1)
            self.assertFalse((out/'correct.json').exists())
            self.assertTrue((out/'custom.json').exists())

    def test_modified_file(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)
            a=Attempt(out)
            a.publish(dict(status='BLOCKED',implementation='NOT_RUN'))
            (a.folder/'review.html').write_text('edited')
            self.assertRaisesRegex(ValueError,'FILE_HASH_MISMATCH',audit,out)


class Identity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original=run('correct',test_integration.BACKEND)
        cls.another=run('correct',test_integration.BACKEND)
        cls.other=run('rollback',test_integration.BACKEND,run_id=cls.original['run_id'])
        cls.plan=binding()

    def by(self,report,suffix='single'):
        return next(t for t in report['cases'] if t['case']['id']=='admin-pending-'+suffix)

    def switch(self,other):
        item=deepcopy(self.by(self.original))
        item['observed']['observation']=other['observed']['observation']
        return {e['code'] for e in assess(item['expected'],item['observed'],self.plan)}

    def test_clock_independent(self):
        self.assertNotEqual(self.original['run_id'],self.another['run_id'])
        def replay(r):
            return checked_cases(r,r['run_id'],'correct',history())
        self.assertEqual(replay(self.original),replay(self.another))

    def test_replay_for_single(self):
        src=self.by(self.original,'replay')
        self.assertEqual(self.by(self.original)['observed']['after'],src['observed']['after'])
        self.assertTrue({'CASE_MISMATCH','SCHEDULE_MISMATCH','OBSERVATION_INCOMPLETE'}<=self.switch(src))

    def test_other_run(self):
        self.assertIn('RUN_MISMATCH',self.switch(self.by(self.another)))

    def test_other_subject(self):
        self.assertIn('SUBJECT_MISMATCH',self.switch(self.by(self.other)))

    def test_wrong_keys(self):
        for field,code in CODES.items():
            x=deepcopy(self.by(self.original))
            x['observed']['observation']['identity'][field]='changed'
            self.assertIn(code,self.switch(x))

    def test_absent_identity(self):
        item=deepcopy(self.by(self.original))
        del item['observed']['observation']['identity']
        self.assertIn('IDENTITY_MISSING',self.switch(item))

    def test_whole_plan_replaced(self):
        r=deepcopy(self.original)
        r['cases'][0]=self.another['cases'][0]
        self.assertRaisesRegex(ValueError,'PLAN_MISMATCH',checked_cases,r,r['run_id'],'correct',history())

    def test_hash_preserves_ledger_binding(self):
        x=deepcopy(self.by(self.original,'replay'))
        x['observed']['observation']['identity']=self.by(self.original)['expected']['identity']
        self.assertIn('OBSERVATION_HASH_MISMATCH',self.switch(x))

    def test_driver_swap(self):
        def driver(case,mode,plan):
            target='admin-pending-replay' if case['id']=='admin-pending-single' else case['id']
            return next(t['observed'] for t in self.original['cases'] if t['case']['id']==target)
        r=run('correct',test_integration.BACKEND,driver,run_id=self.original['run_id'])
        self.assertEqual(r['status'],'BLOCKED')
        self.assertEqual(self.by(r)['status'],'BLOCKED')
