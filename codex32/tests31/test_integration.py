from copy import deepcopy
from pathlib import Path
import json
import sqlite3
import tempfile
import unittest
from jsonschema import ValidationError

from conformance.comparison import (assess,binding,validator,compare_http,same,strict_json,ROOT)
from conformance.runner import run
from engine31.graph import check
from engine31.history import compile_history
from applications.order import MODES
from adapters.observer import observe
from adapters.driver import execute
from mutation.campaign import matrix,fixtures,history,transform

BACKEND=check


class Models(unittest.TestCase):
    def test_differential(self):
        rows=matrix(BACKEND)
        self.assertEqual(len(rows),22)
        self.assertTrue(all(x['match'] for x in rows))
        self.assertEqual(sum(len(x['inputs'])*4 for x in rows),352)
        self.assertEqual(sum(x['status']=='FAIL' for x in rows),17)

    def test_alias_overwrite(self):
        s,b,c=fixtures()
        m=transform(s,'M17')
        self.assertEqual(BACKEND(m,b,c)['status'],'PASS_MODEL_ONLY')
        r=BACKEND(compile_history(m,history()),b,c)
        self.assertEqual(r['status'],'FAIL')
        self.assertEqual(r['model']['totals']['must_finish_correctly'],3)
        self.assertTrue(any(e.get('id','').endswith('freeze') for e in r['errors']))

    def test_secondary_domain(self):
        rule=[dict(id='RETAIN',trigger=dict(phase='granted'),freeze=['frozen'])]
        s,b,c=fixtures()
        self.assertEqual(BACKEND(compile_history(s,rule),b,c)['status'],'FAIL')

    def test_isolation(self):
        s,b,c=fixtures()
        t=compile_history(s,history())
        self.assertNotEqual(s,t)
        self.assertEqual(s,fixtures()[0])
        with self.assertRaises(ValueError):
            compile_history(t,history())

    def test_unknown(self):
        s,b,c=fixtures()
        with self.assertRaises(ValueError):
            compile_history(s,[dict(id='X',trigger={'unknown':'x'},freeze=['frozen'])])

    def test_limit(self):
        s,b,c=fixtures()
        s['verification']['limits']['max_states']=1
        self.assertEqual(BACKEND(compile_history(s,history()),b,c)['status'],'BLOCKED')

    def test_binding_contract(self):
        sample=binding()
        sample['views']['orders']['table']='not an identifier'
        with self.assertRaises(ValidationError):
            validator('binding.schema.json').validate(sample)

    def test_fixture_comparison(self):
        items=strict_json((ROOT/'reference/preview/results/correct.json').read_bytes())['cases']
        self.assertEqual(len(items),7)
        for entry in items:
            expected=entry['expected']['responses']
            actual=deepcopy(entry['actual']['responses'])
            self.assertFalse(compare_http(expected,actual,'api.schema.json'))
            for r in actual:
                r['body']['updated']=bool(r['body']['updated'])
            self.assertEqual(expected,actual)
            self.assertFalse(same(expected,actual))
            self.assertTrue(any(x['code']=='API_SCHEMA' for x in compare_http(expected,actual,'api.schema.json')))

    def test_structure(self):
        self.assertFalse(same([{'n':True}],[{'n':1}]))
        self.assertFalse(same([False],[0]))
        self.assertFalse(same([1.0],[1]))
        self.assertTrue(same({'a':1,'b':0},{'b':0,'a':1}))

    def test_duplicate_json_key(self):
        with self.assertRaises(ValueError):
            strict_json('{"x":true,"x":1}')

    def test_schema(self):
        for body in [dict(updated=2,result='updated'),dict(updated=1,result='missing'),
                     dict(updated=0,result='denied',foo=True),dict(result='shipped'),
                     dict(updated=True,result='updated'),dict(updated='0',result='rejected')]:
            self.assertFalse(validator('api.schema.json').is_valid(body))


class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data={name:run(name,BACKEND) for name in MODES}

    def racing(self,mode):
        return next(x for x in self.data[mode]['cases'] if x['case']['schedule']=='ship_between')

    def test_live_schema(self):
        self.assertEqual(len(self.data['bool_reply']['cases']),7)
        for x in self.data['bool_reply']['cases']:
            self.assertEqual(x['status'],'FAIL')
            self.assertIn('API_SCHEMA',[e['code'] for e in x['issues']])

    def test_evidence(self):
        for r in self.data.values():
            validator('evidence31.schema.json').validate(r)

    def test_no_self_approval(self):
        r=deepcopy(self.data['correct'])
        r['integration']='APPROVED'
        self.assertRaises(ValidationError,validator('evidence31.schema.json').validate,r)

    def test_false_pass(self):
        r=deepcopy(self.data['correct'])
        r['cases'][0]['observed']['observation']['complete']=False
        self.assertRaises(ValidationError,validator('evidence31.schema.json').validate,r)

    def test_known_counts(self):
        self.assertEqual({k:sum(x['status']=='FAIL' for x in r['cases']) for k,r in self.data.items()},
            dict(correct=0,stale=1,wrong_reply=3,missing_write=4,extra_notice=3,publish_restore=1,
                 double_apply=1,bool_reply=7,internal_restore=1,rollback=0))
        self.assertTrue(all(r['status']!='BLOCKED' for r in self.data.values()))

    def test_committed(self):
        r=self.racing('publish_restore')
        self.assertIn('PUBLISHED_CHANGE',[x['code'] for x in r['issues']])
        self.assertEqual(r['observed']['after']['orders'],r['expected']['after']['orders'])
        self.assertEqual([b['db']['orders'][0][2] for b in r['observed']['observation']['boundaries']],
                         ['old','new','old'])

    def test_internal(self):
        r=self.racing('internal_restore')
        self.assertEqual(r['issues'],[dict(code='DB_MISMATCH',path='after.changes')])
        self.assertEqual([b['db']['orders'][0][2] for b in r['observed']['observation']['boundaries']],
                         ['old','old'])

    def test_rollback(self):
        r=self.racing('rollback')
        self.assertEqual(r['status'],'PASS')
        self.assertEqual([b['boundary'] for b in r['observed']['observation']['boundaries']],
                         ['COMMIT','ROLLBACK','COMMIT'])

    def test_missing_boundary(self):
        r=deepcopy(self.racing('correct'))
        r['observed']['observation']['boundaries'].pop(0)
        issues=assess(r['expected'],r['observed'],binding())
        self.assertIn('OBSERVATION_INCOMPLETE',[i['code'] for i in issues])

    def test_observation_failure(self):
        def fail(*args):
            raise sqlite3.OperationalError('read failed')
        def broken(case,mode,plan):
            return execute(case,mode,plan,reader=fail)
        r=run('correct',BACKEND,driver=broken)
        self.assertEqual(r['status'],'BLOCKED')
        self.assertTrue(any(x['status']=='BLOCKED' for x in r['cases']))

    def test_adapter_timeout(self):
        def down(*args):
            raise TimeoutError()
        self.assertEqual(run('correct',BACKEND,driver=down)['status'],'BLOCKED')
