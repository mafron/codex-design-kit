from contextlib import closing
from copy import deepcopy
from pathlib import Path
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from adapters.coverage import coverage_gaps
from adapters.driver import execute
from adapters.observer import Monitor,observe
from applications.setup import reset
from conformance.comparison import ROOT,binding,validator,assess
from conformance.runner import run
from engine31.history import HistoryError,compile_history,load_history
from mutation.campaign import fixtures,history,matrix
from rc2_checks import boundary_exercise,replay_case
from jsonschema import ValidationError


class Configuration(unittest.TestCase):
    def test_all_falsy(self):
        for x in ([],False,{},None,0,''):
            with self.subTest(config=x):
                with self.assertRaises(HistoryError):
                    compile_history(fixtures()[0],x)

    def test_reject_before_backend(self):
        def forbidden(*args):
            self.fail('invalid configuration reached execution')
        for value in ([],None,False,{}):
            r=run('correct',backend=forbidden,driver=forbidden,source=lambda:value)
            self.assertEqual((r['status'],r['code'],r['cases']),('BLOCKED','INVALID_HISTORY_CONFIGURATION',[]))
            with self.assertRaises(HistoryError):
                matrix(backend=forbidden,source=lambda:value)

    def test_invalid_file(self):
        with tempfile.TemporaryDirectory() as d:
            file=Path(d)/'missing.json'
            for raw in (None,'[','{"x":1,"x":2}','[]','null','false','{}'):
                if raw is not None:
                    file.write_text(raw)
                with self.assertRaises(HistoryError):
                    load_history(file)

    def test_single_snapshot(self):
        values=iter([history()])
        rows=matrix(source=lambda:next(values))
        self.assertEqual(len(rows),22)
        self.assertEqual([r['status'] for r in rows if r['name']=='M17'],['PASS_MODEL_ONLY','FAIL'])

    def test_duplicate_freeze(self):
        rules=history()
        rules[0]['freeze']*=2
        with self.assertRaises(HistoryError):
            compile_history(fixtures()[0],rules)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'invalid.json'
            f.write_text('[]')
            r=subprocess.run([sys.executable,'-B','run.py','--history',str(f),'--out',d],
                             cwd=ROOT,capture_output=True)
            self.assertEqual(r.returncode,2)
            record=json.loads((Path(d)/'summary.json').read_bytes())
            self.assertEqual(record['code'],'INVALID_HISTORY_CONFIGURATION')
            self.assertEqual(record['implementation'],'NOT_RUN')
            self.assertEqual(record,json.loads(r.stdout))
            self.assertFalse((Path(d)/'correct.json').exists())


class Transactions(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file=Path(tmp.name)/'db'
        reset(self.file,'pending')
        self.mon=Monitor(self.file,binding())
        self.db=self.mon.connect()
        self.addCleanup(self.db.close)

    def update(self):
        self.db.execute("UPDATE orders SET address='new' WHERE id=1")

    def test_all_routes(self):
        rows=boundary_exercise()
        self.assertEqual(len(rows),6)
        self.assertTrue(all(x['verified'] for x in rows))

    def test_cursor_end_and_comments(self):
        self.update()
        self.db.cursor().execute('/* a */ END TRANSACTION;')
        self.assertEqual(self.mon.log[0]['route'],'SQL')
        self.assertEqual(self.mon.log[0]['boundary'],'COMMIT')

    def test_repeated_statements(self):
        for i in range(5):
            self.update()
            self.db.execute('COMMIT')
        self.assertEqual([x['seq'] for x in self.mon.log],list(range(1,6)))
        self.assertTrue(self.mon.evidence()['required_coverage_met'])

    def test_noop(self):
        self.db.commit()
        self.db.rollback()
        with self.db:
            pass
        self.assertEqual(self.mon.log,[])

    def test_failed_commit(self):
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('CREATE TABLE child(parent_id INTEGER REFERENCES orders(id) DEFERRABLE INITIALLY DEFERRED)')
        self.db.execute('INSERT INTO child VALUES (99)')
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute('COMMIT')
        self.assertFalse(self.mon.log)
        self.db.rollback()
        self.assertEqual([r['boundary'] for r in self.mon.log],['ROLLBACK'])

    def test_script(self):
        self.db.executescript("BEGIN; UPDATE orders SET address='new'; COMMIT;")
        self.assertIn('EXECUTESCRIPT',self.mon.evidence()['unsupported_seen'])
        self.assertFalse(self.mon.evidence()['complete'])

    def test_savepoint(self):
        self.db.execute('SAVEPOINT trial')
        self.db.execute('RELEASE trial')
        self.assertFalse(self.mon.evidence()['required_coverage_met'])

    def test_autocommit(self):
        self.db.isolation_level=None
        self.update()
        self.assertIn('AUTOCOMMIT_WRITE',self.mon.evidence()['unsupported_seen'])

    def test_implicit_close(self):
        self.update()
        self.db.close()
        self.assertFalse(self.mon.evidence()['complete'])

    def test_error_preserves_ledger(self):
        def fail(*_):
            raise OSError('reader failed')
        self.mon.read=fail
        self.update()
        self.db.commit()
        ev=self.mon.evidence()
        self.assertEqual(ev['boundary_count'],1)
        self.assertEqual(len(ev['ledger']),1)
        self.assertFalse(ev['complete'])
        self.assertEqual(ev['boundaries'],[])
        self.assertEqual(ev['read_errors'][0]['seq'],1)


class Replay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan=binding()
        cls.report=run('publish_restore')
        cls.case=next(t for t in cls.report['cases'] if t['case']['schedule']=='ship_between')

    def test_replay(self):
        probes=replay_case(self.case)
        for name,record in probes.items():
            with self.subTest(name=name):
                self.assertEqual(record['coverage']=='BLOCKED',name!='untouched')
        codes=[r['code'] for r in probes['delete']['issues']]
        self.assertIn('OBSERVATION_INCOMPLETE',codes)
        self.assertIn('DB_MISMATCH',codes)
        self.assertNotIn('PUBLISHED_CHANGE',codes)

    def test_scope_downgrade(self):
        a=deepcopy(self.case['observed'])
        a['observation']['supported_boundaries'].remove('SQL_COMMIT')
        self.assertIn('OBSERVATION_INCOMPLETE',[x['code'] for x in assess(self.case['expected'],a,self.plan)])

    def test_missing_evidence(self):
        a=deepcopy(self.case['observed'])
        del a['observation']
        self.assertIn('OBSERVATION_INCOMPLETE',[x['code'] for x in assess(self.case['expected'],a,self.plan)])

    def test_status_on_gap(self):
        def damaged(case,mode,plan):
            data=execute(case,mode,plan)
            if case['schedule']=='ship_between':
                data['observation']['boundaries'].pop(1)
            return data
        r=run('publish_restore',driver=damaged)
        self.assertEqual(r['status'],'BLOCKED')
        x=next(t for t in r['cases'] if t['case']['schedule']=='ship_between')
        self.assertEqual(x['status'],'BLOCKED')
        self.assertIn('DB_MISMATCH',[i['code'] for i in x['issues']])

    def test_schema_demands_ledger(self):
        r=deepcopy(self.report)
        passing=next(c for c in r['cases'] if c['status']=='PASS')
        del passing['observed']['observation']['ledger']
        with self.assertRaises(ValidationError):
            validator('evidence31.schema.json').validate(r)

    def test_optional_omission(self):
        r=self.case['observed']['observation']
        self.assertTrue(r['unobserved'])
        self.assertTrue(r['required_coverage_met'])
