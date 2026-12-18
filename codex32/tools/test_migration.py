"""Test the migration on a synthetic archive exposing the described RC3 output interface."""
from pathlib import Path
import tempfile,sys,unittest,zipfile,json
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from preserve_rc3 import prepare,sha
FAKE=b"""
def indexes(): pass
def inspect_one(): pass
def audit_history(bundle):
    from pathlib import Path
    base=Path(bundle)/'public/reports/runs'
    extra=(base/'unknown').is_dir()
    missing=not (base/'RUN-b'/'correct.json').is_file()
    return dict(status='BLOCKED',chain_integrity='VALID',history_files='INCOMPLETE' if missing else 'COMPLETE',
                history_replay='PARTIAL' if missing else 'MATCH',latest_run='BLOCKED' if missing else 'PASS',
                code='RUN_SET_MISMATCH' if extra else 'FILE_HASH_MISMATCH' if missing else 'LIVE_WITNESS_REQUIRED',
                runs=[dict(run_id='RUN-a',signed_status='PASS',replay='MATCH'),
                      dict(run_id='RUN-b',signed_status='PASS',replay='NOT_RUN' if missing else 'MATCH')])
"""
class Migration(unittest.TestCase):
    def setUp(self):
        self.base=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.archive=self.base/'sample.zip'
        self.dest=self.base/'out'
        self.data={'rc3/rc32.py':b'# Placeholder','rc2/history.py':FAKE}
        self.make_zip()
        self.folder=self.base/'public/reports/runs'
        for r in ('RUN-a','RUN-b'):
            (self.folder/r).mkdir(parents=True)
            (self.folder/r/'correct.json').touch()
    def make_zip(self):
        checks=''.join(sha(v)+'  '+k+'\n' for k,v in self.data.items())
        with zipfile.ZipFile(self.archive,'w') as f:
            for k,v in self.data.items():
                f.writestr('codex32/'+k,v)
            f.writestr('codex32/SHA256SUMS',checks)
        self.pin=sha(self.archive.read_bytes())
    def candidate(self):
        prepare(self.archive,self.dest,self.pin)
        code=(self.dest/'compat/codex32/rc2/history.py').read_bytes()
        self.assertTrue(code.startswith(FAKE))
        self.assertEqual(code[len(FAKE):],b'\n'+(HERE/'rc3_append.txt').read_bytes())
        namespace={}
        exec(code,namespace)
        return namespace['audit_history'](self.base)
    def test_preserve(self):
        result=self.candidate()
        self.assertEqual(result['matched_runs'],2)
        self.assertEqual((self.dest/'frozen/codex32/rc2/history.py').read_bytes(),FAKE)
        self.assertEqual(sha(self.archive.read_bytes()),self.pin)
        self.assertFalse(json.loads((self.dest/'versions.json').read_text())['approved'])
    def test_extra(self):
        (self.folder/'unknown').mkdir()
        x=self.candidate()
        self.assertEqual([x[k] for k in ('history_files','code','history_replay','unexpected_runs')],['CORRUPT','UNREGISTERED_RUN','MATCH',['unknown']])
    def test_missing(self):
        (self.folder/'RUN-b/correct.json').unlink()
        x=self.candidate()
        self.assertEqual([x[k] for k in ('latest_run','latest_signed_status','matched_runs','replay_eligible')],['BLOCKED','PASS',1,2])
    def test_archive_mismatch(self):
        with self.assertRaisesRegex(ValueError,'ZIP_PIN_MISMATCH'):
            prepare(self.archive,self.dest,'0'*64)
        self.assertFalse(self.dest.exists())
    def test_repeated_destination(self):
        self.candidate()
        with self.assertRaisesRegex(ValueError,'DESTINATION_EXISTS'):
            prepare(self.archive,self.dest,self.pin)
    def test_bad_path(self):
        self.data['../other']=b''
        self.make_zip()
        with self.assertRaisesRegex(ValueError,'INVALID_PATH'):
            prepare(self.archive,self.dest,self.pin)
if __name__=='__main__':
    unittest.main(verbosity=2)
