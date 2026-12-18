"""Run v3.1 regression tests, then v3.2 authority and public-reader tests."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from audit import read, audit
from audit32 import verify
from issuer import init, issue
from conformance.publication import encode
from trust32.protocol import ROOT, event_path, load_log


def change(path, **values):
    path.write_bytes(encode(dict(read(path), **values)))


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        t = tempfile.TemporaryDirectory()
        cls.addClassCleanup(t.cleanup)
        cls.seed = Path(t.name)
        paths = tuple(cls.seed/p for p in ('out','anchor','private'))
        init(*paths)
        cls.first = issue(*paths)
        cls.old = (paths[0]/'latest-success.json').read_bytes()
        cls.second = issue(*paths)
        if cls.first['replay']['status'] != 'PASS' or cls.second['replay']['status'] != 'PASS':
            raise RuntimeError('Two successful sample runs required')

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        base=Path(t.name)/'copy'
        shutil.copytree(self.seed,base)
        self.paths=self.r,self.a,self.k=tuple(base/p for p in ('out','anchor','private'))
        self.head=self.a/'head.json'
        self.latest=self.r/'latest.json'
        self.last=self.r/'latest-success.json'
        self.rid=self.second['run_id']
        self.file=self.r/'runs'/self.rid/'correct.json'

    def check(self,code,success=False):
        result=verify(self.r,self.a,success)
        self.assertEqual((result['status'],result.get('code'),result['integration']),
                         ('BLOCKED',code,'BLOCKED'),result)
        return result

    def revoke(self, rid=None):
        issue(*self.paths,revoke=rid or self.rid,reason='test')

    def test_public_replay(self):
        shutil.rmtree(self.k)
        v=verify(self.r,self.a)
        self.assertEqual((v['status'],v['cases'],v['replay'],v['signature'],v['integration']),
                         ('PASS',70,'MATCH','VALID','BLOCKED'))
        self.assertEqual(v['semantic_cases_sha256'],self.first['replay']['semantic_cases_sha256'])

    def test_exact_v31_reproduction(self):
        self.last.write_bytes(self.old)
        for p in ('latest.json','latest-success.json'):
            self.assertEqual(audit(self.r,p)['status'],'PASS')
        v=self.check('STALE_SUCCESS_POINTER',True)
        self.assertEqual((v['signature'],v['freshness'],v['observed_id'],v['expected_id']),
                         ('VALID','STALE',self.first['run_id'],self.rid))
        self.check('STALE_SUCCESS_POINTER')

    def test_latest_only(self):
        self.latest.write_bytes(self.old)
        self.check('STALE_LATEST_POINTER')

    def test_both_old(self):
        self.latest.write_bytes(self.old)
        self.last.write_bytes(self.old)
        self.check('STALE_LATEST_POINTER',True)

    def test_signed_tail_removed(self):
        event_path(self.r,2).unlink()
        self.check('LOG_LENGTH_MISMATCH')

    def test_head_digest(self):
        change(self.head,digest='0'*64)
        self.check('HEAD_MISMATCH')

    def test_swapped_records(self):
        x,y=(event_path(self.r,i) for i in (1,2))
        a,b=x.read_bytes(),y.read_bytes()
        x.write_bytes(b)
        y.write_bytes(a)
        self.check('SEQUENCE_GAP')

    def test_missing_anchor(self):
        self.head.unlink()
        self.check('ANCHOR_MISSING')

    def test_other_chain(self):
        change(self.head,chain_id='x')
        self.check('TRUST_DOMAIN_MISMATCH')

    def test_unregistered_run(self):
        (self.r/'runs'/'extra').mkdir()
        self.check('UNREGISTERED_OR_MISSING_RUN')

    def test_signature(self):
        change(event_path(self.r,1),signature='AA==')
        self.assertEqual(self.check('INVALID_SIGNATURE')['signature'],'INVALID')

    def test_signed_field(self):
        path=event_path(self.r,2)
        change(path,payload=dict(read(path)['payload'],issued_at='x'))
        self.check('INVALID_SIGNATURE')

    def test_file_corruption(self):
        self.file.write_bytes(b'{}')
        self.check('FILE_HASH_MISMATCH')

    def test_missing_report(self):
        self.file.unlink()
        self.check('FILE_HASH_MISMATCH')

    def test_root_copy(self):
        (self.r/'review.html').write_bytes(b'old')
        self.check('STALE_ROOT_COPY')

    def test_no_revocation_fallback(self):
        self.revoke()
        self.check('RUN_REVOKED')
        self.assertEqual(self.check('RUN_REVOKED',True)['validity'],'REVOKED')

    def test_revoke_older(self):
        self.revoke(self.first['run_id'])
        self.assertEqual(verify(self.r,self.a,True)['status'],'PASS')

    def test_double_revoke(self):
        self.revoke()
        with self.assertRaisesRegex(ValueError,'INVALID_REVOCATION_TARGET'):
            self.revoke()

    def test_rollback_revocation(self):
        self.revoke()
        event_path(self.r,3).unlink()
        self.check('LOG_LENGTH_MISMATCH')

    def test_blocked_after_success(self):
        issue(*self.paths,negative=True)
        v=self.check('INVALID_HISTORY_CONFIGURATION')
        self.assertEqual(v['replay'],'NOT_RUN')
        v=verify(self.r,self.a,True)
        self.assertEqual((v['status'],v['historical'],v['latest_status']),('PASS',True,'BLOCKED'))
        self.last.write_bytes(self.old)
        self.check('STALE_SUCCESS_POINTER',True)

    def test_no_success(self):
        args=tuple(p.with_name(p.name+'2') for p in self.paths)
        init(*args)
        self.assertEqual(verify(*args[:2])['code'],'NO_RUN')
        issue(*args,negative=True)
        self.assertEqual(verify(*args[:2],True)['code'],'NO_SUCCESS')

    def test_issuance_interruption(self):
        with patch('issuer.execute',side_effect=RuntimeError('interrupted')):
            with self.assertRaises(RuntimeError):
                issue(*self.paths)
        self.check('ISSUANCE_INCOMPLETE',True)

    def test_wrong_private_key(self):
        (self.k/'key').write_bytes(bytes(32))
        with self.assertRaisesRegex(ValueError,'WRONG_SIGNER'):
            self.revoke()

    def test_no_reissue_after_repoint(self):
        self.last.write_bytes(self.old)
        with self.assertRaisesRegex(ValueError,'STALE_SUCCESS_POINTER'):
            issue(*self.paths)
        self.assertEqual(read(self.head)['sequence'],2)

    def test_cannot_overwrite_anchor(self):
        with self.assertRaisesRegex(ValueError,'NEW_DIRECTORIES_REQUIRED'):
            init(*self.paths)

    def test_domains_disjoint(self):
        with self.assertRaisesRegex(ValueError,'OVERLAPPING_DOMAINS'):
            init(self.r,self.r/'anchor',self.k)

    def test_current_inputs(self):
        with patch('audit32.artifacts',return_value={}):
            self.check('ARTIFACT_MISMATCH')

    def test_changed_head_while_reading(self):
        def competing(*args):
            change(self.head,pending=True)
            return audit(*args)
        with patch('audit32.audit',side_effect=competing):
            self.check('HEAD_CHANGED')

    def test_duplicate_json_field(self):
        self.last.write_bytes(b'{"x":1,"x":1}')
        self.check('AUDIT_ERROR',True)

    def test_broken_chain_with_valid_signatures(self):
        # Simulate a buggy issuer signing an inconsistent predecessor.
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from base64 import b64encode
        from trust32.protocol import message,sha
        key=Ed25519PrivateKey.from_private_bytes((self.k/'key').read_bytes())
        path=event_path(self.r,2)
        p=dict(read(path)['payload'],previous_manifest_sha256='0'*64)
        event=dict(payload=p,signature=b64encode(key.sign(message(p))).decode())
        path.write_bytes(encode(event))
        change(self.head,digest=sha(event))
        self.check('BROKEN_CHAIN')


if __name__=='__main__':
    subprocess.run([sys.executable,'-B','test_all.py',*sys.argv[1:]],cwd=ROOT,check=True)
    unittest.main(argv=[sys.argv[0]],verbosity=2)
