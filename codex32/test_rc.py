"""Run the v3.1 and Preview suites followed by RC live witness tests."""
import shutil,sys,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,str(Path(__file__).resolve().parent/'rc'))
from client import (audit_live,setup,publish,serving,service,archived,
                    live,validate,fetch,check_event)
from core import (ROOT,read,write,sha,entry,Ed25519PrivateKey,sign,policy,check_body)

class RC(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        parent=Path(tmp.name)
        cls.seed=parent/'seed'
        cls.old=parent/'old'
        cls.t=setup(cls.seed)
        cls.a=publish(cls.seed)
        shutil.copytree(cls.seed,cls.old)
        cls.b=publish(cls.seed)
        if cls.a['status']!='PASS' or cls.b['status']!='PASS':
            raise RuntimeError('need two successful runs')

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home=Path(tmp.name)/'copy'
        shutil.copytree(self.seed,self.home)
        self.pub=self.home/'public'
        self.trust=self.home/'trust.json'
        self.oldpub=self.old/'public'
        self.witness=self.home/'witness'
        self.head=self.pub/'anchor/head.json'
        self.proof=self.home/'proof.json'
        self.rows=self.pub/'reports'
        self.port=self.enterContext(serving(self.witness))

    def audit(self,public=None,port=None,**kw):
        v=audit_live(public or self.pub,self.trust,port or self.port,**kw)
        self.assertEqual(v['integration'],'BLOCKED')
        return v

    def blocked(self,code,**kw):
        v=self.audit(**kw)
        self.assertEqual((v['status'],v.get('code')),('BLOCKED',code),v)
        return v

    def test_live(self):
        v=self.audit()
        self.assertEqual((v['status'],v['cases'],v['witness'],v['replay']),('PASS',70,'VALID','MATCH'))

    def test_public_rollback(self):
        self.assertEqual(self.blocked('ANCHOR_ROLLBACK',public=self.oldpub)['freshness'],'STALE')

    def test_same_sequence_fork(self):
        write(self.head,dict(read(self.head),digest='0'*64))
        self.blocked('WITNESS_HEAD_MISMATCH')

    def test_old_signed_reply(self):
        _,prior=live(self.port,self.t)
        with patch('client.fetch',return_value=prior):
            self.blocked('REPLAYED_WITNESS_RESPONSE')

    def test_forged_reply(self):
        _,prior=live(self.port,self.t)
        prior['payload']['head']['sequence']=42
        with patch('client.fetch',return_value=prior):
            self.blocked('BAD_WITNESS_SIGNATURE')

    def test_changed_while_reading(self):
        original=live
        def change(port,t):
            head,r=original(port,t)
            if change.called:
                head=dict(head,sequence=3)
            change.called=True
            return head,r
        change.called=False
        with patch('client.live',side_effect=change):
            self.blocked('WITNESS_CHANGED')

    def test_floor(self):
        write(self.proof,live(self.port,self.t)[1])
        with serving(self.old/'witness') as p:
            self.blocked('WITNESS_ROLLBACK',public=self.oldpub,port=p,floor=self.proof)

    def test_simultaneous_rollback_limit(self):
        with serving(self.old/'witness') as p:
            v=self.audit(public=self.oldpub,port=p)
        self.assertEqual((v['status'],v['run_id']),('PASS',self.a['run_id']))

    def test_false_floor(self):
        write(self.proof,dict(live(self.port,self.t)[1],signature='AA=='))
        self.blocked('BAD_WITNESS_SIGNATURE',floor=self.proof)

    def test_floor_is_lower_bound(self):
        with serving(self.old/'witness') as p:
            write(self.proof,live(p,self.t)[1])
        self.assertEqual(self.audit(floor=self.proof)['run_id'],self.b['run_id'])

    def test_offline(self):
        write(self.proof,live(self.port,self.t)[1])
        v=archived(self.pub,self.trust,self.proof)
        self.assertEqual((v['status'],v['code'],v['replay']),('BLOCKED','LIVE_WITNESS_REQUIRED','MATCH'))

    def test_role_collision(self):
        keys=dict(self.t['keys'],issuer=self.t['keys']['witness'])
        with self.assertRaisesRegex(ValueError,'ROLE_KEY_COLLISION'):
            policy(dict(self.t,keys=keys))

    def test_issuer_cannot_authorize_run(self):
        body=read(entry(self.rows,2))['payload']
        body.pop('authorization')
        key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(read(self.home/'issuer/secret')))
        body['authorization']=sign(key,'verifier',body)
        with self.assertRaisesRegex(ValueError,'ROLE_UNAUTHORIZED'):
            check_body(self.t,body)

    def test_verifier_cannot_authorize_revoke(self):
        with self.assertRaisesRegex(ValueError,'WRONG_REQUEST_ROLE'):
            service(self.home,'verifier','request',dict(kind='REVOKE',policy=sha(self.t)))

    def test_foreign_witness(self):
        keys=dict(self.t['keys'])
        keys['witness'],keys['issuer']=keys['issuer'],keys['witness']
        write(self.trust,dict(self.t,keys=keys))
        self.blocked('BAD_WITNESS_SIGNATURE')

    def test_witness_unavailable(self):
        with serving(self.old/'witness') as p:
            pass
        self.blocked('WITNESS_UNAVAILABLE',port=p)

    def test_issuer_key_substitution(self):
        shutil.copyfile(self.home/'verifier/secret',self.home/'issuer/secret')
        with self.assertRaisesRegex(ValueError,'WRONG_ROLE_KEY'):
            publish(self.home,target=self.b['run_id'],reason='test')
        self.blocked('WITNESS_PENDING')

    def test_concurrent_requests(self):
        req=dict(head=read(self.head),kind='RUN',target=None,reason=None,policy=sha(self.t),negative=False)
        signed=service(self.home,'verifier','request',req)
        def begin(i):
            try:
                service(self.home,'witness','begin',signed)
                return 'ACCEPTED'
            except ValueError as e:
                return str(e)
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(begin,range(2))),['ACCEPTED','WITNESS_PENDING'])
        self.blocked('WITNESS_PENDING')

    def test_stale_publisher(self):
        shutil.rmtree(self.pub)
        shutil.copytree(self.oldpub,self.pub)
        with self.assertRaisesRegex(ValueError,'WITNESS_CONFLICT'):
            publish(self.home,negative=True)

    def test_witness_mutation(self):
        import sqlite3
        with sqlite3.connect(self.witness/'log.sqlite') as db:
            db.execute("update events set record='{}' where seq=1")
        self.blocked('WITNESS_UNAVAILABLE')

    def test_no_append_without_permit(self):
        with self.assertRaisesRegex(ValueError,'NO_PENDING_ISSUANCE'):
            service(self.home,'witness','finish',read(entry(self.rows,2)))

    def test_revoked(self):
        publish(self.home,target=self.b['run_id'],reason='test')
        self.blocked('RUN_REVOKED',last=True)
        with self.assertRaisesRegex(ValueError,'INVALID_REVOCATION_TARGET'):
            publish(self.home,target=self.b['run_id'],reason='test')

    def test_bad_pointer(self):
        name='reports/latest-success.json'
        shutil.copyfile(self.oldpub/name,self.pub/name)
        self.blocked('STALE_SUCCESS_POINTER',last=True)

    def test_blocked_and_historical(self):
        publish(self.home,negative=True)
        self.blocked('INVALID_HISTORY_CONFIGURATION')
        v=self.audit(last=True)
        self.assertTrue(v['historical'])
        self.assertEqual((v['status'],v['latest_status']),('PASS','BLOCKED'))

    def test_inputs_changed(self):
        with patch('core.fingerprint',return_value='other'):
            self.blocked('KIT_CHANGED')

    def test_only_public_inputs_for_reader(self):
        for r in ('issuer','verifier','revoker'):
            shutil.rmtree(self.home/r)
        self.assertEqual(self.audit()['status'],'PASS')

if __name__=='__main__':
    subprocess.run([sys.executable,'-B','test32.py',*sys.argv[1:]],cwd=ROOT,check=True)
    unittest.main(argv=[sys.argv[0]],verbosity=2)
