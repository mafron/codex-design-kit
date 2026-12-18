"""Protocol unit tests. No result here attests OS separation or a real worker launch."""
import sys,tempfile,os,shutil,secrets,unittest,contextlib,subprocess
from pathlib import Path
from unittest.mock import patch
R=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(R/'rc4'),str(R/'rc2')]
import actor,lab,worker,acl,witness
from core import *
from trust import approved
from offline import inspect_site

class Access(unittest.TestCase):
    def test_uid_collision(self):
        with self.assertRaisesRegex(ValueError,'DISTINCT_UID'):
            acl.distinct(dict.fromkeys(acl.NAMES,1000))
    def test_zero_uid(self):
        with self.assertRaisesRegex(ValueError,'DISTINCT_UID'):
            acl.distinct(dict(zip(acl.NAMES,range(6))))
    def test_expected_matrix(self):
        result=[op for r in acl.NAMES for v in acl.expected(r).values() for op in v.values()]
        self.assertEqual((result.count('DENIED'),result.count('ALLOWED')),(80,16))
    def test_missing_is_not_denied(self):
        with self.assertRaisesRegex(ValueError,'PROBE_UNAVAILABLE'):
            acl.attempt(R/'nonexistent',os.O_RDONLY)
    def test_open_preserves_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'asset'
            p.write_bytes(b'unchanged')
            self.assertEqual(acl.attempt(p,os.O_WRONLY),'ALLOWED')
            self.assertEqual(p.read_bytes(),b'unchanged')
    def test_identity(self):
        with self.assertRaisesRegex(ValueError,'WRONG_OS_IDENTITY'):
            acl.identity(R,{r:os.getuid()+1+i for i,r in enumerate(acl.NAMES)},'verifier')
    def test_missing_isolation(self):
        with patch.object(worker,'BWRAP',R/'nonexistent'),self.assertRaisesRegex(ValueError,'ISOLATION_UNAVAILABLE'):
            worker.measurements()
    def test_worker_writable(self):
        with self.assertRaisesRegex(ValueError,'INVALID_PROBE'):
            worker.verify_probe(dict(nonce='n',readonly=False),'n')
    def test_payload_path(self):
        b=dict(kind='RUN',files={'../a.json':'0'*64},pointer={'manifest_sha256':'0'*64})
        with self.assertRaises(ValueError):
            lab.validate_payload(b,{})

def fixture_launch(base,t,work,out,rid,nonce):
    src=R/'example-rc/public/reports'
    if rid is None:
        return dict(nonce=nonce,readonly=True,namespaces={k:i+1 for i,k in enumerate(worker.NS)},
                    access={k:dict(read='DENIED',write='DENIED') for k in worker.OBJECTS})
    out.mkdir()
    shutil.copytree(src/'runs'/rid,out/'runs'/rid)
    for k in ('latest.json','latest-success.json','summary.json','review.html'):
        shutil.copyfile(src/k,out/k)
    (out/'.writer.lock').touch()
    return dict(nonce=nonce,readonly=True,namespaces={k:i+1 for i,k in enumerate(worker.NS)},
                access={k:dict(read='DENIED',write='DENIED') for k in worker.OBJECTS})

class ProtocolFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Test doubles never run in the lab or in the offline CLI.
        base=Path(cls.enterClassContext(tempfile.TemporaryDirectory())).resolve()
        s=cls.s=lab.Session(base)
        def ask(r,action,d=None):
            return actor.operate(base,r,action,d)
        s.ask=ask
        for obj,key,fn in [(actor,'identity',lambda *args:None),(actor,'probe',lambda a,b,r:acl.expected(r)),
                           (os,'chown',lambda *args:None),(worker,'launch',fixture_launch)]:
            cls.enterClassContext(patch.object(obj,key,fn))
        measurements=dict(simulation='protocol-only')
        for mod in (lab,actor):
            cls.enterClassContext(patch.object(mod,'measurements',lambda:measurements))
        s.initialize()
        rid=read(R/'example-rc/public/reports/latest.json')['run_id']
        rand=secrets.token_hex
        with patch.object(secrets,'token_hex',lambda n=None:rid[4:] if n==16 else rand(n)):
            s.issue()
        cls.first=read(entry(s.r,1))
        cls.rid=rid
        code="""import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from witness import *
home=Path(sys.argv[2])
serve(home,read(home/'approved.json')['policy'],Ed25519PrivateKey.from_private_bytes(bytes.fromhex((home/'secret').read_text())))"""
        proc=subprocess.Popen([sys.executable,'-I','-B','-c',code,str(R/'rc4'),str(base/'witness')],stdout=subprocess.PIPE)
        try:
            port=int(proc.stdout.readline())
            cls.audit1=s.audit(port)
            cls.audit2=s.audit(port)
            s.issue(rid)
            cls.final=s.audit(port)
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            proc.stdout.close()
    def test_approval(self):
        s=self.s
        self.assertEqual(approved(read(s.site/'approval.json'),s.root['approver'],s.root['pin']),s.t)
    def test_other_root(self):
        with self.assertRaisesRegex(ValueError,'WRONG_APPROVER'):
            approved(read(self.s.site/'approval.json'),'0'*64,self.s.root['pin'])
    def test_wrong_pin(self):
        with self.assertRaisesRegex(ValueError,'POLICY_PIN_MISMATCH'):
            approved(read(self.s.site/'approval.json'),self.s.root['approver'],'0'*64)
    def test_duplicate_key(self):
        t=decode(encode(self.s.t))
        t['keys']['issuer']=t['keys']['verifier']
        with self.assertRaisesRegex(ValueError,'ROLE_KEY_COLLISION'):
            policy(t)
    def test_stale_code(self):
        with self.assertRaisesRegex(ValueError,'KIT_CHANGED'):
            policy(dict(self.s.t,code='00'))
    def test_role_proof_incomplete(self):
        with self.assertRaisesRegex(ValueError,'ROLE_PROOF_INCOMPLETE'):
            acl.verify_probes(self.s.t,{},'n')
    def test_stale_role_proof(self):
        with self.assertRaisesRegex(ValueError,'ROLE_PROOF_MISMATCH'):
            acl.verify_probes(self.s.t,self.first['payload']['probes'],'old')
    def test_missing_authorization(self):
        with self.assertRaisesRegex(ValueError,'ROLE_UNAUTHORIZED'):
            check_body(self.s.t,dict(self.first['payload'],authorization=''))
    def test_permit(self):
        p=self.first['payload']['permit']
        check(self.s.t['keys']['witness'],'ticket',p['ticket'],p['signature'],'BAD_TICKET')
        self.assertEqual(p['ticket']['target'],self.rid)
    def test_binding(self):
        b=decode(encode(self.first['payload']))
        b['execution_environment']['binding_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'ENVIRONMENT_BINDING'):
            worker.validate(self.s.t,b)
    def test_no_fallback(self):
        b=decode(encode(self.first['payload']))
        b['execution_environment']['fallback']=True
        with self.assertRaisesRegex(ValueError,'ISOLATION_REQUIRED'):
            worker.validate(self.s.t,b)
    def test_first(self):
        self.assertEqual((self.audit1['status'],self.audit1['cases']),('PASS',70))
    def test_again(self):
        self.assertEqual(self.audit2['freshness_basis'],'LIVE_WITNESS_AND_CHECKPOINT')
        self.assertEqual(self.audit2['checkpoint']['saved_sequence'],1)
    def test_revoked(self):
        self.assertEqual([self.final[k] for k in ('code','latest_revoked','latest_signed_status','history_replay')],['RUN_REVOKED',True,'PASS','MATCH'])
    def test_public_only(self):
        s=self.s
        x=inspect_site(s.site,s.root['approver'],s.root['pin'])
        self.assertEqual((x['code'],x['history_replay'],x['cases']),('LIVE_WITNESS_REQUIRED','MATCH',70))
    def test_no_secrets(self):
        self.assertFalse(any(f.name in ('secret','log.sqlite','current.json') for f in self.s.site.rglob('*')))
    def test_duplicate_revoke(self):
        with self.assertRaisesRegex(ValueError,'INVALID_REVOCATION_TARGET'):
            self.s.issue(self.rid)
if __name__=='__main__':
    unittest.main(verbosity=2)
