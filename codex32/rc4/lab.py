"""Disposable, isolated Linux lab only. The harness drops to fresh numerical UIDs for each child."""
from pathlib import Path
import sys,os,shutil,subprocess,tempfile,secrets,hashlib,json,selectors,re
from contextlib import contextmanager
from base64 import b64decode
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent/'rc2')]
from acl import NAMES,distinct,verify_probes
from core import ROOT,need,read,write,decode,encode,entry,check_event,head,sha,fingerprint,role
from worker import measurements
from trust import approved
from client import live
import recovery,cancellations

def publish_bytes(p,b):
    need(not p.is_symlink(),'LINK_REFUSED')
    work=p.parent/('.new-'+secrets.token_hex(12))
    with work.open('xb') as f:
        f.write(b)
        f.flush()
        os.fsync(f.fileno())
    work.chmod(0o644)
    os.replace(work,p)
    recovery.syncdir(p.parent)

def publish_json(p,x):
    publish_bytes(p,encode(x)+b'\n')

def checksum(raw):
    return hashlib.sha256(raw).hexdigest()

def validate_payload(body,payload):
    if body['kind']=='REVOKE':
        need(payload=={},'UNEXPECTED_PAYLOAD')
        return {}
    hashes=dict(body['files'],**{'manifest.json':body['pointer']['manifest_sha256']})
    need(set(payload)==set(hashes) and len(hashes)==18,'PUBLIC_FILE_SET')
    result={}
    for name,target in hashes.items():
        need(re.fullmatch(r'[a-zA-Z0-9_-]+\.(json|html)',name),'INVALID_PUBLIC_NAME')
        raw=b64decode(payload[name],validate=True)
        need(len(raw)<=4*1024*1024 and checksum(raw)==target,'PUBLIC_FILE_HASH')
        result[name]=raw
    manifest=decode(result['manifest.json'])
    need(manifest['files']==body['files'] and manifest['run_id']==body['run_id'],'MANIFEST_MISMATCH')
    return result

class Session:
    def __init__(self,base):
        self.base=base
        self.ids={k:48101+i for i,k in enumerate(NAMES)}
        self.site=base/'publication'
        self.r=self.site/'public/reports'
        self.a=self.site/'public/anchor'
        self.records=[]
        self.stats=[]

    def args(self,r,action):
        uid=self.ids[r]
        return dict(args=[sys.executable,'-I','-B',str(HERE/'actor.py'),r,str(self.base),action],
                    env=dict(PATH='/usr/bin:/bin',HOME=str(self.base/r),TMPDIR=str(self.base/r)),
                    cwd=ROOT,user=uid,group=uid,extra_groups=[],umask=0o077)

    def ask(self,r,action,d=None):
        p=subprocess.run(**self.args(r,action),capture_output=True,input=encode(d),timeout=400)
        need(p.returncode==0,'PROCESS_FAILED_'+r.upper())
        response=decode(p.stdout)
        if 'error' in response:
            raise ValueError(response['error'])
        return response['value']

    def initialize(self):
        distinct(self.ids)
        self.base.chmod(0o755)
        for k,i in self.ids.items():
            p=self.base/k
            p.mkdir(mode=0o700)
            os.chown(p,i,i)
        publish_json(self.base/'uids.json',self.ids)
        for d in (self.r/'runs',self.r/'attestations',self.a):
            d.mkdir(parents=True)
        keys={k:self.ask(k,'initialize') for k in NAMES}
        pins=self.ask('verifier','pins')
        t=dict(version='3.2-RC7-Rebuild',code=fingerprint(),chain_id=secrets.token_hex(20),
               keys=keys,uids=self.ids,pinned=pins,measurements=measurements())
        signed=self.ask('approver','endorse',dict(policy=t))
        self.t=approved(signed,keys['approver'],sha(t))
        publish_json(self.site/'trust.json',t)
        publish_json(self.site/'approval.json',signed)
        self.root=dict(approver=keys['approver'],pin=sha(t),disk_pin=checksum((self.site/'trust.json').read_bytes()))
        publish_json(self.base/'root.json',self.root)
        for k in NAMES:
            self.ask(k,'enroll',dict(bundle=signed))
        self.h=head(t)
        publish_json(self.a/'head.json',self.h)

    def probes(self,nonce):
        rows={k:self.ask(k,'probe',dict(nonce=nonce)) for k in NAMES}
        verify_probes(self.t,rows,nonce)
        return rows

    validate=staticmethod(validate_payload)
    issue=recovery.issue
    recover=recovery.recover

    def resume(self,root_key,pin):
        self.t=approved(read(self.site/'approval.json'),root_key,pin)
        self.root=read(self.base/'root.json')
        need(self.root['approver']==root_key and self.root['pin']==pin and self.ids==self.t['uids']
             and self.t==read(self.site/'trust.json') and self.ids==read(self.base/'uids.json'),'TRUST_MISMATCH')
        self.h=read(self.a/'head.json')

    def cancellation_audit(self):
        report,proof=cancellations.history(self,self.h)
        publish_json(self.site/'cancellations.json',proof)
        return report

    def publish(self,event,data,confirmed):
        b=event['payload']
        n=confirmed['sequence']
        if b['kind']=='RUN':
            folder=self.r/'runs'/b['run_id']
            folder.mkdir(exist_ok=True)
            for name,raw in data.items():publish_bytes(folder/name,raw)
            for name in ('summary.json','review.html'):publish_bytes(self.r/name,data[name])
            for name in ('latest.json','latest-success.json'):publish_json(self.r/name,b['pointer'])
        publish_json(entry(self.r,n),event)
        self.h=confirmed
        publish_json(self.a/'head.json',confirmed)

    @contextmanager
    def witness(self):
        p=subprocess.Popen(**self.args('witness','serve'),stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout,selectors.EVENT_READ)
                need(sel.select(20),'WITNESS_TIMEOUT')
            yield int(p.stdout.readline())
        finally:
            p.stdin.close()
            p.wait(timeout=10)
            p.stdout.close()

    def audit(self,port):
        report=self.cancellation_audit()
        x=self.ask('auditor','audit',dict(port=port))
        h,receipt=live(port,self.t)
        need(h==self.h,'WITNESS_CHANGED')
        publish_json(self.site/'receipt.json',receipt)
        x['cancellations']=report
        self.stats.append(x)
        return x

def run_session(s,probe_only):
    s.initialize()
    nonce=secrets.token_hex(32)
    proof=s.probes(nonce)
    out=dict(access='PASS',checks=96,denied=80,allowed=16,roles=s.ids,probe_nonce=nonce,
             proof=proof,approver=s.root['approver'],pin=s.root['pin'],integration='BLOCKED',
             release='BLOCKED',fallback=False,status='PROBES_ONLY')
    if not probe_only:
        with s.witness() as port:
            for n in (1,2):
                rid=s.issue()
                a=s.audit(port)
                need(a['status']=='PASS' and a['cases']==70*n,'AUDIT_FAILED')
            a=s.audit(port)
            need(a['checkpoint']['minimum_sequence']==a['checkpoint']['saved_sequence']==2,'CHECKPOINT_CHANGED')
            s.issue(rid)
            a=s.audit(port)
            need(a['code']=='RUN_REVOKED' and a['history_replay']=='MATCH'
                 and a['checkpoint']['saved_sequence']==3,'REVOCATION_FAILED')
        out.update(status='PASS',audits=s.stats)
    return out

def failure(exc,s=None):
    code,sep,detail=str(exc).partition(':')
    x=dict(status='BLOCKED',code=code[:150],release='BLOCKED',integration='BLOCKED',fallback=False)
    if sep:x['detail']=detail[:100]
    if getattr(exc,'__notes__',None):x['secondary']=exc.__notes__
    if s is not None and hasattr(s,'t'):
        x['recovery']=getattr(s,'recovery_effects',None)
        try:
            current=recovery.state(s)
            x.update(registered_events=current['head']['sequence'],reservation_pending=current['permit'] is not None,
                     public_records=len(list((s.r/'attestations').iterdir())))
        except Exception:x['reservation_pending']='UNKNOWN'
    return x

def persistent(s,a):
    if a.action=='init':
        s.initialize()
        return dict(status='INITIALIZED',**s.root)
    need(a.root_key and a.pin,'EXTERNAL_TRUST_REQUIRED')
    s.resume(a.root_key,a.pin)
    if a.action=='drill':
        from drill import exercise
        return exercise(s,Session)
    if a.action=='cancel-audit':return dict(status='AUDITED',cancellations=s.cancellation_audit())
    if a.action=='recover':
        record=s.recover()
        if s.h['sequence']:
            with s.witness() as port:return dict(s.audit(port),recovery=record)
        return dict(status='RECONCILED',recovery=record,cancellations=s.cancellation_audit())
    need(not (s.base/'transactions/pending.json').exists(),'RECOVERY_REQUIRED')
    if a.action=='issue':s.issue()
    elif a.action=='revoke':
        need(a.target and re.fullmatch('RUN-[0-9a-f]{32}',a.target),'TARGET_REQUIRED')
        s.issue(a.target)
    with s.witness() as port:return s.audit(port)

def main():
    import argparse,pwd,fcntl
    from contextlib import ExitStack
    durable=('init','issue','recover','audit','revoke','cancel-audit','drill')
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['probe','trial','matrix',*durable])
    p.add_argument('--root-key')
    p.add_argument('--pin')
    p.add_argument('--target')
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    need(os.geteuid()==0 and sys.platform=='linux','SEPARATE_UID_LAB_REQUIRED')
    need(Path('/.dockerenv').exists() or Path('/run/.containerenv').exists(),'DISPOSABLE_CONTAINER_REQUIRED')
    need(not a.out.exists(),'OUTPUT_ALREADY_EXISTS')
    os.umask(0o022)
    for i in range(48101,48107):
        try:pwd.getpwuid(i)
        except KeyError:continue
        raise ValueError('LAB_UID_IN_USE')
    with ExitStack() as stack:
        if a.action in durable:
            volume=Path('/state')
            # Linux can mount a Docker volume on the same device as its parent.
            # Verify the exact mount in this namespace. Do not accept an ordinary directory.
            entries=Path('/proc/self/mountinfo').read_bytes().splitlines()
            mounts=[row.split() for row in entries if row.split()[4]==b'/state']
            need(len(mounts)==1 and b'rw' in mounts[0][5].split(b',') and volume.is_dir()
                 and not volume.is_symlink() and volume.stat().st_uid==0
                 and not volume.stat().st_mode&0o022,'DEDICATED_VOLUME_REQUIRED')
            lock=stack.enter_context((volume/'lock').open('a+b'))
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            base=volume/'site'
            if a.action=='init':base.mkdir()
            need(base.is_dir() and not base.is_symlink(),'SITE_REQUIRED')
        else:base=Path(stack.enter_context(tempfile.TemporaryDirectory(dir='/tmp')))
        s=Session(base)
        try:
            if a.action in durable:result=persistent(s,a)
            else:
                result=run_session(s,a.action!='trial')
                if a.action=='matrix':
                    from changes import matrix
                    result['matrix']=matrix(s)
        except Exception as exc:result=failure(exc,s)
        a.out.mkdir()
        if s.site.exists():shutil.copytree(s.site,a.out/'public-copy',symlinks=True)
        publish_json(a.out/'result.json',result)
        return {k:v for k,v in result.items() if k not in ('proof','audits','matrix')}

if __name__=='__main__':
    try:x=main()
    except Exception as e:x=failure(e)
    print(json.dumps(x,indent=2))
    raise SystemExit(0 if x['status'] in ('PASS','PROBES_ONLY','RECONCILED','AUDITED','INITIALIZED') else 2)
