"""Reader only needs a pinned policy, published evidence and the witness port."""
import http.client, secrets, shutil, tempfile
from contextlib import contextmanager
from core import (HERE,ROLES,call,check,check_event,decode,encode,entry,head,need,
                  policy,read,role,sha,subprocess,sys,write,ZERO)

def service(base,actor,op,body=None):
    return call('authority.py',[op,actor,base/actor],body)

def setup(base):
    base.mkdir(parents=True,exist_ok=False,mode=0o700)
    from core import fingerprint
    keys={r:service(base,r,'init') for r in ROLES}
    t=dict(version='3.2-RC',chain_id=secrets.token_hex(16),keys=keys,code=fingerprint(),
           pinned=call('worker.py',['pins']))
    for r in ROLES:
        service(base,r,'pin',t)
    write(base/'trust.json',t)
    public=base/'public'
    for p in ('reports/attestations','reports/runs','anchor'):
        (public/p).mkdir(parents=True)
    write(public/'anchor/head.json',head(t))
    return t

def walk(public,t,local):
    seq=local['sequence']
    need(type(seq) is int and seq>=0 and local['pending'] is False,'ISSUANCE_INCOMPLETE')
    root=public/'reports'
    need(len(list((root/'attestations').iterdir()))==seq,'LOG_LENGTH_MISMATCH')
    prev=ZERO
    for n in range(1,seq+1):
        e=read(entry(root,n))
        check_event(t,e,n,prev)
        prev=sha(e)
    need(encode(local)==encode(head(t,seq,prev)),'LOCAL_HEAD_MISMATCH')

def publish(base,negative=False,target=None,reason=None):
    base=base.resolve()
    t=read(base/'trust.json')
    policy(t)
    public=base/'public'
    root,anchor=public/'reports',public/'anchor'
    need(not any(p.is_symlink() for p in [public,root,anchor,root/'runs',root/'attestations']),
         'INVALID_PUBLIC_DIR')
    old=read(anchor/'head.json')
    walk(public,t,old)
    call('worker.py',['check',root,anchor])
    kind='REVOKE' if target is not None else 'RUN'
    if kind=='REVOKE':
        need(reason and reason.strip() and len(reason)<=300,'REASON_REQUIRED')
    actor=role(kind)
    req=dict(head=old,kind=kind,target=target,reason=reason,policy=sha(t),negative=negative)
    signed=service(base,actor,'request',req)
    permit=service(base,'witness','begin',signed)
    write(anchor/'head.json',dict(old,pending=True))
    with tempfile.TemporaryDirectory() as tmp:
        from pathlib import Path
        stage=Path(tmp)/'new'
        body=service(base,actor,'authorize',dict(permit=permit,stage=str(stage)))
        event=service(base,'issuer','issue',dict(permit=permit,body=body))
        check_event(t,event,old['sequence']+1,old['digest'])
        if kind=='RUN':
            rid=body['run_id']
            shutil.copytree(stage/'runs'/rid,root/'runs'/rid)
            for name in ('latest.json','summary.json','review.html','latest-success.json'):
                if (stage/name).is_file():
                    import os
                    fd,temp=tempfile.mkstemp(dir=root)
                    with os.fdopen(fd,'wb') as f:
                        f.write((stage/name).read_bytes())
                        f.flush()
                        os.fsync(f.fileno())
                    os.replace(temp,root/name)
        path=entry(root,body['sequence'])
        need(not path.exists(),'EVENT_EXISTS')
        write(path,event)
        next_head=head(t,body['sequence'],sha(event))
        write(anchor/'head.json',next_head)
        walk(public,t,next_head)
        call('worker.py',['check',root,anchor])
        confirmed=service(base,'witness','finish',event)
        need(encode(confirmed)==encode(next_head),'PUBLICATION_CONFLICT')
    return dict(run_id=body['run_id'],sequence=body['sequence'],
                status=body.get('pointer',{}).get('status','REVOKED'),integration='BLOCKED')

@contextmanager
def serving(home):
    p=subprocess.Popen([sys.executable,'-I','-B',str(HERE/'authority.py'),'serve',str(home.resolve())],
                       stdout=subprocess.PIPE,stdin=subprocess.DEVNULL)
    try:
        first=p.stdout.readline()
        need(first,'WITNESS_UNAVAILABLE')
        yield int(first)
    finally:
        p.terminate()
        p.wait(timeout=10)
        p.stdout.close()

def fetch(port,nonce):
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=4)
    try:
        conn.request('GET','/v1/head/'+nonce)
        response=conn.getresponse()
        need(response.status==200,'WITNESS_UNAVAILABLE')
        return decode(response.read(16384))
    except (OSError,http.client.HTTPException) as exc:
        raise ValueError('WITNESS_UNAVAILABLE') from exc
    finally:
        conn.close()

def validate(t,receipt,nonce=None):
    p=receipt['payload']
    check(t['keys']['witness'],'live',p,receipt['signature'],'BAD_WITNESS_SIGNATURE')
    need(p['policy']==sha(t),'WITNESS_POLICY_MISMATCH')
    if nonce is not None:
        need(p['nonce']==nonce,'REPLAYED_WITNESS_RESPONSE')
    need(p['busy'] is False,'WITNESS_PENDING')
    return p['head']

def live(port,t):
    nonce=secrets.token_hex(32)
    receipt=fetch(port,nonce)
    return validate(t,receipt,nonce),receipt

def audit_live(public,trust,port,last=False,floor=None):
    out=dict(status='BLOCKED',integration='BLOCKED',witness='UNVERIFIED',freshness='UNKNOWN',
             replay='NOT_RUN',model_reexecuted=False)
    try:
        t=read(trust)
        policy(t)
        h,receipt=live(port,t)
        seq=h['sequence']
        out.update(witness='VALID',witness_sequence=seq)
        r=public/'reports'
        a=public/'anchor'
        if floor is not None:
            prior=validate(t,read(floor))
            i=prior['sequence']
            need(seq>=i,'WITNESS_ROLLBACK')
            if i:
                need(prior['digest']==sha(read(entry(r,i))),'CHECKPOINT_FORK')
        local=read(a/'head.json')
        out['local_sequence']=local['sequence']
        if local['sequence']<seq:
            out['freshness']='STALE'
            raise ValueError('ANCHOR_ROLLBACK')
        need(encode(h)==encode(local),'WITNESS_HEAD_MISMATCH')
        walk(public,t,local)
        result=call('worker.py',['replay',r.resolve(),a.resolve()],dict(last=last))
        h2,receipt=live(port,t)
        need(encode(h2)==encode(h)==encode(read(a/'head.json')),'WITNESS_CHANGED')
        walk(public,t,local)
        out.update(result,witness='VALID',receipt=receipt)
    except Exception as exc:
        code=str(exc)
        out.update(status='BLOCKED',code=code if code.isidentifier() and code.isupper() else 'RC_AUDIT_ERROR')
    return out

def archived(public,trust,proof):
    """Verify a historic snapshot without making a freshness claim."""
    out=dict(status='BLOCKED',code='LIVE_WITNESS_REQUIRED',freshness='UNKNOWN',
             integration='BLOCKED',replay='NOT_RUN',archive_signature='UNVERIFIED')
    try:
        t=read(trust)
        policy(t)
        h=validate(t,read(proof))
        anchor=public/'anchor'
        local=read(anchor/'head.json')
        need(encode(local)==encode(h),'RECEIPT_MISMATCH')
        walk(public,t,local)
        result=call('worker.py',['replay',(public/'reports').resolve(),anchor.resolve()],dict(last=False))
        out.update(archive_signature='VALID',snapshot_status=result['status'],
                   replay=result['replay'],cases=result.get('cases',0),
                   run_id=result.get('run_id'),sequence=h['sequence'])
        if result['status']!='PASS':
            out['code']=result.get('code','ARCHIVE_NOT_PASSED')
    except Exception as exc:
        out['code']=str(exc)[:100] or 'ARCHIVE_ERROR'
    return out
