"""An authority process runs as exactly one unprivileged, pre-assigned Linux UID."""
import os,sys,sqlite3,secrets,hashlib,tempfile
from pathlib import Path
from datetime import datetime,timezone
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent/'rc2')]
from core import dispatch,read,write,sha,sign,check,need,check_body,policy,role,call,Ed25519PrivateKey
from acl import identity,probe,verify_probes
from trust import approval,approved
from witness import serve,change
from checkpoints import initialize
from history import audit_history,digest
from worker import execute,measurements

def operate(base,r,action,d):
    home=base/r
    ids=read(base/'uids.json')
    identity(base,ids,r)
    if action=='initialize':
        need(not (home/'secret').exists() and not (home/'approved.json').exists(),'EXISTING_ROLE')
        key=Ed25519PrivateKey.generate()
        with (home/'secret').open('x') as f:
            f.write(key.private_bytes_raw().hex())
        return key.public_key().public_bytes_raw().hex()
    key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex((home/'secret').read_text()))
    pub=key.public_key().public_bytes_raw().hex()
    if action=='pins':
        need(r=='verifier','WRONG_ROLE')
        return call('recheck.py',['pins'])
    if action=='endorse':
        need(r=='approver' and not (home/'approved.json').exists(),'NOT_APPROVER')
        t=d['policy']
        policy(t)
        need(t['uids']==ids and pub==t['keys'][r] and t['measurements']==measurements()
             and t['pinned']==call('recheck.py',['pins']),'APPROVAL_MISMATCH')
        return approval(t,key)
    bundle=d['bundle'] if action=='enroll' else read(home/'approved.json')
    root=read(base/'root.json')
    t=approved(bundle,root['approver'],root['pin'])
    need(t['uids']==ids and t['keys'][r]==pub,'IDENTITY_MISMATCH')
    if action=='enroll':
        need(not (home/'approved.json').exists(),'ALREADY_ENROLLED')
        if r=='witness':
            with sqlite3.connect(home/'log.sqlite') as db:
                db.execute('create table state(id integer primary key,policy text,pending blob)')
                db.execute('insert into state values(1,?,NULL)',(sha(t),))
                db.execute('create table events(seq integer primary key,record blob not null)')
                db.execute('create table reservations(request text primary key,ticket text unique,disposition text not null)')
                db.execute('create table cancellations(request text primary key,receipt blob not null)')
        if r=='auditor':
            # The real checkpoint is inside a private directory. The probe opens its actual file.
            (home/'receipts').mkdir(mode=0o700)
            write(home/'current.json',dict(policy=sha(t),sequence=0,digest=None,count=0))
        write(home/'approved.json',bundle)
        return True
    access=probe(base,ids,r)
    if action=='matrix':
        from changes import measure
        payload=dict(role=r,uid=ids[r],nonce=d['nonce'],policy=sha(t),step=d['step'],rows=measure(base,r,d))
        return dict(payload=payload,signature=sign(key,'matrix',payload))
    if action=='probe':
        p=dict(role=r,uid=ids[r],nonce=d['nonce'],policy=sha(t),access=access)
        return dict(payload=p,signature=sign(key,'probe/'+r,p))
    if action=='audit':
        need(r=='auditor','NOT_AUDITOR')
        site=base/'publication'
        result=audit_history(site,port=d['port'],pin=root['disk_pin'],store=home)
        return result
    if r=='witness':
        if action=='serve':
            return serve(home,t,key,control=0)
        return change(home,t,key,action,d)
    if action=='request':
        need(role(d['kind'])==r and d['policy']==sha(t),'UNAUTHORIZED_REQUEST')
        if r=='verifier':
            import worker
            with tempfile.TemporaryDirectory() as work:
                root=Path(work).resolve()
                nonce=sha(d)
                report=worker.launch(base,t,root,root/'out',None,nonce)
                worker.verify_probe(report,nonce)
                d=dict(d,preflight=sha(report))
        return dict(request=d,signature=sign(key,'begin',d))
    permit=d['permit']
    ticket=permit['ticket']
    check(t['keys']['witness'],'ticket',ticket,permit['signature'],'INVALID_TICKET')
    need(ticket['policy']==sha(t),'FOREIGN_TICKET')
    if action=='cancel':
        need(role(ticket['kind'])==r,'WRONG_SIGNER')
        return dict(ticket=ticket,signature=sign(key,'cancel',ticket))
    if r=='issuer':
        import fcntl
        with (home/'lock').open('ab') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            issued=home/('issued-'+sha(ticket)+'.json')
            stop=home/('closed-'+sha(ticket)+'.json')
            if action=='abandon':
                need(not issued.exists(),'ISSUED')
                if not stop.exists():write(stop,sign(key,'abandon',ticket))
                return read(stop)
            need(action=='issue' and not stop.exists(),'SIGNING_FORBIDDEN')
            p=d['body']
            check_body(t,p)
            need(p['ticket']==sha(ticket) and p['permit']==permit,'WRONG_TICKET')
            created=not issued.exists()
            if created:write(issued,dict(payload=p,signature=sign(key,'issuer',p)))
            event=read(issued)
            need(sha(event['payload'])==sha(p),'ISSUER_CONFLICT')
            check(t['keys']['issuer'],'issuer',p,event['signature'],'INVALID_SIGNATURE')
            return dict(event=event,created=created) if d.get('describe') else event
    need(action=='authorize' and role(ticket['kind'])==r,'WRONG_SIGNER')
    verify_probes(t,d['probes'],ticket['nonce'])
    h=ticket['head']
    if r=='verifier':
        import re
        rid=ticket['target']
        need(re.fullmatch('RUN-[0-9a-f]{32}',rid),'BAD_RUN_ID')
        stage=home/rid
        need(not stage.exists(),'REUSED_TARGET')
        body=execute(base,t,ticket,stage)
        body['artifacts']=t['pinned']
    else:
        body=dict(kind='REVOKE',run_id=ticket['target'],reason=ticket['reason'])
    body.update(evidence_version='3.2-RC7-Rebuild',policy=sha(t),sequence=h['sequence']+1,
                previous_manifest_sha256=h['digest'],ticket=sha(ticket),chain_id=t['chain_id'],
                key_id=hashlib.sha256(bytes.fromhex(t['keys']['issuer'])).hexdigest(),
                issued_at=datetime.now(timezone.utc).isoformat(),permit=permit,probes=d['probes'])
    body['authorization']=sign(key,r,body)
    check_body(t,body)
    if r=='verifier':
        from base64 import b64encode
        directory=stage/'runs'/rid
        payload={name:b64encode((directory/name).read_bytes()).decode() for name in
                 [*body['files'],'manifest.json']}
    else:
        payload={}
    return dict(body=body,payload=payload)

def main(args,d):
    r,base,action=args
    os.umask(0o077)
    return operate(Path(base),r,action,d)

if __name__=='__main__':
    if sys.argv[3]=='serve':
        main(sys.argv[1:],{})
    else:
        dispatch(main)
