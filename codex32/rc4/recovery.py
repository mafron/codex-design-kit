"""Single writer. Validate history before each consequential step."""
import fcntl,os,secrets,cancellations,hashlib
from contextlib import contextmanager
from core import need,check,check_body,check_event,encode,sha,head,entry,read,write,role,syncdir
from history import chain,indexes,inspect_one

def same(x,y):return encode(x)==encode(y)

@contextmanager
def locked(s):
    directory=s.base/'transactions'
    directory.mkdir(mode=0o700,exist_ok=True)
    need(not directory.is_symlink() and directory.stat().st_uid==os.geteuid() and
         not directory.stat().st_mode&0o077,'UNSAFE_TRANSACTION_STORE')
    with (directory/'lock').open('a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield directory/'pending.json'

def state(s):
    nonce=secrets.token_hex(32)
    answer=s.ask('witness','state',dict(nonce=nonce))
    p=answer['payload']
    check(s.t['keys']['witness'],'state',p,answer['signature'],'BAD_WITNESS_STATE')
    need(p['nonce']==nonce and p['policy']==sha(s.t),'STALE_WITNESS_STATE')
    return p

def clean(s,h):
    need(same(read(s.a/'head.json'),h),'PUBLIC_HEAD_MISMATCH')
    if h['sequence']:
        runs,revoked=chain(s.r,s.t,h)
        indexes(s.r,h)
        for p in runs.values():need(inspect_one(s.r,p,revoked,False)['files']=='COMPLETE','PUBLIC_FILES_CHANGED')
    else:
        need(not any((s.r/'attestations').iterdir()) and not any((s.r/'runs').iterdir())
             and all(not (s.r/k).exists() for k in ('latest.json','latest-success.json','summary.json','review.html')),
             'UNEXPECTED_PUBLICATION')

def mark(s,**fields):
    report=getattr(s,'recovery_effects',None)
    if report is not None:report.update(fields)

def before_effect(s,path,j,h,permit,body=None,data=None):
    mark(s,preconditions_verified=False)
    previous=j['request']['head']
    tail=None
    if not same(h,previous):
        need(permit is None and body is not None and 'event' in j,'LEDGER_CONFLICT')
        tail=j['event']
        need(same(check_event(s.t,tail,previous['sequence']+1,previous['digest']),body),'EVENT_MISMATCH')
        need(same(h,head(s.t,previous['sequence']+1,sha(tail))),'LEDGER_CONFLICT')
    if tail is None:clean(s,previous)
    else:
        need(any(same(read(s.a/'head.json'),v) for v in (previous,h)),'PUBLIC_HEAD_CONFLICT')
        allowed={entry(s.r,i).name for i in range(1,h['sequence']+1)}
        need({p.name for p in (s.r/'attestations').iterdir()}<=allowed,'UNEXPECTED_PUBLICATION')
        folders=set()
        for i in range(1,h['sequence']):
            old=read(entry(s.r,i))['payload']
            if old['kind']=='RUN':
                folders.add(old['run_id'])
                need(inspect_one(s.r,old,set(),False)['files']=='COMPLETE','PUBLIC_FILES_CHANGED')
        if body['kind']=='RUN':
            folders.add(body['run_id'])
            folder=s.r/'runs'/body['run_id']
            need(not folder.is_symlink(),'LINK_REFUSED')
            if folder.exists():
                for file in folder.iterdir():
                    need(file.name in data and not file.is_symlink() and file.is_file()
                         and file.read_bytes()==data[file.name],'PUBLICATION_CONFLICT')
        need({p.name for p in (s.r/'runs').iterdir()}<=folders,'UNREGISTERED_RUN')
    _,proof=cancellations.history(s,h,journal=True,permit=permit,tail=tail,plan=True)
    key=sha(j['request'])
    if body is None:
        receipt=proof['payload']['records'].get(key)
        if receipt:need(same(receipt['payload']['permit'],j.get('permit')),'CANCEL_CONFLICT')
        elif j.get('permit') and not permit:raise ValueError('WITNESS_CANCELLATION_MISSING')
    summary_path=path.parent/(key+'.json')
    if summary_path.exists() or summary_path.is_symlink():
        expected=dict(result='COMPLETED' if body else 'ABORTED',request=key,target=j['request']['target'],
                      head=h,ticket=sha(j['permit']['ticket']) if j.get('permit') else None)
        need(permit is None and not summary_path.is_symlink() and same(read(summary_path),expected),'RECOVERY_SUMMARY_CONFLICT')
    mark(s,preconditions_verified=True)

def retire(s,path,j,outcome,h):
    s.h=h
    info=dict(result=outcome,request=sha(j['request']),target=j['request']['target'],head=h,
              ticket=sha(j['permit']['ticket']) if j.get('permit') else None)
    cancellations.history(s,h,journal=True,plan=True)
    cancellations.compare_or_add(path.parent/(info['request']+'.json'),info,write,'RECOVERY_SUMMARY_CONFLICT')
    info['cancellations'],_=cancellations.history(s,h,write,journal=True)
    path.unlink()
    syncdir(path.parent)
    return info

def advance(path,j,phase,**fields):
    j.update(phase=phase,**fields)
    write(path,j)

def reconcile(s,path):
    status=state(s)
    h,permit=status['head'],status['permit']
    if not path.exists():
        need(permit is None,'ORPHAN_RESERVATION')
        clean(s,h)
        s.h=h
        report,_=cancellations.history(s,h,write)
        mark(s,preconditions_verified=True)
        return dict(result='CLEAN',head=h,cancellations=report)
    j=read(path)
    req=j['request']
    key=role(req['kind'])
    check(s.t['keys'][key],'begin',req,j['signature'],'JOURNAL_SIGNATURE_INVALID')
    need(req['policy']==sha(s.t),'FOREIGN_JOURNAL')
    previous=req['head']
    if permit:
        ticket=permit['ticket']
        check(s.t['keys']['witness'],'ticket',ticket,permit['signature'],'INVALID_TICKET')
        need(same(previous,h) and same(cancellations.request(ticket),req)
             and (not j.get('permit') or same(j['permit'],permit)),'RECOVERY_CONFLICT')
    if 'proposal' not in j:
        need(j['phase'] in ('PREFLIGHT_OK','RESERVED') and 'event' not in j and same(previous,h),'RECOVERY_CONFLICT')
        before_effect(s,path,j,h,permit)
        if permit:
            if not j.get('permit'):advance(path,j,'RESERVED',permit=permit)
            refusal=s.ask('issuer','abandon',dict(permit=permit))
            cancel=s.ask(key,'cancel',dict(permit=permit))
            direct=s.ask('witness','cancel',dict(cancel,abandon=refusal))
        confirmed=state(s)
        need(confirmed['permit'] is None and same(confirmed['head'],h),'CANCEL_UNCONFIRMED')
        _,rows=cancellations.query(s,h)
        rid=sha(req)
        receipt=rows.get(rid)
        local=path.parent/(rid+'.cancelled.json')
        if receipt is None:
            need(not j.get('permit') and j['phase']=='PREFLIGHT_OK' and not local.exists()
                 and not local.is_symlink(),'WITNESS_CANCELLATION_MISSING')
        else:
            q=receipt['payload']
            need(same(q['head'],h) and same(j.get('permit'),q['permit']),'CANCEL_CONFLICT')
            if permit:need(same(receipt,direct),'CANCEL_RESPONSE_CONFLICT')
            cancellations.compare_or_add(local,receipt,write,'LOCAL_RECEIPT_CONFLICT')
        return retire(s,path,j,'ABORTED',h)
    proposal=j['proposal']
    body=proposal['body']
    check_body(s.t,body)
    need(same(body['permit'],j['permit']) and same(req,cancellations.request(body['permit']['ticket'])),'PROPOSAL_MISMATCH')
    data=s.validate(body,proposal['payload'])
    if 'event' not in j:
        need(permit is not None and same(previous,h),'MISSING_SIGNED_EVENT')
        before_effect(s,path,j,h,permit,body,data)
        mark(s,new_signature_created=None)
        signed=s.ask('issuer','issue',dict(permit=permit,body=body,describe=True))
        event=signed['event']
        mark(s,new_signature_created=signed['created'])
        advance(path,j,'SIGNED',event=event)
    event=j['event']
    n=previous['sequence']+1
    need(same(check_event(s.t,event,n,previous['digest']),body),'EVENT_MISMATCH')
    expected=head(s.t,n,sha(event))
    if permit:
        before_effect(s,path,j,h,permit,body,data)
        mark(s,new_event_registered=None)
        h=s.ask('witness','finish',event)
        mark(s,new_event_registered=True)
    need(same(h,expected),'LEDGER_CONFLICT')
    confirmed=state(s)
    need(confirmed['permit'] is None and same(confirmed['head'],expected),'REGISTRATION_NOT_CONFIRMED')
    before_effect(s,path,j,h,None,body,data)
    advance(path,j,'REGISTERED')
    pub_before=public_state(s)
    try:s.publish(event,data,expected)
    finally:mark(s,new_publication_created=public_state(s)!=pub_before)
    clean(s,expected)
    return retire(s,path,j,'COMPLETED',expected)

def public_state(s):
    return {str(p.relative_to(s.site)):hashlib.sha256(p.read_bytes()).hexdigest()
            for p in s.site.rglob('*') if p.is_file() and not p.is_symlink()}

def recover(s):
    s.recovery_effects=dict(preconditions_verified=False,new_signature_created=False,new_event_registered=False,
                            new_publication_created=False,journal_preserved=None,retryable_after_repair=False)
    with locked(s) as path:
        original=path.read_bytes() if path.is_file() and not path.is_symlink() else None
        try:
            result=reconcile(s,path)
            mark(s,journal_preserved=False)
            result['effects']=dict(s.recovery_effects)
            return result
        except Exception as exc:
            preserved=original is not None and path.is_file() and not path.is_symlink() and path.read_bytes()==original
            mark(s,journal_preserved=preserved,retryable_after_repair=preserved and str(exc) in
                 {'LOCAL_RECEIPT_CONFLICT','RECOVERY_SUMMARY_CONFLICT','REGISTERED_INDEX_MISMATCH',
                  'PUBLICATION_CONFLICT','WITNESS_CANCELLATION_MISSING','RESERVATION_INDEX_MISMATCH','CANCEL_INDEX_MISMATCH'})
            raise

def issue(s,target=None):
    s.recovery_effects=None
    with locked(s) as path:
        need(not path.exists(),'RECOVERY_REQUIRED')
        reconcile(s,path)
        kind='REVOKE' if target else 'RUN'
        r=role(kind)
        req=dict(head=s.h,kind=kind,target=target or 'RUN-'+secrets.token_hex(16),
                 policy=sha(s.t),reason='retention exercise' if target else None,attempt=secrets.token_hex(32))
        packet=s.ask(r,'request',req)
        need(same(req,{k:v for k,v in packet['request'].items() if k!='preflight'}),'REQUEST_MISMATCH')
        j=dict(packet)
        advance(path,j,'PREFLIGHT_OK')
        try:
            permit=s.ask('witness','begin',packet)
            advance(path,j,'RESERVED',permit=permit)
            proofs=s.probes(permit['ticket']['nonce'])
            proposal=s.ask(r,'authorize',dict(permit=permit,probes=proofs))
            s.validate(proposal['body'],proposal['payload'])
            advance(path,j,'VERIFIED',proposal=proposal)
            reconcile(s,path)
            s.records.append(req['target'])
            return req['target']
        except Exception as original:
            try:
                if path.exists() and 'proposal' not in read(path):reconcile(s,path)
            except Exception as secondary:original.add_note('RECOVERY_BLOCKED: '+str(secondary))
            raise
