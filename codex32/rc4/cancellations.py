"""Validate inventory and all local receipts before repairing any missing evidence."""
import re,secrets
from core import need,check,read,encode,sha,entry,head,role,check_event

def request(ticket):
    return {k:v for k,v in ticket.items() if k!='nonce'}

def verify_receipt(t,heads,key,record):
    need(re.fullmatch('[0-9a-f]{64}',key),'INVALID_REQUEST_KEY')
    q=record['payload']
    check(t['keys']['witness'],'cancelled',q,record['signature'],'BAD_CANCEL_RECEIPT')
    permit=q['permit']
    ticket=permit['ticket']
    check(t['keys']['witness'],'ticket',ticket,permit['signature'],'INVALID_TICKET')
    req=request(ticket)
    need(key==q['request']==sha(req) and q['ticket']==sha(ticket),'CANCEL_REQUEST_MISMATCH')
    need(q['status']=='CANCELLED' and q['policy']==req['policy']==sha(t),'CANCEL_POLICY_MISMATCH')
    check(t['keys'][role(req['kind'])],'cancel',ticket,q['requester'],'CANCEL_DENIED')
    check(t['keys']['issuer'],'abandon',ticket,q['abandon'],'ISSUER_CLEARANCE_REQUIRED')
    n=q['head']['sequence']
    need(type(n) is int and 0<=n<len(heads) and encode(heads[n])==encode(q['head'])==encode(ticket['head']),'CANCEL_HEAD_MISMATCH')
    return q

def verify(t,r,proof,reference,nonce=None,*,permit=None,tail=None):
    p=proof['payload']
    check(t['keys']['witness'],'cancellation-inventory',p,proof['signature'],'INVALID_INVENTORY_SIGNATURE')
    if nonce is not None:
        need(p['challenge']==nonce,'STALE_CANCELLATION_RESPONSE')
    need(p['policy']==sha(t) and encode(p['head'])==encode(reference),'INVENTORY_HEAD_MISMATCH')
    need(p['pending'] is (permit is not None) and p['pending_digest']==(
         sha(permit['ticket']) if permit is not None else None),'WITNESS_PENDING')
    rows=p['records']
    need(type(rows) is dict and len(rows)==p['count'],'CANCELLATION_COUNT_MISMATCH')
    h=head(t)
    heads=[h]
    used=set()
    for i in range(1,reference['sequence']+1):
        path=entry(r,i)
        if tail is not None and i==reference['sequence']:
            if path.exists() or path.is_symlink():
                need(path.is_file() and not path.is_symlink() and path.read_bytes()==encode(tail)+b'\n','PUBLICATION_CONFLICT')
            event=tail
        else:event=read(path)
        body=check_event(t,event,i,h['digest'])
        used.add(body['ticket'])
        used.add(sha(request(body['permit']['ticket'])))
        h=head(t,i,sha(event))
        heads.append(h)
    need(encode(h)==encode(reference),'INVENTORY_CHAIN_MISMATCH')
    for key,record in rows.items():
        q=verify_receipt(t,heads,key,record)
        need(key not in used and q['ticket'] not in used,'CANCELLED_BUT_REGISTERED')
        used.update((key,q['ticket']))
    return rows

def query(s,h,*,permit=None,tail=None):
    nonce=secrets.token_hex(32)
    proof=s.ask('witness','cancellations',dict(challenge=nonce))
    return proof,verify(s.t,s.r,proof,h,nonce,permit=permit,tail=tail)

def compare_or_add(path,value,put,code):
    if path.exists() or path.is_symlink():
        need(not path.is_symlink() and encode(read(path))==encode(value),code)
    else:put(path,value)

def summary(q):
    return dict(result='ABORTED',request=q['request'],head=q['head'],ticket=q['ticket'],
                target=q['permit']['ticket']['target'])

def history(s,h,put=None,*,journal=False,permit=None,tail=None,plan=False):
    proof,rows=query(s,h,permit=permit,tail=tail)
    folder=s.base/'transactions'
    if not folder.exists():need(not rows,'MISSING_RECOVERY_STORE')
    existing={p.name for p in folder.glob('*.cancelled.json')}
    need(existing<={k+'.cancelled.json' for k in rows},'UNREGISTERED_CANCELLATION')
    for path in folder.glob('*.json'):
        if path.name=='pending.json':
            need(journal,'RECOVERY_REQUIRED')
            continue
        if path.name.endswith('.cancelled.json'):continue
        record=read(path)
        need(path.stem==record['request'],'BAD_RECOVERY_INDEX')
        if record['result']=='ABORTED' and record['ticket'] is not None:
            need(path.stem in rows,'WITNESS_CANCELLATION_MISSING')
    missing=[]
    for key,receipt in rows.items():
        compare_or_add(folder/(key+'.cancelled.json'),receipt,lambda *a:missing.append(a),'LOCAL_RECEIPT_CONFLICT')
        compare_or_add(folder/(key+'.json'),summary(receipt['payload']),lambda *a:missing.append(a),'RECOVERY_SUMMARY_CONFLICT')
    if plan:return missing,proof
    need(not missing or put is not None,'CANCELLATION_HISTORY_INCOMPLETE')
    for path,data in missing:
        put(path,data)
        need(encode(read(path))==encode(data),'RESTORE_FAILED')
    return dict(status='MATCH',count=len(rows),restored_files=len(missing)),proof
