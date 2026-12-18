"""One process per authority invocation. Only the witness owns the SQLite state."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from core import (call,dispatch,role,need,check,check_body,check_event,decode,encode,
                  hashlib,head,policy,read,sha,sign,write,Ed25519PrivateKey)
from datetime import datetime,timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
import os, secrets, sqlite3


def connect(home):
    db=home/'log.sqlite'
    need(db.is_file() and not db.is_symlink(),'WITNESS_STORE_MISSING')
    return sqlite3.connect(db.resolve().as_uri()+'?mode=rw',uri=True,timeout=5)


from cancellations import request, verify_receipt

def validate_index(db,t,heads,events,pending):
    expected={state:{} for state in ('OPEN','CANCELLED','REGISTERED')}
    used_requests=set()
    used_tickets=set()
    def add(state,ticket,request_id=None):
        key=sha(request(ticket))
        tag=sha(ticket)
        need(request_id is None or key==request_id,'CANCEL_REQUEST_MISMATCH')
        need(key not in used_requests and tag not in used_tickets,'RESERVATION_NOT_DISJOINT')
        expected[state][key]=tag
        used_requests.add(key)
        used_tickets.add(tag)
    if pending is not None:
        need(pending['policy']==sha(t) and encode(pending['head'])==encode(heads[-1]),'PENDING_HEAD_MISMATCH')
        add('OPEN',pending)
    for body in events:add('REGISTERED',body['permit']['ticket'])
    for k,raw in db.execute('select request,receipt from cancellations'):
        record=decode(raw)
        verify_receipt(t,heads,k,record)
        add('CANCELLED',record['payload']['permit']['ticket'],k)
    actual={k:{} for k in expected}
    seen=set()
    for k,tag,state in db.execute('select request,ticket,disposition from reservations'):
        need(state in expected,'UNKNOWN_RESERVATION_DISPOSITION')
        need(k not in seen,'DUPLICATE_RESERVATION')
        seen.add(k)
        actual[state][k]=tag
    if set(actual['CANCELLED'])-set(expected['CANCELLED']):
        raise ValueError('WITNESS_CANCELLATION_MISSING')
    for state,code in [('REGISTERED','REGISTERED_INDEX_MISMATCH'),('OPEN','RESERVATION_INDEX_MISMATCH'),('CANCELLED','CANCEL_INDEX_MISMATCH')]:
        need(actual[state]==expected[state],code)

def snapshot(db,t):
    data=db.execute('select policy,pending from state where id=1').fetchone()
    need(data and data[0]==sha(t),'WITNESS_POLICY_MISMATCH')
    h=head(t)
    heads,events=[h],[]
    runs=set()
    revoked=set()
    for i,raw in db.execute('select seq,record from events order by seq'):
        obj=decode(raw)
        need(i==h['sequence']+1,'WITNESS_GAP')
        p=check_event(t,obj,i,h['digest'])
        rid=p['run_id']
        if p['kind']=='RUN':
            need(rid not in runs,'RUN_REUSED')
            runs.add(rid)
        else:
            need(rid in runs and rid not in revoked,'INVALID_REVOCATION_TARGET')
            revoked.add(rid)
        h=head(t,i,sha(obj))
        heads.append(h)
        events.append(p)
    pending=decode(data[1]) if data[1] is not None else None
    validate_index(db,t,heads,events,pending)
    return h,pending,runs,revoked


def change(home,t,key,action,d):
    db=connect(home)
    try:
        with db:
            db.execute('begin immediate')
            h,pending,runs,revoked=snapshot(db,t)
            permit=None if pending is None else dict(ticket=pending,signature=sign(key,'ticket',pending))
            if action=='cancellations':
                rows={k:decode(raw) for k,raw in db.execute('select request,receipt from cancellations order by request')}
                payload=dict(challenge=d['challenge'],policy=sha(t),head=h,pending=pending is not None,
                             pending_digest=sha(pending) if pending is not None else None,count=len(rows),records=rows)
                return dict(payload=payload,signature=sign(key,'cancellation-inventory',payload))
            if action=='state':
                report=dict(nonce=d['nonce'],policy=sha(t),head=h,permit=permit)
                return dict(payload=report,signature=sign(key,'state',report))
            if action=='cancel':
                need(pending is not None and encode(d['ticket'])==encode(pending),'CANCEL_CONFLICT')
                rid=sha(request(pending))
                q=dict(status='CANCELLED',policy=sha(t),request=rid,ticket=sha(pending),head=h,
                       permit=permit,requester=d['signature'],abandon=d['abandon'])
                row=dict(payload=q,signature=sign(key,'cancelled',q))
                db.execute('insert into cancellations values(?,?)',(rid,encode(row)))
                db.execute("update reservations set disposition='CANCELLED' where request=?",(rid,))
                db.execute('update state set pending=NULL where id=1')
                snapshot(db,t)
                return row
            if action=='begin':
                need(pending is None,'WITNESS_PENDING')
                req=d['request']
                check(t['keys'][role(req['kind'])],'begin',req,d['signature'],'UNAUTHORIZED_BEGIN')
                need(req['policy']==sha(t) and encode(req['head'])==encode(h),'WITNESS_CONFLICT')
                if req['kind']=='RUN':
                    import re
                    need(re.fullmatch('RUN-[0-9a-f]{32}',req['target']) and req['target'] not in runs,'BAD_RUN_ID')
                if req['kind']=='REVOKE':
                    need(req['target'] in runs and req['target'] not in revoked,'INVALID_REVOCATION_TARGET')
                ticket=dict(req,nonce=secrets.token_hex(32))
                db.execute('update state set pending=? where id=1',(encode(ticket),))
                db.execute("insert into reservations values(?,?,'OPEN')",(sha(req),sha(ticket)))
                snapshot(db,t)
                return dict(ticket=ticket,signature=sign(key,'ticket',ticket))
            need(action=='finish' and pending is not None,'NO_PENDING_ISSUANCE')
            n=h['sequence']+1
            p=check_event(t,d,n,h['digest'])
            need(p['ticket']==sha(pending) and p['kind']==pending['kind'],'TICKET_MISMATCH')
            if p['kind']=='RUN':
                need(p['run_id'] not in runs,'RUN_REUSED')
            else:
                need(p['run_id']==pending['target'],'TARGET_MISMATCH')
            db.execute('insert into events values (?,?)',(n,encode(d)))
            db.execute('update state set pending=NULL where id=1')
            db.execute("update reservations set disposition='REGISTERED' where ticket=?",(sha(pending),))
            snapshot(db,t)
            return head(t,n,sha(d))
    finally:
        db.close()


def serve(home,t,key,control=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_GET(self):
            import re
            m=re.fullmatch('/v1/head/([0-9a-f]{64})',self.path)
            if not m:
                self.send_error(400)
                return
            try:
                db=connect(home)
                try:
                    db.execute('begin')
                    h,pending,_,_=snapshot(db,t)
                finally:
                    db.close()
                payload=dict(nonce=m[1],policy=sha(t),head=h,busy=pending is not None)
                raw=encode(dict(payload=payload,signature=sign(key,'live',payload)))
            except Exception:
                self.send_error(503)
                return
            self.send_response(200)
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
    with HTTPServer(('127.0.0.1',0),Handler) as srv:
        print(srv.server_port,flush=True)
        if control is None:srv.serve_forever()
        else:
            import select
            srv.timeout=2
            while True:
                ready,_,_=select.select([control,srv],[],[])
                if control in ready:break
                srv.handle_request()


