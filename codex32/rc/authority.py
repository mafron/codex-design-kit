"""One process per authority invocation. Only the witness owns the SQLite state."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from core import (call,dispatch,role,need,check,check_body,check_event,decode,encode,
                  hashlib,head,policy,read,sha,sign,write,Ed25519PrivateKey)
from datetime import datetime,timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
import os, secrets, sqlite3


def initialize(home,r):
    need(r in ('verifier','issuer','revoker','witness'),'BAD_ROLE')
    home.mkdir(mode=0o700,parents=True,exist_ok=False)
    k=Ed25519PrivateKey.generate()
    write(home/'secret',k.private_bytes_raw().hex())
    return k.public_key().public_bytes_raw().hex()


def load(home,r):
    t=read(home/'policy.json')
    policy(t)
    k=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(read(home/'secret')))
    need(k.public_key().public_bytes_raw().hex()==t['keys'][r],'WRONG_ROLE_KEY')
    return t,k


def connect(home):
    db=home/'log.sqlite'
    need(db.is_file() and not db.is_symlink(),'WITNESS_STORE_MISSING')
    return sqlite3.connect(db.resolve().as_uri()+'?mode=rw',uri=True,timeout=5)


def snapshot(db,t):
    data=db.execute('select policy,pending from state where id=1').fetchone()
    need(data and data[0]==sha(t),'WITNESS_POLICY_MISMATCH')
    h=head(t)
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
    return h,decode(data[1]) if data[1] else None,runs,revoked


def change(home,t,key,action,d):
    db=connect(home)
    try:
        with db:
            db.execute('begin immediate')
            h,pending,runs,revoked=snapshot(db,t)
            if action=='begin':
                need(pending is None,'WITNESS_PENDING')
                req=d['request']
                check(t['keys'][role(req['kind'])],'begin',req,d['signature'],'UNAUTHORIZED_BEGIN')
                need(req['policy']==sha(t) and encode(req['head'])==encode(h),'WITNESS_CONFLICT')
                if req['kind']=='REVOKE':
                    need(req['target'] in runs and req['target'] not in revoked,'INVALID_REVOCATION_TARGET')
                ticket=dict(req,nonce=secrets.token_hex(32))
                db.execute('update state set pending=? where id=1',(encode(ticket),))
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
            return head(t,n,sha(d))
    finally:
        db.close()


def serve(home):
    t,key=load(home,'witness')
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
        srv.serve_forever()


def main(args,d):
    action,r,path=args
    home=Path(path)
    if action=='init':
        return initialize(home,r)
    if action=='pin':
        need(not (home/'policy.json').exists(),'ALREADY_PINNED')
        policy(d)
        write(home/'policy.json',d)
        if r=='witness':
            with sqlite3.connect(home/'log.sqlite') as db:
                db.execute('create table state(id integer primary key, policy text, pending blob)')
                db.execute('insert into state values (1,?,null)',(sha(d),))
                db.execute('create table events(seq integer primary key,record blob not null)')
        return True
    t,key=load(home,r)
    if r=='witness':
        return change(home,t,key,action,d)
    if action=='request':
        need(role(d['kind'])==r and d['policy']==sha(t),'WRONG_REQUEST_ROLE')
        return dict(request=d,signature=sign(key,'begin',d))
    ticket=d['permit']['ticket']
    check(t['keys']['witness'],'ticket',ticket,d['permit']['signature'],'INVALID_TICKET')
    need(ticket['policy']==sha(t),'FOREIGN_TICKET')
    h=ticket['head']
    if r=='issuer':
        need(action=='issue','BAD_OPERATION')
        p=d['body']
        check_body(t,p)
        need(p['ticket']==sha(ticket) and p['kind']==ticket['kind']
             and p['sequence']==h['sequence']+1 and p['previous_manifest_sha256']==h['digest'],
             'TICKET_MISMATCH')
        if p['kind']=='REVOKE':
            need(p['run_id']==ticket['target'],'TARGET_MISMATCH')
        return dict(payload=p,signature=sign(key,'issuer',p))
    need(action=='authorize' and role(ticket['kind'])==r,'WRONG_AUTHORIZER')
    if r=='verifier':
        path=Path(d['stage'])
        need(not path.exists(),'STAGE_EXISTS')
        path.mkdir()
        (path/'runs').mkdir()
        body=call('worker.py',['run',path],dict(negative=ticket['negative']))
        policy(t)
        body['artifacts']=t['pinned']
    else:
        body=dict(kind='REVOKE',run_id=ticket['target'],reason=ticket['reason'])
    body.update(evidence_version='3.2',policy=sha(t),sequence=h['sequence']+1,
                previous_manifest_sha256=h['digest'],ticket=sha(ticket),chain_id=t['chain_id'],
                issued_at=datetime.now(timezone.utc).isoformat(),
                key_id=hashlib.sha256(bytes.fromhex(t['keys']['issuer'])).hexdigest())
    body['authorization']=sign(key,r,body)
    check_body(t,body)
    return body

if __name__=='__main__':
    if sys.argv[1]=='serve':
        serve(Path(sys.argv[2]))
    else:
        dispatch(main)
