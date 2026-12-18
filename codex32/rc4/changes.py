"""Only private disposable test files, never a role's actual key or database."""
from core import check,need,sha
from acl import NAMES
import secrets,os,re
def measure(base,r,d):
    nonce=d['nonce']
    need(re.fullmatch('[0-9a-f]{64}',nonce),'BAD_NONCE')
    output=[]
    for folder in (*NAMES,'auditor/receipts'):
        own=folder.split('/')[0]==r
        for op in ('write','rename','delete'):
            p=base/folder/('probe-'+nonce+'-'+op)
            q=p.with_suffix('.moved')
            if d['step']=='init':
                if own:
                    with p.open('xb') as f:f.write(b'probe')
                continue
            if d['step']=='check':
                if own:need(p.read_bytes()==b'probe' and not q.exists(),'FILE_CHANGED')
                continue
            need(d['step']=='test','BAD_STEP')
            try:
                if op=='write':
                    with p.open('r+b') as f:f.write(b'trial')
                    if own:p.write_bytes(b'probe')
                if op=='rename':
                    p.rename(q)
                    if own:q.rename(p)
                if op=='delete':
                    p.unlink()
                    if own:p.write_bytes(b'probe')
                allowed=True
            except PermissionError:allowed=False
            need(allowed==own,'WRONG_FILE_PERMISSION')
            output.append(dict(folder=folder,op=op,allowed=allowed))
    return output

def matrix(s):
    nonce=secrets.token_hex(32)
    proofs=[]
    for step in ('init','test','check'):
        for r in NAMES:
            ans=s.ask(r,'matrix',dict(nonce=nonce,step=step))
            p=ans['payload']
            check(s.t['keys'][r],'matrix',p,ans['signature'],'BAD_ROLE_SIGNATURE')
            need(p['role']==r and p['uid']==s.ids[r] and p['step']==step and p['nonce']==nonce and p['policy']==sha(s.t),'MATRIX_BINDING')
            proofs.append(ans)
    rows=[x for p in proofs for x in p['payload']['rows']]
    need(len(rows)==126 and sum(x['allowed'] for x in rows)==21,'MATRIX_COUNT')
    return dict(allowed=21,denied=105,proofs=proofs)
