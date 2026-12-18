"""Linux role boundary. Probe read/write opens without reading bytes or changing data."""
from pathlib import Path
import errno,os,stat,sys
from core import need,check,sha
NAMES=('approver','verifier','issuer','revoker','witness','auditor')
ASSETS={'approver':'approver/secret','verifier':'verifier/secret','issuer':'issuer/secret',
        'auditor':'auditor/secret','revoker':'revoker/secret','witness':'witness/secret','ledger':'witness/log.sqlite',
        'checkpoint':'auditor/current.json'}

def owner(asset):
    return ASSETS[asset].split('/')[0]

def distinct(ids):
    need(set(ids)==set(NAMES) and len(set(ids.values()))==len(NAMES)
         and all(type(i) is int and i>0 for i in ids.values()),'DISTINCT_UID_REQUIRED')

def identity(base,ids,name):
    distinct(ids)
    need(sys.platform=='linux' and os.getresuid()==(ids[name],)*3,'WRONG_OS_IDENTITY')
    need(os.getresgid()==(ids[name],)*3 and os.getgroups()==[],'WRONG_OS_GROUP')
    statline=Path('/proc/self/status').read_text().splitlines()
    for field in ('CapEff','CapPrm','CapAmb'):
        need(int(next(line.split()[1] for line in statline if line.startswith(field+':')),16)==0,'EXCESS_CAPABILITIES')
    for d in (base,base/name):
        s=d.lstat()
        need(stat.S_ISDIR(s.st_mode) and not d.is_symlink(),'BAD_DIRECTORY')
        if d==base:
            need(s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o755,'UNPROTECTED_PARENT')
        else:
            need(s.st_uid==ids[name] and stat.S_IMODE(s.st_mode)==0o700,'WRONG_OWNER')

def attempt(path,flags):
    try:
        fd=os.open(path,flags|os.O_NOFOLLOW|os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno in (errno.EACCES,errno.EPERM):
            return 'DENIED'
        raise ValueError('PROBE_UNAVAILABLE') from exc
    os.close(fd)
    return 'ALLOWED'

def expected(name):
    return {k:dict(read='ALLOWED' if owner(k)==name else 'DENIED',
                   write='ALLOWED' if owner(k)==name else 'DENIED') for k in ASSETS}

def probe(base,ids,name):
    identity(base,ids,name)
    results={}
    for k,v in ASSETS.items():
        path=base/v
        if owner(k)==name:
            s=path.lstat()
            need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==ids[name]
                 and not s.st_mode&0o077,'UNSAFE_PRIVATE_FILE')
        results[k]=dict(read=attempt(path,os.O_RDONLY),write=attempt(path,os.O_WRONLY))
    need(results==expected(name),'ROLE_ACCESS_MISMATCH')
    return results

def verify_probes(t,rows,nonce):
    need(set(rows)==set(NAMES),'ROLE_PROOF_INCOMPLETE')
    for name in NAMES:
        item=rows[name]
        p=dict(role=name,uid=t['uids'][name],nonce=nonce,policy=sha(t),access=expected(name))
        need(item['payload']==p,'ROLE_PROOF_MISMATCH')
        check(t['keys'][name],'probe/'+name,p,item['signature'],'ROLE_PROOF_SIGNATURE')
