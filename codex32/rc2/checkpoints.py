import os,fcntl
from core import encode,need,read,write,sha,entry
from client import validate

def initialize(path,t):
    path.mkdir(mode=0o700,parents=True,exist_ok=False)
    (path/'receipts').mkdir(mode=0o700)
    write(path/'current.json',dict(policy=sha(t),sequence=0,digest=None,count=0))

def previous(path,t):
    log=path/'receipts'
    need(path.is_dir() and not path.is_symlink() and log.is_dir() and not log.is_symlink(),
         'CHECKPOINT_STORE_MISSING')
    state=read(path/'current.json')
    need(state['policy']==sha(t),'CHECKPOINT_POLICY_MISMATCH')
    files=sorted(log.iterdir())
    need(state['count']==len(files),'CHECKPOINT_LOG_MISMATCH')
    tip=None
    n=0
    for f in files:
        tip=validate(t,read(f))
        seq=tip['sequence']
        need(type(seq) is int and seq>n and f.name==f'{seq:020d}.json','CHECKPOINT_ORDER')
        n=seq
    need(n==state['sequence'] and (tip['digest'] if tip else None)==state['digest'],
         'CHECKPOINT_HEAD_MISMATCH')
    return tip

def advance(path,t,receipt,reports):
    h=validate(t,receipt)
    need(not path.is_symlink(),'INVALID_CHECKPOINT_STORE')
    fd=os.open(path/'update.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        prior=previous(path,t)
        if prior is not None:
            n=prior['sequence']
            need(h['sequence']>=n,'WITNESS_ROLLBACK')
            need(prior['digest']==sha(read(entry(reports,n))),'CHECKPOINT_FORK')
            if h['sequence']==n:
                need(encode(prior)==encode(h),'CHECKPOINT_FORK')
                return
        i=h['sequence']
        need(i>0 and sha(read(entry(reports,i)))==h['digest'],'CHECKPOINT_FORK')
        count=read(path/'current.json')['count']
        with (path/'receipts'/f'{i:020d}.json').open('xb') as f:
            f.write(encode(receipt))
            f.flush()
            os.fsync(f.fileno())
        write(path/'current.json',dict(policy=sha(t),sequence=i,digest=h['digest'],count=count+1))
    finally:
        os.close(fd)
