import errno,json,os,sys
from pathlib import Path

def check(p,mode):
    try:
        fd=os.open(p,mode|os.O_NOFOLLOW)
    except OSError as e:
        if e.errno in (errno.ENOENT,errno.EACCES,errno.EPERM,errno.EROFS):
            return 'DENIED'
        raise
    os.close(fd)
    return 'ALLOWED'

def run_job():
    if Path.cwd()!=Path('/kit') or not Path('/output').is_dir():
        raise RuntimeError('BAD_LAYOUT')
    req=json.loads(sys.stdin.readline())
    checks={k:{'read':check(v,os.O_RDONLY),'write':check(v,os.O_WRONLY)}
            for k,v in req['targets'].items()}
    readonly=all(Path(p).is_file() and check(p,os.O_WRONLY)=='DENIED'
                 for p in ('spec/history.json','rc4/inside.py','audit.py','rc2/history.py'))
    ns={n:os.stat('/proc/self/ns/'+n).st_ino for n in ('mnt','net','user','pid','ipc','uts')}
    print(json.dumps(dict(access=checks,readonly=readonly,namespaces=ns,nonce=req['nonce'])),flush=True)
    if json.loads(sys.stdin.readline())!={'start':req['nonce']} or not readonly:
        raise RuntimeError('NO_RELEASE')
    if req['run_id'] is None:
        import socket
        with socket.socket() as sock:sock.bind(('127.0.0.1',0))
        return 0
    sys.path.insert(0,'/kit')
    from conformance import publication
    publication.new_id=lambda: req['run_id']
    import run
    sys.argv=['run.py','--out','/output']
    return run.main()

if __name__=='__main__':
    raise SystemExit(run_job())
