"""Strict host launcher. Only the designated verifier calls this function."""
from pathlib import Path
import os,sys,sqlite3,subprocess,selectors,shutil,tempfile,hashlib,importlib.metadata
from core import ROOT,HERE,sha,encode,decode,read,need,call,policy
from acl import ASSETS
BWRAP=Path('/usr/bin/bwrap')
NS=('mnt','net','user','pid','ipc','uts')
OBJECTS=tuple(ASSETS)+('policy',)
FLAGS=['--unshare-user','--unshare-pid','--unshare-net','--unshare-ipc','--unshare-uts',
       '--new-session','--die-with-parent','--cap-drop','ALL','--disable-userns','--clearenv',
       '--setenv','PATH','/usr/bin:/bin','--setenv','HOME','/tmp','--setenv','TMPDIR','/tmp',
       '--setenv','LANG','C.UTF-8','--proc','/proc','--dev','/dev','--tmpfs','/tmp']
SEMANTIC='742fdca1ace8392e68aa78f4bf773e73af4f4e80f1733cd003e8467554417bd9'

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def measurements():
    need(sys.platform=='linux' and BWRAP.is_file() and not BWRAP.is_symlink(),'ISOLATION_UNAVAILABLE')
    return dict(profile_sha256=sha([FLAGS,NS,OBJECTS]),bwrap_sha256=digest(BWRAP),
         runtime_sha256=sha(dict(python=sys.version,binary=digest(Path(sys.executable)),sqlite=sqlite3.sqlite_version,
         packages={n:importlib.metadata.version(n) for n in ('cryptography','PyYAML','jsonschema')})),
         launcher_sha256=digest(Path(__file__)),audit_sha256=sha({p.name:digest(p) for p in (ROOT/'rc2').glob('*.py')}))

def project(dest):
    patterns=['*.py','applications/*.py','engine31/*.py','adapters/*.py','mutation/*.py',
              'conformance/*.py','spec/*.json','spec/*.yaml','contracts/*.json',
              'reference/preview/**/*.py','reference/preview/results/*.json','rc4/inside.py','rc2/history.py']
    for glob in patterns:
        for p in ROOT.glob(glob):
            need(p.resolve()==p and p.is_file(),'UNSAFE_KIT')
            q=dest/p.relative_to(ROOT)
            q.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(p,q)
            need(digest(q)==digest(p),'COPY_MISMATCH')

def command(kit,out,fd,base):
    args=[str(BWRAP),*FLAGS,'--info-fd',str(fd)]
    mounts=[]
    for name in ('/usr','/lib','/lib64','/bin'):
        p=Path(name)
        if p.is_symlink():
            args+=['--symlink',os.readlink(p),name]
        elif p.is_dir():
            mounts.append(p)
    for prefix in sorted({Path(sys.prefix).resolve(),Path(sys.base_prefix).resolve()},key=str):
        if not prefix.is_relative_to('/usr'):
            need(len(prefix.parts)>=3 and not ROOT.is_relative_to(prefix),'INVALID_RUNTIME')
            mounts.append(prefix)
    for p in mounts:
        need(not any(x.is_relative_to(p) for x in (base,kit,out)),'PROTECTED_PATH_EXPOSED')
        args+=['--ro-bind',str(p),str(p)]
    return args+['--ro-bind',str(kit),'/kit','--bind',str(out),'/output','--chdir','/kit',
                 '--',sys.executable,'-I','-B','/kit/rc4/inside.py']

def verify_probe(p,nonce):
    need(p['nonce']==nonce and p['readonly'] is True,'INVALID_PROBE')
    need(p['access']=={k:{'read':'DENIED','write':'DENIED'} for k in OBJECTS},'WORKER_ACCESS_VIOLATION')
    need(set(p['namespaces'])==set(NS) and all(type(n) is int and n>0 for n in p['namespaces'].values()),'NAMESPACE_MISMATCH')

def launch(base,t,work,out,rid,nonce):
    need(measurements()==t['measurements'],'RUNTIME_CHANGED')
    policy(t)
    kit=work/'kit'
    project(kit)
    out.mkdir()
    targets={k:str(base/v) for k,v in ASSETS.items()}
    targets['policy']=str(base/'verifier'/'approved.json')
    with tempfile.TemporaryFile() as info,tempfile.TemporaryFile() as err:
        cmd=command(kit,out,info.fileno(),base)
        with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,cwd=work,
             pass_fds=(info.fileno(),),env={'PATH':'/usr/bin:/bin'},start_new_session=True) as proc:
            try:
                proc.stdin.write(encode(dict(nonce=nonce,run_id=rid,targets=targets))+b'\n')
                proc.stdin.flush()
                with selectors.DefaultSelector() as sel:
                    sel.register(proc.stdout,selectors.EVENT_READ)
                    need(sel.select(30),'ISOLATION_TIMEOUT')
                line=proc.stdout.readline(8192)
                need(line,'ISOLATION_UNAVAILABLE')
                p=decode(line)
                verify_probe(p,nonce)
                info.seek(0)
                pid=decode(info.read(8192))['child-pid']
                need(type(pid) is int and pid>0,'BAD_CHILD_PID')
                for n in NS:
                    guest=os.stat(f'/proc/{pid}/ns/{n}').st_ino
                    need(guest!=os.stat('/proc/self/ns/'+n).st_ino and guest==p['namespaces'][n],'NAMESPACE_MISMATCH')
                need(os.statvfs(f'/proc/{pid}/root/kit').f_flag & os.ST_RDONLY,'KIT_MOUNT_WRITABLE')
                proc.stdin.write(encode(dict(start=nonce))+b'\n')
                proc.stdin.flush()
                proc.communicate(timeout=260)
                need(proc.returncode==0,'ISOLATED_WORKER_FAILED')
            finally:
                if proc.poll() is None:
                    proc.kill()
    need(measurements()==t['measurements'],'RUNTIME_CHANGED')
    policy(t)
    return p

def snapshot(export,stage,rid):
    allowed={'summary.json','review.html','latest.json','latest-success.json','.writer.lock','runs'}
    need({f.name for f in export.iterdir()}==allowed,'BAD_EXPORT')
    src=export/'runs'/rid
    need(src.is_dir() and not src.is_symlink() and not src.parent.is_symlink()
         and list(src.parent.iterdir())==[src],'BAD_RUN_DIRECTORY')
    names={'correct','stale','wrong_reply','missing_write','extra_notice','publish_restore',
           'double_apply','bool_reply','internal_restore','rollback','summary','manifest',
           'mix-check','replay','rc2-checks','instrumented-spec','differential'}
    need({p.name for p in src.iterdir()}=={s+'.json' for s in names}|{'review.html'},'BAD_FILE_SET')
    (stage/'runs'/rid).mkdir(parents=True)
    for f in [*src.iterdir(),*(export/k for k in allowed-{'runs','.writer.lock'})]:
        need(f.is_file() and not f.is_symlink() and f.stat().st_nlink==1 and
             f.stat().st_size<=4*1024*1024,'BAD_EXPORTED_FILE')
        shutil.copyfile(f,stage/f.relative_to(export))
    ref=read(stage/'latest.json')
    need(ref==read(stage/'latest-success.json') and ref['run_id']==rid,'RUN_MISMATCH')
    return ref

def binding(body,e):
    return sha([body['ticket'],body['run_id'],body['pointer'],body['files'],body['replay'],body['policy'],e])

def validate(t,body):
    e=dict(body['execution_environment'])
    signed=e.pop('binding_sha256')
    need(e['profile']=='LINUX_BWRAP' and e['fallback'] is False and e['isolation_verified'] is True
         and e['readonly_verified'] is True and e['host_namespaces_verified'] is True and
         e['isolation_required'] is True and e['access_checks']=={'required':18,'passed':18},'ISOLATION_REQUIRED')
    need(e['measurements']==t['measurements'] and e['run_id']==body['run_id'],'RUNTIME_CHANGED')
    verify_probe(e['probe'],sha([body['ticket'],body['run_id']]))
    need(body['replay']['semantic_cases_sha256']==SEMANTIC and body['replay']['status']=='PASS' and
         body['replay']['files']==len(body['files'])==17 and e['model_patterns']==22 and
         e['external_replay']=='MATCH','EXTERNAL_REPLAY_MISMATCH')
    need(binding(body,e)==signed,'ENVIRONMENT_BINDING_MISMATCH')

def execute(base,t,ticket,stage):
    rid=ticket['target']
    job=sha(ticket)
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp).resolve()
        export=work/'export'
        probe=launch(base,t,work,export,rid,sha([job,rid]))
        ref=snapshot(export,stage,rid)
    replay=call('recheck.py',['campaign',stage],dict(rid=rid,semantic=SEMANTIC))
    files=read(stage/'runs'/rid/'manifest.json')['files']
    body=dict(kind='RUN',run_id=rid,pointer=ref,replay=replay,files=files,policy=sha(t),ticket=job)
    e=dict(profile='LINUX_BWRAP',isolation_required=True,isolation_verified=True,measurements=t['measurements'],
           fallback=False,run_id=rid,probe=probe,access_checks={'required':18,'passed':18},readonly_verified=True,
           host_namespaces_verified=True,external_replay='MATCH',model_patterns=22)
    e['binding_sha256']=binding(body,e)
    body['execution_environment']=e
    validate(t,body)
    return body
