"""Make a frozen copy and a separate compatibility candidate. Never import input code."""
import argparse,zipfile,stat,shutil,difflib,json,re,hashlib,ast
from pathlib import Path,PurePosixPath
def require(test,msg):
    if not test:
        raise ValueError(msg)
def sha(data):
    return hashlib.sha256(data).hexdigest()

def prepare(archive,dest,pin):
    require(not dest.exists() and not dest.is_symlink(),'DESTINATION_EXISTS')
    content=archive.read_bytes()
    require(sha(content)==pin,'ZIP_PIN_MISMATCH')
    from io import BytesIO
    files={}
    with zipfile.ZipFile(BytesIO(content)) as z:
        require(sum(i.file_size for i in z.infolist())<=100*1024**2,'LARGE_ARCHIVE')
        for i in z.infolist():
            if i.is_dir():
                continue
            parts=i.filename.split('/')
            require(parts[0]=='codex32' and len(parts)>1 and
                    all(x not in ('.','..','') and chr(92) not in x and ':' not in x for x in parts)
                    and not stat.S_ISLNK(i.external_attr>>16),'INVALID_PATH')
            name='/'.join(parts[1:])
            require(name not in files,'DUPLICATE_PATH')
            files[name]=z.read(i)
    require('rc3/rc32.py' in files and 'rc2/history.py' in files and 'SHA256SUMS' in files,'WRONG_ARCHIVE')
    def manifest(m):
        return {k:sha(v) for k,v in m.items() if k!='SHA256SUMS'}
    rows=[line.split('  ',1) for line in files['SHA256SUMS'].decode().splitlines()]
    expected={path:d for d,path in rows}
    require(len(rows)==len(expected) and expected==manifest(files),'INVENTORY_MISMATCH')
    original=files['rc2/history.py'].decode()
    names={f.name for f in ast.parse(original).body if isinstance(f,ast.FunctionDef)}
    require({'audit_history','indexes','inspect_one'}<=names,'UNKNOWN_API')
    require('RUN_SET_MISMATCH' in original,'NOT_AFFECTED_RC3')
    # Keep the RC3 replay, import paths and signature verification unchanged.
    revised=original.rstrip()+'\n\n'+(Path(__file__).parent/'rc3_append.txt').read_text()
    compile(revised,'rc2/history.py','exec')
    patched=dict(files)
    patched['rc2/history.py']=revised.encode()
    patched['SHA256SUMS']=''.join(f'{v}  {k}\n' for k,v in sorted(manifest(patched).items())).encode()
    dest.mkdir()
    for tag,items in [('frozen',files),('compat',patched)]:
        for name,b in items.items():
            f=dest/tag/'codex32'/name
            f.parent.mkdir(parents=True,exist_ok=True)
            f.write_bytes(b)
            if tag=='frozen':
                f.chmod(0o444)
            require(f.read_bytes()==b,'WRITE_MISMATCH')
    delta=difflib.unified_diff(original.splitlines(True),revised.splitlines(True),'a/rc2/history.py','b/rc2/history.py')
    (dest/'history.patch').write_text(''.join(delta))
    result=dict(status='PREPARED',original_zip_sha256=pin,files=len(files),
                original=sha(original.encode()),candidate=sha(revised.encode()),approved=False,
                integration='BLOCKED',release='BLOCKED')
    (dest/'versions.json').write_text(json.dumps(result,indent=2))
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--zip',type=Path,required=True)
    p.add_argument('--dest',type=Path,required=True)
    p.add_argument('--sha256',required=True,help='Trusted RC3 ZIP SHA-256 from a separate source')
    args=p.parse_args()
    try:
        print(json.dumps(prepare(args.zip,args.dest,args.sha256),indent=2))
    except Exception as e:
        print(json.dumps(dict(status='BLOCKED',code=str(e))))
        raise SystemExit(2)
