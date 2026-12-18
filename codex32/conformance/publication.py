"""One directory per attempt. Atomic file publication under a per-output writer lock."""
from contextlib import contextmanager
from datetime import datetime, timezone
from html import escape
from pathlib import Path
import hashlib
import json
import os
import tempfile

from .identity import new_id
from .comparison import strict_json


def file_sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def encode(data):
    return (json.dumps(data,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()


def atomic(path,data):
    fd,name=tempfile.mkstemp(prefix='.publishing-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name,path)
    finally:
        Path(name).unlink(missing_ok=True)


@contextmanager
def writer(root):
    root.mkdir(parents=True,exist_ok=True)
    with (root/'.writer.lock').open('a+b') as handle:
        if os.name=='nt':
            import msvcrt
            if not handle.tell():
                handle.write(b'0')
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(),msvcrt.LK_LOCK,1)
        else:
            import fcntl
            fcntl.flock(handle,fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name=='nt':
                handle.seek(0)
                msvcrt.locking(handle.fileno(),msvcrt.LK_UNLCK,1)
            else:
                fcntl.flock(handle,fcntl.LOCK_UN)


def archive_flat(root):
    """Keep identifiable flat RC2 output out of the current namespace."""
    if (root/'latest.json').exists():
        return
    summary=root/'summary.json'
    if not summary.is_file():
        return
    try:
        prior=strict_json(summary.read_bytes())
    except (ValueError,UnicodeError):
        return
    if not isinstance(prior,dict) or prior.get('integration')!='BLOCKED':
        return
    legacy=root/'legacy'/new_id()
    legacy.mkdir(parents=True)
    for name in ['summary.json','review.html']:
        item=root/name
        if item.is_file():
            atomic(legacy/name,item.read_bytes())
    for item in root.glob('*.json'):
        if item.name=='summary.json' or item.is_symlink() or not item.is_file():
            continue
        try:
            obj=strict_json(item.read_bytes())
        except (ValueError,UnicodeError):
            continue
        recognized=(isinstance(obj,dict) and obj.get('scope')=='LOCAL_HTTP_SQLITE'
                    and obj.get('mode')==item.stem and 'cases' in obj)
        if recognized or item.name in {'differential.json','instrumented-spec.json','rc2-checks.json','replay.json'}:
            item.rename(legacy/item.name)


def status_html(result):
    message=escape(result.get('code',''))
    run=escape(result['run_id'])
    state=escape(result['status'])
    implementation=escape(result['implementation'])
    return f"""<!doctype html><html lang="ja"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{state} | Codex Design Kit 3.1</title>
<style>body{{margin:8% auto;padding:0 5%;max-width:780px;color:#19354b;font:17px/1.7 system-ui}}
h1{{color:#953911}}code{{overflow-wrap:anywhere}}</style>
<main><small>CODEX DESIGN KIT 3.1　/　<code>{run}</code></small>
<h1>{state}</h1><p><code>{message}</code></p>
<p>実装検証　<code>{implementation}</code></p>
<p>この実行で合格は確定していません。実行IDに対応する記録を確認してください。</p></main></html>"""


class Attempt:
    def __init__(self,root):
        self.root=root
        self.run_id=new_id()
        self.folder=root/'runs'/self.run_id
        self.folder.mkdir(parents=True,exist_ok=False)
        self.started=datetime.now(timezone.utc).isoformat()
        self.phase='NOT_RUN'
        self.publish(dict(status='BLOCKED',code='IN_PROGRESS',implementation='NOT_RUN'),final=False)

    def save(self,name,obj):
        atomic(self.folder/name,encode(obj))

    def publish(self,result,html=None,*,final=True):
        result=dict(result,run_id=self.run_id,started_at=self.started,integration='BLOCKED')
        if final:
            result['finished_at']=datetime.now(timezone.utc).isoformat()
        if not html:
            html=status_html(result)
        else:
            label=f"<article>実行結果　<b>{escape(result['status'])}</b>　<code>{self.run_id}</code></article>"
            html=html.replace('</h1>','</h1>'+label,1)
        summary=encode(result)
        review=html.encode()
        atomic(self.folder/'review.html',review)
        atomic(self.folder/'summary.json',summary)
        files={p.name:file_sha(p) for p in sorted(self.folder.iterdir())
               if p.name!='manifest.json' and not p.name.startswith('.') and p.is_file()}
        self.save('manifest.json',dict(run_id=self.run_id,files=files,final=final))
        relative=self.folder.relative_to(self.root).as_posix()
        pointer=dict(run_id=self.run_id,status=result['status'],final=final,
                     summary=relative+'/summary.json',review=relative+'/review.html',
                     manifest=relative+'/manifest.json',manifest_sha256=file_sha(self.folder/'manifest.json'))
        # Compatibility copies. Readers needing a consistent set should follow latest.json.
        atomic(self.root/'review.html',review)
        atomic(self.root/'summary.json',summary)
        if final and result['status']=='PASS' and result.get('expectations_met') is True:
            atomic(self.root/'latest-success.json',encode(pointer))
        atomic(self.root/'latest.json',encode(pointer))
        return result
