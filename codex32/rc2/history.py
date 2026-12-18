"""All registered runs, including revoked ones. Keep the signed decision separate from revalidation."""
from pathlib import Path
HERE=Path(__file__).resolve().parent
import hashlib,json,sys,re,subprocess,tempfile
from core import check_event,decode,encode,entry,head,need,policy,read,sha,write,ZERO,ROOT
from client import live,validate
from checkpoints import advance,previous

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def pinned(path,pin):
    need(path.is_file() and not path.is_symlink(),'TRUST_MISSING')
    raw=path.read_bytes()
    if pin is not None:
        need(digest(raw)==pin,'UNTRUSTED_POLICY')
    t=decode(raw)
    policy(t)
    return t

def reason(exc):
    text=str(exc)
    return text if text.isupper() and text.isidentifier() else 'INVALID_EVIDENCE'

def chain(r,t,h):
    n=h['sequence']
    need(type(n) is int and n>0 and h['pending'] is False,'NO_RUN')
    for f in (r.parent,r,r/'attestations'):
        need(f.is_dir() and not f.is_symlink(),'INVALID_DIRECTORY')
    need(len(list((r/'attestations').iterdir()))==n,'LOG_LENGTH_MISMATCH')
    runs={}
    revoked=set()
    prev=ZERO
    for i in range(1,n+1):
        obj=read(entry(r,i))
        p=check_event(t,obj,i,prev)
        prev=sha(obj)
        rid=p['run_id']
        if p['kind']=='RUN':
            need(rid not in runs,'RUN_REUSED')
            runs[rid]=p
        else:
            need(rid in runs and rid not in revoked,'BAD_REVOCATION')
            revoked.add(rid)
    need(encode(h)==encode(head(t,n,prev)),'HEAD_MISMATCH')
    return runs,revoked

def indexes(r,h):
    events=[read(entry(r,i))['payload'] for i in range(1,h['sequence']+1)]
    runs=[p for p in events if p['kind']=='RUN']
    passed=[p for p in runs if p['pointer']['status']=='PASS']
    for items,file,code in ((runs,'latest.json','STALE_LATEST_POINTER'),
                             (passed,'latest-success.json','STALE_SUCCESS_POINTER')):
        if items:
            need(encode(read(r/file))==encode(items[-1]['pointer']),code)
        else:
            need(not (r/file).exists(),code)
    if runs:
        for f in ('summary.json','review.html'):
            need(not (r/f).is_symlink() and digest((r/f).read_bytes())==runs[-1]['files'][f],'STALE_ROOT_COPY')
    folder=r/'runs'
    need(folder.is_dir() and not folder.is_symlink(),'RUN_DIRECTORY_MISSING')
    actual={p.name for p in folder.iterdir()}
    signed={p['run_id'] for p in runs}
    need(not actual-signed,'UNREGISTERED_RUN')
    need(not signed-actual,'RUN_DIRECTORY_MISSING')

def replay_copy(local):
    p=ROOT/'rc4/recheck.py'
    cmd=[sys.executable,'-I','-B',str(p),'replay',str(local)]
    result=subprocess.run(cmd,input=b'{}',capture_output=True,timeout=90)
    need(result.returncode==0,'REPLAY_FAILED')
    return decode(result.stdout).get('value')

def inspect_one(root,event,revoked,replay):
    rid=event['run_id']
    signed=event['pointer']['status']
    source=root/'runs'/rid
    row=dict(run_id=rid,sequence=event['sequence'],signed_status=signed,revoked=rid in revoked,
             files='UNKNOWN',replay='NOT_RUN',cases=0,verified_files=0,missing=[],changed=[],unexpected=[])
    try:
        need(not source.parent.is_symlink() and not source.is_symlink(),'UNSAFE_DIRECTORY')
        if not source.exists():
            row.update(files='INCOMPLETE',missing=['<run>'])
            raise ValueError('RUN_DIRECTORY_MISSING')
        expected=dict(event['files'])
        need('manifest.json' not in expected,'INVALID_MANIFEST')
        expected['manifest.json']=event['pointer']['manifest_sha256']
        need(all(re.fullmatch(r'[a-zA-Z0-9_-]+\.(json|html)',k) for k in expected),'UNSAFE_FILENAME')
        row['unexpected']=sorted(p.name for p in source.iterdir() if p.name not in expected)
        with tempfile.TemporaryDirectory() as tmp:
            local=Path(tmp)
            dest=local/'runs'/rid
            dest.mkdir(parents=True)
            write(local/'latest.json',event['pointer'])
            for name,checksum in sorted(expected.items()):
                f=source/name
                if f.is_symlink() or (f.exists() and not f.is_file()):
                    row['changed'].append(name)
                    continue
                if not f.exists():
                    row['missing'].append(name)
                    continue
                content=f.read_bytes()
                if digest(content)!=checksum:
                    row['changed'].append(name)
                    continue
                (dest/name).write_bytes(content)
                if name in ('summary.json','review.html'):
                    (local/name).write_bytes(content)
                if name!='manifest.json':
                    row['verified_files']+=1
            if row['changed'] or row['unexpected'] or row['missing']:
                row['files']='INCOMPLETE' if row['missing'] else 'CORRUPT'
                raise ValueError('FILE_HASH_MISMATCH')
            manifest=read(dest/'manifest.json')
            need(encode(manifest['files'])==encode(event['files']) and
                 manifest['run_id']==rid and manifest['final'] is True,'MANIFEST_MISMATCH')
            row['files']='COMPLETE'
            if replay:
                result=replay_copy(local)
                need(encode(result)==encode(event['replay']),'REPLAY_MISMATCH')
                row.update(replay=result['replay'],cases=result.get('cases',0))
                if signed=='PASS':
                    row['semantic_cases_sha256']=result['semantic_cases_sha256']
                else:
                    row['replay']='NOT_APPLICABLE'
    except Exception as e:
        row['code']=reason(e)
        if row['files']=='UNKNOWN':
            row['files']='CORRUPT'
        elif row['files']=='COMPLETE':
            row['replay']='MISMATCH'
    return row

def inventory(r,runs):
    folder=r/'runs'
    if not folder.is_dir() or folder.is_symlink():
        return [],sorted(runs)
    found={f.name for f in folder.iterdir()}
    return sorted(found-set(runs)),sorted(set(runs)-found)

def audit_history(bundle,*,port=None,pin=None,proof=None,trust=None,floor=None,replay=True,store=None):
    r=bundle/'public/reports'
    anchor=bundle/'public/anchor/head.json'
    cp=dict(provided=floor is not None,verified=False)
    out=dict(status='BLOCKED',scope='ALL',integration='BLOCKED',chain_integrity='UNVERIFIED',
             freshness='UNKNOWN',freshness_basis='NONE',checkpoint=cp,
             rollback_protection=dict(public_store=False,witness_store=False),
             history_files='UNKNOWN',history_replay='NOT_RUN',latest_run='UNKNOWN',
             latest_signed_status='UNKNOWN',unexpected_runs=[],replay_eligible=0,matched_runs=0,
             model_reexecuted=False,release='BLOCKED',trust_basis='UNVERIFIED')
    try:
        need(not (floor and store),'CONFLICTING_CHECKPOINTS')
        need(port is not None or (floor is None and store is None),'LIVE_WITNESS_REQUIRED')
        need(port is None or pin,'TRUST_PIN_REQUIRED')
        t=pinned(trust or bundle/'trust.json',pin)
        out.update(trust_basis='PINNED_SHA256' if pin else 'BUNDLE_ONLY',version=t['version'])
        h=read(anchor)
        if port is not None:
            expected,receipt=live(port,t)
            if store is not None:
                need(not store.resolve().is_relative_to(bundle.resolve()) and
                     not bundle.resolve().is_relative_to(store.resolve()),'OVERLAPPING_STORES')
                prior=previous(store,t)
                cp['provided']=prior is not None
            else:
                prior=validate(t,read(floor)) if floor else None
            if prior:
                i=prior['sequence']
                cp.update(minimum_sequence=i,signature='VALID')
                need(expected['sequence']>=i,'WITNESS_ROLLBACK')
                if i:
                    need(prior['digest']==sha(read(entry(r,i))),'CHECKPOINT_FORK')
                cp['verified']=True
            need(h['sequence']>=expected['sequence'],'ANCHOR_ROLLBACK')
            need(encode(h)==encode(expected),'WITNESS_HEAD_MISMATCH')
        else:
            need(encode(h)==encode(validate(t,read(proof or bundle/'receipt.json'))),'RECEIPT_MISMATCH')
            out['freshness_basis']='ARCHIVED_RECEIPT_ONLY'
        runs,revoked=chain(r,t,h)
        before=inventory(r,runs)
        rows=[inspect_one(r,p,revoked,replay) for p in runs.values()]
        bad=[x for x in rows if 'code' in x]
        missing=[x['run_id'] for x in rows if x['missing']]
        passes=[x for x in rows if x['signed_status']=='PASS']
        matched=sum(x['replay']=='MATCH' for x in passes)
        after=inventory(r,runs)
        extra=sorted(set(before[0]+after[0]))
        out.update(chain_integrity='VALID',sequence=h['sequence'],runs=rows,run_count=len(rows),
                   latest_signed_status=rows[-1]['signed_status'],unexpected_runs=extra,
                   replay_eligible=len(passes),matched_runs=matched,
                   missing_runs=missing,affected_runs=[x['run_id'] for x in bad],revocations=len(revoked),
                   verified_files=sum(x['verified_files'] for x in rows),cases=sum(x['cases'] for x in rows),
                   latest_run='BLOCKED' if 'code' in rows[-1] else rows[-1]['signed_status'],
                   latest_revoked=rows[-1]['revoked'],latest_replay=rows[-1]['replay'],
                   history_files='CORRUPT' if extra else 'INCOMPLETE' if missing else 'CORRUPT'
                      if any(x['files']!='COMPLETE' for x in rows) else 'COMPLETE')
        if replay:
            out['history_replay']=('MISMATCH' if any(x['replay']=='MISMATCH' for x in rows) else
                'NOT_APPLICABLE' if not passes else 'MATCH' if matched==len(passes) else
                'PARTIAL' if matched else 'NOT_RUN')
        if before!=after:
            out['history_files']='UNSTABLE'
            raise ValueError('FILES_CHANGED_DURING_AUDIT')
        need(not extra,'UNREGISTERED_RUN')
        if not missing:
            indexes(r,h)
        need(encode(h)==encode(read(anchor)),'HEAD_CHANGED')
        chain(r,t,h)
        if port is not None:
            end,receipt=live(port,t)
            need(encode(h)==encode(end),'WITNESS_CHANGED')
            out.update(freshness='FRESH',freshness_basis='LIVE_WITNESS_AND_CHECKPOINT' if cp['verified']
                else 'LIVE_WITNESS',rollback_protection=dict(public_store=True,witness_store=bool(cp['verified'] and cp['minimum_sequence'])))
            if store:
                advance(store,t,receipt,r)
                cp['saved_sequence']=h['sequence']
        if bad:
            raise ValueError(bad[0]['code'])
        for p in runs.values():
            if inspect_one(r,p,revoked,False)['files']!='COMPLETE':
                out['history_files']='UNSTABLE'
                raise ValueError('FILES_CHANGED_DURING_AUDIT')
        indexes(r,h)
        need(port is not None,'LIVE_WITNESS_REQUIRED')
        need(not out['latest_revoked'],'RUN_REVOKED')
        need(replay,'REPLAY_REQUIRED')
        out['status']=out['latest_run']
        if out['status']!='PASS':
            out['code']='LATEST_'+out['status']
    except Exception as e:
        out['code']=reason(e)
        if out['code'] in ('WITNESS_ROLLBACK','ANCHOR_ROLLBACK','CHECKPOINT_FORK'):
            out['freshness']='STALE'
        if out['code'] in ('RUN_DIRECTORY_MISSING','UNREGISTERED_RUN') and out['history_files']=='COMPLETE':
            out.update(history_files='UNSTABLE',code='FILES_CHANGED_DURING_AUDIT')
    return out
