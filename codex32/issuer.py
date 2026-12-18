"""Local authority simulator. Only launches the bundled sample. No generic signing API."""
import argparse
from base64 import b64encode
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from audit import audit, read, require
from conformance.comparison import ROOT, same, sha
from conformance.publication import writer, atomic, encode
from trust32.protocol import (ZERO, artifacts, check_indexes, event_path, load_log,
                              message, separate)


def init(root, anchor, private):
    separate(root,anchor,private)
    for p in (root,anchor,private):
        require(not p.exists(), 'NEW_DIRECTORIES_REQUIRED')
    key = Ed25519PrivateKey.generate()
    private.mkdir(mode=0o700,parents=True)
    atomic(private/'key',key.private_bytes_raw())
    anchor.mkdir(parents=True)
    (root/'attestations').mkdir(parents=True)
    (root/'runs').mkdir()
    head = dict(chain_id=uuid4().hex, sequence=0, digest=ZERO, pending=False,
                public_key=key.public_key().public_bytes_raw().hex(), pinned=artifacts())
    atomic(anchor/'head.json',encode(head))
    return head


def execute(root, negative):
    # Do not sign an arbitrary directory provided by a client, even for a valid old run.
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)/'stage'
        cmd = [sys.executable,'-B',str(ROOT/'run.py'),'--out',str(stage)]
        if negative:
            path = Path(tmp)/'empty.json'
            path.write_text('[]',encoding='utf-8')
            cmd.extend(['--history',str(path)])
        proc = subprocess.run(cmd,cwd=ROOT,stdout=subprocess.PIPE,timeout=240)
        replay = audit(stage)
        status = replay['status']
        require(proc.returncode == {'PASS':0,'FAIL':1,'BLOCKED':2}[status], 'EXIT_MISMATCH')
        rid = replay['run_id']
        summary = read(stage/'summary.json')
        if status == 'PASS':
            require(replay['cases']==70 and replay['replay']=='MATCH' and
                    summary['matched_patterns']==22 and summary['metric_comparisons']==352 and
                    summary['rc2_checks'] is True and summary['mix_detected'] is True and
                    summary['backend']=='engine31.graph', 'CAMPAIGN_INCOMPLETE')
        source = stage/'runs'/rid
        require(not (root/'runs'/rid).exists(), 'RUN_REUSED')
        shutil.copytree(source,root/'runs'/rid)
        names = ['summary.json','review.html','latest.json']
        if status=='PASS':
            names.append('latest-success.json')
        for name in names:
            atomic(root/name,(stage/name).read_bytes())
        require(same(audit(root),replay), 'PUBLICATION_CHANGED')
        return dict(kind='RUN',run_id=rid,pointer=read(stage/'latest.json'),replay=replay,
                    files=read(source/'manifest.json')['files'],
                    execution=dict(started_at=summary['started_at'],finished_at=summary['finished_at'],
                                   environment_id='local-bundled-simulation',negative_probe=negative))


def issue(root, anchor, private, *, revoke=None, reason=None, negative=False):
    separate(root,anchor,private)
    require((anchor/'head.json').is_file() and root.is_dir(), 'ANCHOR_OR_OUTPUT_MISSING')
    with writer(anchor), writer(root):
        head, runs, revoked = load_log(root,anchor)
        check_indexes(root,runs)
        if revoke is not None:
            require(revoke in runs and revoke not in revoked, 'INVALID_REVOCATION_TARGET')
            require(reason and reason.strip() and len(reason)<=300, 'REASON_REQUIRED')
        else:
            require(same(artifacts(),head['pinned']), 'ARTIFACT_MISMATCH')
        secret = (private/'key').read_bytes()
        key = Ed25519PrivateKey.from_private_bytes(secret)
        pub = key.public_key().public_bytes_raw()
        require(pub.hex()==head['public_key'], 'WRONG_SIGNER')
        # Keep all readers blocked after an interrupted write. No automatic rollback.
        atomic(anchor/'head.json',encode(dict(head,pending=True)))
        if revoke is not None:
            body = dict(kind='REVOKE',run_id=revoke,reason=reason)
        else:
            body = execute(root,negative)
            require(same(artifacts(),head['pinned']), 'ARTIFACT_MISMATCH')
            body['artifacts'] = head['pinned']
        seq = head['sequence']+1
        payload = dict(body, evidence_version='3.2', sequence=seq,
                       previous_manifest_sha256=head['digest'], chain_id=head['chain_id'],
                       key_id=hashlib.sha256(pub).hexdigest(),
                       issued_at=datetime.now(timezone.utc).isoformat())
        record = dict(payload=payload,signature=b64encode(key.sign(message(payload))).decode())
        path = event_path(root,seq)
        require(not path.exists(), 'EVENT_EXISTS')
        atomic(path,encode(record))
        atomic(anchor/'head.json',encode(dict(head,sequence=seq,digest=sha(record))))
        return payload


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    for action in ('init','run','revoke'):
        p=sub.add_parser(action)
        for name in ('out','anchor','private'):
            p.add_argument('--'+name,required=True,type=Path)
        if action=='run':
            p.add_argument('--probe-blocked',action='store_true')
        if action=='revoke':
            p.add_argument('--run-id',required=True)
            p.add_argument('--reason',required=True)
    opt=parser.parse_args()
    dirs=(opt.out,opt.anchor,opt.private)
    try:
        if opt.action=='init':
            result=init(*dirs)
            print(json.dumps(dict(chain_id=result['chain_id'],initialized=True)))
            return 0
        if opt.action=='revoke':
            result=issue(*dirs,revoke=opt.run_id,reason=opt.reason)
        else:
            result=issue(*dirs,negative=opt.probe_blocked)
        state=result.get('pointer',{}).get('status','REVOKED')
        print(json.dumps(dict(sequence=result['sequence'],run_id=result['run_id'],
                              status=state,integration='BLOCKED')))
        return {'REVOKED':0,'PASS':0,'FAIL':1}.get(state,2)
    except Exception as exc:
        print(json.dumps(dict(status='BLOCKED',integration='BLOCKED',detail=str(exc)[:160])))
        return 2


if __name__=='__main__':
    raise SystemExit(main())
