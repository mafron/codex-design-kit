"""Public-only audit of a v3.2 local chain, with offline v3.1 replay."""
import argparse
import json
from pathlib import Path
from audit import audit, require, read
from conformance.comparison import same
from trust32.protocol import load_log, targets, check_indexes, artifacts


def verify(root, anchor, success=False):
    out = dict(status='BLOCKED', integration='BLOCKED', signature='UNVERIFIED',
               freshness='UNKNOWN', validity='UNKNOWN', replay='NOT_RUN',
               scope='LAST_SUCCESS' if success else 'LATEST', model_reexecuted=False)
    try:
        head, runs, revoked = load_log(root,anchor)
        require(runs, 'NO_RUN')
        current, last = targets(runs)
        out.update(signature='VALID', head_sequence=head['sequence'], chain_id=head['chain_id'],
                   latest_id=current['run_id'], latest_status=current['pointer']['status'],
                   last_success_id=last['run_id'] if last else None)
        check_indexes(root,runs)
        target = last if success else current
        require(target, 'NO_SUCCESS')
        rid = target['run_id']
        out.update(run_id=rid, sequence=target['sequence'], historical=rid!=current['run_id'],
                   freshness='FRESH', validity='REVOKED' if rid in revoked else 'NOT_REVOKED')
        require(rid not in revoked, 'RUN_REVOKED')
        require(same(target['artifacts'],head['pinned']) and
                same(head['pinned'],artifacts()), 'ARTIFACT_MISMATCH')
        pointer = 'latest-success.json' if success else 'latest.json'
        folder = root/'runs'/rid
        require(not folder.is_symlink() and all(p.is_file() and not p.is_symlink()
                for p in folder.iterdir()), 'INVALID_RUN_CONTENT')
        replay = audit(root,pointer)
        require(same(target['replay'],replay), 'REPLAY_MISMATCH')
        require(same(read(folder/'manifest.json')['files'],target['files']), 'MANIFEST_MISMATCH')
        require(same(read(anchor/'head.json'),head), 'HEAD_CHANGED')
        check_indexes(root,runs)
        out.update(replay)
        if out['status'] != 'PASS':
            out['code'] = read(folder/'summary.json').get('code', 'RUN_'+out['status'])
    except Exception as exc:
        code = str(exc)
        out.update(status='BLOCKED',code=code if code.isupper() and code.isidentifier() else 'AUDIT_ERROR')
        if code.startswith('STALE_'):
            out['freshness']='STALE'
            field='latest-success.json' if code=='STALE_SUCCESS_POINTER' else 'latest.json'
            out['expected_id']=out['last_success_id' if field=='latest-success.json' else 'latest_id']
            try:
                out['observed_id']=read(root/field)['run_id']
            except Exception:
                out['observed_id']=None
        elif code=='INVALID_SIGNATURE':
            out['signature']='INVALID'
        elif code=='HEAD_CHANGED':
            out['freshness']='UNKNOWN'
    return out


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',required=True,type=Path)
    parser.add_argument('--anchor',required=True,type=Path)
    parser.add_argument('--last-success',action='store_true')
    args=parser.parse_args()
    result=verify(args.out,args.anchor,args.last_success)
    print(json.dumps(result,indent=2))
    raise SystemExit({'PASS':0,'FAIL':1}.get(result['status'],2))
