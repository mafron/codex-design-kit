"""Local authority demonstration. Public audit requires a running witness."""
import argparse, json, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/'rc'))
from client import setup, publish, audit_live
from core import HERE, write

def main():
    p=argparse.ArgumentParser(description=__doc__)
    s=p.add_subparsers(dest='cmd',required=True)
    for action in ('init','run','revoke'):
        t=s.add_parser(action)
        t.add_argument('base',type=Path)
        if action=='run':
            t.add_argument('--probe-blocked',action='store_true')
        if action=='revoke':
            t.add_argument('--id',required=True)
            t.add_argument('--reason',required=True)
    q=s.add_parser('serve')
    q.add_argument('witness',type=Path)
    q=s.add_parser('audit')
    q.add_argument('public',type=Path)
    q.add_argument('--trust',type=Path,required=True)
    q.add_argument('--port',type=int,required=True)
    q.add_argument('--last-success',action='store_true')
    q.add_argument('--floor',type=Path)
    q.add_argument('--save',type=Path)
    q=s.add_parser('inspect')
    q.add_argument('bundle',type=Path)
    q=s.add_parser('demo')
    q.add_argument('out',type=Path)
    opts=p.parse_args()
    if opts.cmd=='serve':
        import os
        os.execv(sys.executable,[sys.executable,'-I','-B',str(HERE/'authority.py'),'serve',str(opts.witness)])
    if opts.cmd=='inspect':
        from client import archived
        b=opts.bundle.resolve()
        return archived(b/'public',b/'trust.json',b/'receipt.json')
    if opts.cmd=='demo':
        from demo import demo
        return demo(opts.out.resolve())
    if opts.cmd=='audit':
        result=audit_live(opts.public,opts.trust,opts.port,opts.last_success,opts.floor)
        if opts.save and 'receipt' in result:
            with opts.save.open('x',encoding='utf-8') as f:
                json.dump(result['receipt'],f)
        return result
    base=opts.base.resolve()
    if opts.cmd=='init':
        return dict(status='INITIALIZED',chain_id=setup(base)['chain_id'])
    if opts.cmd=='revoke':
        return publish(base,target=opts.id,reason=opts.reason)
    return publish(base,negative=opts.probe_blocked)

if __name__=='__main__':
    try:
        result=main()
    except Exception as exc:
        result=dict(status='BLOCKED',code=str(exc)[:120],integration='BLOCKED')
    print(json.dumps(result,indent=2,ensure_ascii=False))
    raise SystemExit({'BLOCKED':2,'FAIL':1}.get(result['status'],0))
