import sys,argparse,json
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE.parent/'rc'),str(HERE)]
from history import audit_history
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['audit-history'])
    p.add_argument('bundle',type=Path,nargs='?',default=HERE.parent/'example-rc')
    p.add_argument('--scope',choices=['all'],default='all')
    p.add_argument('--verify-files',action='store_true')
    p.add_argument('--replay',action='store_true')
    p.add_argument('--port',type=int)
    p.add_argument('--pin')
    for arg in ('floor','store','trust','proof'):
        p.add_argument('--'+arg,type=Path)
    a=vars(p.parse_args())
    for field in ('scope','verify_files','action'):
        a.pop(field)
    x=audit_history(**a)
    print(json.dumps(x,indent=2))
    raise SystemExit({'PASS':0,'FAIL':1}.get(x['status'],2))
