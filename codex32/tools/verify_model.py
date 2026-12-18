"""Finite recovery abstraction. Select the bundled subset or a separately trusted v3.0 root."""
import json,sys,argparse
from pathlib import Path
from copy import deepcopy
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
# Pin this kit's reference package before v3.0 adds its own reference/ to sys.path.
import reference.preview
from engine31.backend import select

def verify(backend):
    spec,b,c=[json.loads((ROOT/'assurance'/f).read_text()) for f in ('recovery.json','baseline.json','candidate.json')]
    results={}
    for name,goal in [('guarded',None),('late','INVARIANT_FAILED'),('ignore_index','INVARIANT_FAILED'),
                      ('wait','NONTERMINATING_CYCLE'),('stuck','DEADLOCK'),('wrong','WRONG_TERMINAL')]:
        version=deepcopy(spec)
        edges=version['model']['transitions']
        if name=='late':
            edges.append(dict(id='unsafe_sign',when=dict(phase='check',step='verified',evidence='receipt',fixed='no'),
                              set=dict(step='signed',effect='changed')))
        if name=='ignore_index':
            edges.append(dict(id='bypass',when=dict(phase='check',evidence='index',fixed='no'),set=dict(phase='ready',gate='open')))
        if name=='wait':
            edges.append(dict(id='loop',when=dict(phase='ready'),set=dict(phase='ready')))
        if name=='stuck':
            edges[:]=[e for e in edges if e['id']!='register']
        if name=='wrong':
            edges.append(dict(id='wrong_hold',when=dict(phase='ready',evidence='ok'),set=dict(phase='halt')))
        raw=backend(version,b,c)
        codes=[e['code'] for e in raw.get('errors',[])]
        ok=(raw['status']=='PASS_MODEL_ONLY' and raw['model']['totals']['must_finish_correctly']==50
            if goal is None else raw['status']=='FAIL' and goal in codes)
        results[name]=dict(expected=goal or 'PASS_MODEL_ONLY',match=ok,result=raw)
    return dict(backend=backend.__module__,release='BLOCKED',cases=results,matched=all(x['match'] for x in results.values()))

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--v3-root')
    args=p.parse_args()
    result=verify(select(args.v3_root))
    print(json.dumps(result,indent=2))
    raise SystemExit(0 if result['matched'] else 2)
