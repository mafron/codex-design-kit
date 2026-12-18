"""Release regression probes. No calls to the original v3.0 unless explicitly selected."""
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from adapters.observer import Monitor,observe
from applications.setup import reset
from conformance.comparison import binding,assess
from conformance.runner import run
from engine31.graph import check
from engine31.history import compile_history
from mutation.campaign import fixtures,history,transform


def boundary_exercise():
    rows=[]
    plan=binding()
    for route in ('EXPLICIT','SQL','CONTEXT_MANAGER'):
        for kind in ('COMMIT','ROLLBACK'):
            with TemporaryDirectory() as folder:
                path=Path(folder)/'order.db'
                reset(path,'pending')
                mon=Monitor(path,plan)
                with closing(mon.connect()) as db:
                    db.execute("UPDATE orders SET address='new' WHERE id=1")
                    if route=='SQL':
                        db.execute(kind)
                    elif route=='EXPLICIT':
                        db.commit() if kind=='COMMIT' else db.rollback()
                    else:
                        class Cancel(Exception):
                            pass
                        try:
                            with db:
                                if kind=='ROLLBACK':
                                    raise Cancel()
                        except Cancel:
                            pass
                final=observe(path,plan)
                ev=mon.evidence()
                ok=(ev['complete'] and len(mon.log)==1 and mon.log[0]['boundary']==kind
                    and mon.log[0]['route']==route and mon.log[0]['db']==final
                    and final['orders'][0][2]==('new' if kind=='COMMIT' else 'old'))
                rows.append(dict(route=route,operation=kind,verified=ok,observation=ev))
    return rows


def history_exercise(backend):
    rows=[]
    for invalid in ([],None,False,{},'',0):
        r=run('correct',backend,source=lambda:invalid)
        rows.append(dict(configuration=invalid,result=r))
    s,b,c=fixtures()
    original=transform(s,'M17')
    return dict(invalid=rows,control_without=backend(deepcopy(original),b,c)['status'],
                enabled=backend(compile_history(original,history()),b,c)['status'])


def replay_case(case):
    changes={}
    for op in ('untouched','delete','duplicate','reorder','edit','drop_both','remove_ledger'):
        actual=deepcopy(case['observed'])
        obs=actual['observation']
        rows=obs['boundaries']
        if op=='delete':
            rows.pop(1)
        if op=='duplicate':
            rows[1]=deepcopy(rows[0])
        if op=='reorder':
            rows[0],rows[1]=rows[1],rows[0]
        if op=='edit':
            rows[1]['db']['orders'][0][2]='old'
        if op=='drop_both':
            rows.pop(1)
            obs['ledger'].pop(1)
        if op=='remove_ledger':
            del obs['ledger']
        problems=assess(case['expected'],actual,binding())
        gap=any(issue['code']=='OBSERVATION_INCOMPLETE' for issue in problems)
        changes[op]=dict(coverage='BLOCKED' if gap else 'COMPLETE_WITHIN_SCOPE',
                         issues=problems)
    return changes


def exercise(reports,backend=check):
    sample=next(t for r in reports if r['mode']=='publish_restore' for t in r['cases']
                if t['case']['schedule']=='ship_between')
    hist=history_exercise(backend)
    routes=boundary_exercise()
    replay=replay_case(sample) if sample.get('observed',{}).get('observation',{}).get('complete') else {}
    ok=(all(x['result'].get('code')=='INVALID_HISTORY_CONFIGURATION'
            and x['result']['status']=='BLOCKED' for x in hist['invalid'])
        and hist['control_without']=='PASS_MODEL_ONLY' and hist['enabled']=='FAIL'
        and all(x['verified'] for x in routes)
        and len(replay)==7 and all((v['coverage']=='BLOCKED')==(k!='untouched') for k,v in replay.items())
        and any(x['code']=='DB_MISMATCH' for x in replay['delete']['issues']))
    return dict(history=hist,routes=routes,replay=replay,expectations_met=ok)
