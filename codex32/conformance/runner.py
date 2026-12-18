"""Verifies the model, then checks recorded HTTP and SQLite observations."""
from http.client import HTTPException
import sqlite3
from copy import deepcopy
from adapters.driver import execute
from .comparison import binding,assess,sha,validator
from .identity import planned,new_id,subject
from .oracle import cases,predict,bind_trace
from mutation.campaign import fixtures,history
from engine31.graph import decisions,check
from engine31.history import compile_history, HistoryError, blocked_history


def run(mode,backend=check,driver=execute,*,source=history,run_id=None):
    run_id=run_id or new_id()
    plan=binding()
    s,b,c=fixtures()
    try:
        rules=source()
        augmented=compile_history(s,rules)
    except HistoryError as exc:
        return blocked_history(exc)
    model=backend(augmented,b,c)
    out=dict(run_id=run_id,evidence_version='3.1',scope='LOCAL_HTTP_SQLITE',mode=mode,
             backend=backend.__module__,model_report=model,
             sha256=dict(subject=subject(mode),spec=sha(s),compiled=sha(augmented),baseline=sha(b),candidate=sha(c),
                         binding=sha(plan),history=sha(rules),api=sha(validator(plan['response_schema']).schema)),
             implementation='NOT_RUN',status='BLOCKED',integration='BLOCKED',cases=[])
    if model['status']!='PASS_MODEL_ONLY':
        out['status']=model['status']
        return out
    _,_,oracle,_=decisions(s,b,c)
    for case in cases(oracle):
        expected,labels=predict(case,oracle)
        trace=bind_trace(s,c,case,labels,expected,oracle)
        for transition in trace:
            event=plan['events'].get(transition['id'],transition['id'])
            if transition['event']!=event:
                raise ValueError('EVENT_MAPPING_MISMATCH')
        expected['identity']=planned(run_id,case,out['sha256'])
        item=dict(case=case,planned_trace=trace,expected=expected)
        try:
            task=deepcopy(case)
            task['_identity']=deepcopy(expected['identity'])
            actual=driver(task,mode,deepcopy(plan))
            item['observed']=actual
            issues=assess(expected,actual,plan)
            blocked=any(x['code'] in ('OBSERVATION_INCOMPLETE','SNAPSHOT_MISSING') for x in issues)
            item.update(status='BLOCKED' if blocked else ('FAIL' if issues else 'PASS'),issues=issues)
        except (HTTPException,OSError,sqlite3.Error,ValueError,TypeError,KeyError,IndexError) as exc:
            item.update(status='BLOCKED',issues=[dict(code='ADAPTER_UNAVAILABLE',reason=type(exc).__name__)])
        out['cases'].append(item)
    states={row['status'] for row in out['cases']}
    out['implementation']=out['status']=('BLOCKED' if not states or 'BLOCKED' in states else
                                          'FAIL' if 'FAIL' in states else 'PASS_IMPLEMENTATION')
    return out
