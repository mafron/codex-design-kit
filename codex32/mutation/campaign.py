"""Differential regression against the unchanged Preview path enumerator."""
from engine31.history import compile_history, load_history
from engine31.graph import METRICS,check
from reference.preview.lab import model as reference
from reference.preview.lab.mutations import transform,MUTANTS,CONTROL
from conformance.comparison import sha,ROOT,strict_json
from copy import deepcopy
import yaml


def fixtures():
    return tuple(yaml.safe_load((ROOT/'spec'/name).read_bytes()) for name in
                 ['orders-campaign.yaml','baseline.json','candidate.json'])


def history():
    return load_history()


def matrix(backend=check, *, source=history):
    s,b,c=fixtures()
    rules=source()
    compile_history(s,rules)  # preflight before any comparison
    pin=reference.fixed(s,b,c)
    rows=[]
    for enabled in (False,True):
        for name in ['normal',*MUTANTS,CONTROL]:
            mutated=transform(s,name)
            if pin!=reference.fixed(mutated,b,c):
                raise ValueError('ORACLE_CHANGED')
            compiled=compile_history(mutated,rules) if enabled else deepcopy(mutated)
            r=backend(compiled,b,c)
            ref=reference.check(mutated,b,c,monitor=enabled)
            metrics={tuple(sorted(q['input'].items())):[q[k] for k in METRICS]
                     for q in r.get('model',{}).get('inputs',[])}
            expected={tuple(sorted((k,q[k]) for k in s['inputs'])):[q[k] for k in METRICS] for q in ref['inputs']}
            target='PASS_MODEL_ONLY' if name in ('normal',CONTROL) or (not enabled and name=='M17') else 'FAIL'
            ok=r['status']==target==ref['status'] and metrics==expected and len(metrics)==4
            rows.append(dict(name=name,history=enabled,reference=pin,spec_digest=sha(compiled),status=r['status'],
                       expected=target,match=ok,inputs=r.get('model',{}).get('inputs',[]),
                       reference_inputs=ref['inputs'],errors=r['errors']))
    return rows
