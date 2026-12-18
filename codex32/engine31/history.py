"""Translate a one-way freeze monitor into invariants over private previous-state registers."""
from copy import deepcopy
from conformance.comparison import validator, strict_json, ROOT
from jsonschema import ValidationError


class HistoryError(ValueError):
    code = 'INVALID_HISTORY_CONFIGURATION'


def blocked_history(exc):
    return dict(status='BLOCKED', code=HistoryError.code, detail=str(exc)[:300],
                integration='BLOCKED', implementation='NOT_RUN', cases=[])


def load_history(path=None):
    source = ROOT/'spec/history.json' if path is None else path
    try:
        rules = strict_json(source.read_bytes())
        validator('history.schema.json').validate(rules)
        return rules
    except (ValidationError, OSError, ValueError, RecursionError) as exc:
        raise HistoryError(str(exc)) from exc


def compile_history(spec,rules):
    try:
        validator('history.schema.json').validate(rules)
        return _compile(spec, rules)
    except (ValidationError, ValueError) as exc:
        raise HistoryError(str(exc)) from exc


def _compile(spec, rules):
    result=deepcopy(spec)
    model=result['model']
    domains={**spec['inputs'],**model['variables']}
    # Reject collisions, including declared writes or references to a generated field.
    prefix='v31hist_'
    def collides(x):
        if isinstance(x,dict):
            return any(collides(k) or collides(v) for k,v in x.items())
        if isinstance(x,list):
            return any(collides(v) for v in x)
        return isinstance(x,str) and prefix in x
    if collides(spec):
        raise ValueError('reserved history namespace')
    ids=set()
    for j,rule in enumerate(rules):
        if rule['id'] in ids:
            raise ValueError('duplicate history id')
        ids.add(rule['id'])
        trigger=rule['trigger']
        if any(k not in domains or v not in domains[k] for k,v in trigger.items()):
            raise ValueError('unknown trigger')
        if any(k not in domains or model['initial'][k]=='*' for k in rule['freeze']):
            raise ValueError('frozen fields require concrete initial values')
        # If a trigger field initially ranges over all values, choose one inactive
        # sentinel. After the first step all registers copy the actual pre-state.
        private={}
        for k in sorted(set(trigger)|set(rule['freeze'])):
            name=prefix+str(j)+'_'+str(len(private))
            private[k]=name
            domain=list(domains[k])
            init=model['initial'][k]
            if init=='*':
                init=next((x for x in domain if x!=trigger[k]),trigger[k])
            model['variables'][name]=domain
            model['initial'][name]=init
            for t in model['transitions']:
                t['set'][name]='$'+k
        # On entry and every subsequent step compare with the pre-state.
        # Together with irreversibility, equality is transitive back to first entry.
        model['invariants'].extend([
            {'id':prefix+str(j)+'_freeze','when':dict(trigger),
             'assert':{k:'$'+private[k] for k in rule['freeze']}},
            {'id':prefix+str(j)+'_sticky','when':{private[k]:v for k,v in trigger.items()},
             'assert':dict(trigger)}])
    return result
