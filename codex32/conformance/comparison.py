"""Typed evidence comparison. Schema validates the contract. Equality preserves JSON types."""
from pathlib import Path
from adapters.coverage import coverage_gaps
from .identity import discrepancies
from functools import lru_cache
import json
import hashlib
from jsonschema import Draft202012Validator

ROOT=Path(__file__).resolve().parents[1]


def sha(value):
    return hashlib.sha256(json.dumps(value,ensure_ascii=False,sort_keys=True,
                separators=(',',':'),allow_nan=False).encode()).hexdigest()


def same(x,y):
    if type(x) is not type(y):
        return False
    if isinstance(x,dict):
        return x.keys()==y.keys() and all(same(x[k],y[k]) for k in x)
    if isinstance(x,list):
        return len(x)==len(y) and all(same(a,b) for a,b in zip(x,y))
    return x==y


def unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:
            raise ValueError('duplicate JSON key')
        result[k]=v
    return result


def strict_json(data):
    def invalid(text):
        raise ValueError('invalid JSON number')
    return json.loads(data,object_pairs_hook=unique,parse_constant=invalid)


@lru_cache(None)
def validator(name):
    path=ROOT/'contracts'/name
    if path.parent.resolve()!=(ROOT/'contracts').resolve():
        raise ValueError('local schemas only')
    doc=strict_json(path.read_bytes())
    Draft202012Validator.check_schema(doc)
    return Draft202012Validator(doc)


def binding():
    obj=strict_json((ROOT/'spec/binding.json').read_bytes())
    validator('binding.schema.json').validate(obj)
    return obj


def compare_http(expected,actual,schema):
    issues=[]
    if len(expected)!=len(actual):
        issues.append(dict(code='RESPONSE_COUNT'))
    for j,r in enumerate(actual):
        for err in validator(schema).iter_errors(r['body']):
            issues.append(dict(code='API_SCHEMA',index=j,path=err.json_path,reason=err.message))
        if j>=len(expected) or not same(expected[j],r):
            issues.append(dict(code='RESPONSE_MISMATCH',index=j))
    return issues


def assess(expected,actual,plan):
    issues=compare_http(expected['responses'],actual['responses'],plan['response_schema'])
    for phase in ('before','mid','after'):
        want,seen=expected[phase],actual[phase]
        if want is None or seen is None:
            if want!=seen:
                issues.append(dict(code='SNAPSHOT_MISSING',path=phase))
        else:
            for key in sorted(set(want)|set(seen)):
                if not same(want.get(key),seen.get(key)):
                    issues.append(dict(code='DB_MISMATCH',path=phase+'.'+key))
    # Use separately committed states, not the trigger table, for visibility claims.
    lock=plan['lock']
    held=None
    previous=None
    obs=actual.get('observation',{})
    minimum=sum(r['body']['result']!='denied' for r in expected['responses'])
    gaps=coverage_gaps(obs,minimum,actual.get('after'),actual.get('before'))
    mismatch=discrepancies(expected,obs,plan)
    if mismatch:
        issues.extend(mismatch)
        gaps.append('EVIDENCE_BINDING')
    try:
        snapshots=[] if mismatch else [actual['before']]+[x['db'] for x in obs['boundaries']]+[actual['after']]
        for j,snap in enumerate(snapshots):
            row,=snap[lock['view']]
            now=row[lock['value_index']]
            active=row[lock['state_index']]==lock['active']
            if held is None and active:
                held=now if previous is None else previous
            if held is not None and (not active or not same(now,held)):
                issues.append(dict(code='PUBLISHED_CHANGE',snapshot=j,expected=held,observed=now))
            previous=now
    except (KeyError,TypeError,ValueError,IndexError):
        gaps.append('UNREADABLE')
    if gaps:
        issues.append(dict(code='OBSERVATION_INCOMPLETE',reasons=sorted(set(gaps))))
    return issues
