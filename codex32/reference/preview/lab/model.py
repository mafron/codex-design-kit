"""Small independent reference for the bundled order fixtures, not a general DSL parser."""
from copy import deepcopy
from itertools import product
import hashlib
import json
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / 'spec'


def sha(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False,
                                     separators=(',', ':')).encode()).hexdigest()


def load(name):
    return yaml.safe_load((SPEC / name).read_text(encoding='utf-8'))


def policy_rows(spec, base, candidate):
    """Derive expectation from baseline and approved deltas before evaluating candidate."""
    if sha(base) != spec['baseline_sha256']:
        raise ValueError('BASELINE_CHANGED')
    def decide(policy, point):
        if policy['requires'] != spec['requirement'] or policy['id'] != spec['rule_set']:
            raise ValueError('WRONG_POLICY')
        hits = [r['allow'] for r in policy['rules'] if matches(r['when'], point)]
        if len(hits) != 1 or type(hits[0]) is not bool:
            raise ValueError('INVALID_TABLE')
        return hits[0]
    inputs = spec['inputs']
    expected = {}
    for pair in product(inputs['actor'], inputs['shipment']):
        point = dict(zip(('actor', 'shipment'), pair))
        expected[pair] = decide(base, point)
    changed = set()
    for change in spec['changes']:
        key = pair_of(change['input'])
        if key in changed or expected[key] != change['from'] or change['to'] == change['from']:
            raise ValueError('WRONG_BEFORE')
        expected[key] = change['to']
        changed.add(key)
    if any(expected[pair_of(ex['input'])] != ex['expected'] for ex in spec['examples']):
        raise ValueError('INCONSISTENT_EXAMPLE')
    actual = {k: decide(candidate['policy'], dict(actor=k[0], shipment=k[1])) for k in expected}
    return expected, actual


def pair_of(state):
    return state['actor'], state['shipment']


def value(v, state):
    return state[v[1:]] if isinstance(v, str) and v.startswith('$') else v


def matches(pattern, state):
    return all(state[k] == value(v, state) for k,v in pattern.items())


def fields(prefix, state, oracle):
    return {prefix+'.'+k:v for k,v in dict(state,expected_decision=oracle[pair_of(state)]).items()}


def fixed(spec, base, candidate):
    ref = deepcopy(spec)
    del ref['model']['transitions']
    return sha([ref, base, candidate])


def check(spec, base, candidate, *, monitor=False, max_visits=10000):
    """Enumerate bounded fixture paths to first terminal. Preserve every initial context."""
    expected, actual = policy_rows(spec, base, candidate)
    m = spec['model']
    obs, = spec['observations']
    errors, goals, seen_inv, inputs = {}, set(), set(), []
    visited = 0
    if expected != actual:
        errors['UNAPPROVED_BEHAVIOR'] = {}
    if candidate['variant'] not in spec['variants']:
        raise ValueError('INVALID_VARIANT')
    for pair in expected:
        start = dict(m['initial'],actor=pair[0],shipment=pair[1])
        init = fields('initial', start, expected)
        initial_lock = start['address'] if start['shipment']=='shipped' else None
        results = []
        def issue(reason, path):
            errors.setdefault(reason,dict(initial=start,steps=path))
            return False
        def walk(state, lock, commits, path, previous, valid):
            nonlocal visited
            visited += 1
            if visited > max_visits or len(path) > 64:
                raise OverflowError('SEARCH_LIMIT')
            if monitor and lock is not None and (state['shipment']!='shipped' or state['address']!=lock):
                valid = issue('SHIPMENT_HISTORY_VIOLATION',path)
            for inv in m['invariants']:
                if matches(inv['when'],state):
                    seen_inv.add(inv['id'])
                    if not matches(inv['assert'], state):
                        valid = issue(inv['id'],path)
            for g in m['goals']:
                if matches(g['state'],state):
                    goals.add(g['id'])
            if any(matches(t['when'],state) for t in spec['terminal_states']):
                ctx = {**init,**fields('final',state,expected)}
                if matches(obs['when'],ctx):
                    if len(commits)<obs['occurrence']['min']:
                        valid = issue('REQUIRED_EVENT_MISSING',path)
                    elif len(commits)>obs['occurrence']['max']:
                        valid = issue('EVENT_COUNT_EXCEEDED',path)
                if commits:
                    ctx.update(commits[0])
                hits=[p for p in spec['postconditions'] if matches(p['when'],ctx)]
                if not hits:
                    raise ValueError('POSTCONDITION_GAP')
                if valid and not all(matches(p['assert'],ctx) for p in hits):
                    valid=issue('WRONG_TERMINAL',path)
                results.append((True,valid))
                return
            if state in previous:
                results.append((False,issue('NONTERMINATING_CYCLE',path)))
                return
            enabled=0
            for t in m['transitions']:
                if t.get('variant',candidate['variant'])!=candidate['variant']:
                    continue
                if 'decision' in t and t['decision']!=actual[pair_of(state)]:
                    continue
                if not matches(t['when'],state):
                    continue
                enabled+=1
                after={**state,**{k:value(v,state) for k,v in t['set'].items()}}
                step=path+[dict(transition=t['id'],state=after)]
                new_lock=lock
                if lock is None and after['shipment']=='shipped':
                    new_lock=state['address']
                good=valid
                instances=commits
                if t.get('event',t['id'])==obs['event']:
                    snapshot={**fields('commit.before',state,expected),**fields('commit.after',after,expected)}
                    instances=commits+[snapshot]
                    for rule in obs['rules']:
                        if matches(rule['when'],snapshot) and not matches(rule['assert'],snapshot):
                            good=issue(rule['id'],step)
                walk(after,new_lock,instances,step,previous+[state],good)
            if not enabled:
                results.append((False,issue('DEADLOCK',path)))
        try:
            walk(start,initial_lock,[],[],[],True)
        except OverflowError:
            return dict(status='BLOCKED',errors={**errors,'SEARCH_LIMIT':{}},inputs=inputs)
        inputs.append(dict(actor=pair[0],shipment=pair[1],paths=len(results),
                           can_finish=any(x for x,_ in results),must_finish=all(x for x,_ in results),
                           can_finish_correctly=any(y for _,y in results),
                           must_finish_correctly=all(y for _,y in results)))
    for g in m['goals']:
        if g['id'] not in goals:
            errors['UNREACHABLE_GOAL:'+g['id']]={}
    for i in m['invariants']:
        if i['id'] not in seen_inv:
            errors['VACUOUS_INVARIANT:'+i['id']]={}
    return dict(status='FAIL' if errors else 'PASS_MODEL_ONLY', errors=errors, inputs=inputs,
                must_correct=sum(x['must_finish_correctly'] for x in inputs), visits=visited)


def fixtures():
    return load('orders-campaign.yaml'),load('baseline.json'),load('candidate.json')
