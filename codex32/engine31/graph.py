"""Independent, finite model checker for the literal subset of the v3.0 order fixtures.
Concrete starts are separated. BFS retains revisits. DFS detects cycles with exits.
For the complete 3.0 grammar use the external engine via the --v3-root option.
"""
from itertools import product
from conformance.comparison import sha

METRICS=('can_finish','must_finish','can_finish_correctly','must_finish_correctly')


def resolve(x,ctx):
    return ctx[x[1:]] if isinstance(x,str) and x.startswith('$') else x


def matches(pred,ctx):
    return all(ctx[k]==resolve(v,ctx) for k,v in pred.items())


def decisions(s,b,c):
    if sha(b)!=s['baseline_sha256']:
        raise ValueError('BASELINE_CHANGED')
    keys=sorted(s['inputs'])
    def key(p):
        return tuple(p[k] for k in keys)
    def table(pol,point):
        if pol['id']!=s['rule_set'] or pol['requires']!=s['requirement']:
            raise ValueError('WRONG_POLICY')
        hits=[r['allow'] for r in pol['rules'] if all(v=='*' or point[k]==v for k,v in r['when'].items())]
        if not hits and 'default' in pol:
            hits=[pol['default']]
        if len(hits)!=1 or type(hits[0])!=bool:
            raise ValueError('INVALID_TABLE')
        return hits[0]
    expected={}
    for vals in product(*(s['inputs'][k] for k in keys)):
        if len(expected)>=4096:
            raise ValueError('INPUT_LIMIT')
        expected[vals]=table(b,dict(zip(keys,vals)))
    seen=set()
    for rule in s['changes']:
        vals=key(rule['input'])
        if vals in seen or rule['from'] is not expected[vals] or rule['to'] is rule['from']:
            raise ValueError('WRONG_BEFORE')
        seen.add(vals)
        expected[vals]=rule['to']
    if any(expected[key(x['input'])] is not x['expected'] for x in s['examples']):
        raise ValueError('WRONG_EXAMPLE')
    actual={v:table(c['policy'],dict(zip(keys,v))) for v in expected}
    return keys,key,expected,actual


def has_cycle(edges):
    color=[0]*len(edges)
    for i in range(len(edges)):
        if color[i]:
            continue
        color[i]=1
        stack=[(i,iter(edges[i]))]
        while stack:
            u,it=stack[-1]
            v=next(it,None)
            if v is None:
                color[u]=2
                stack.pop()
            elif color[v]==1:
                return True
            elif not color[v]:
                color[v]=1
                stack.append((v,iter(edges[v])))
    return False


def check(s,b,c):
    inputs,issues=[],{}
    totals=dict(visited=0,transitions=0,operations=0)
    def output(status,complete):
        return dict(status=status,checks=dict(real_application='NOT_RUN'),
                    sha256=dict(spec=sha(s),baseline=sha(b),candidate=sha(c)),
                    errors=list(issues.values()),model=dict(inputs=inputs,complete=complete,**totals,
                    totals={k:sum(i[k] for i in inputs) for k in METRICS} if complete else None))
    try:
        keys,key,expected,actual=decisions(s,b,c)
        m=s['model']
        if (s['version']!='3.0' or c['variant'] not in s['variants'] or
            s['verification']['fairness']!='none' or s['verification']['terminal_semantics']!='first_terminal'
            or s['verification']['initial_context']!='preserve' or not all(s['coverage'].values())
            or not all(s['progress'].values()) or any(m['initial'][k]!='*' for k in keys)
            or any(x=='*' for k,x in m['initial'].items() if k not in keys)):
            raise ValueError('UNSUPPORTED_PROFILE')
        limits=s['verification']['limits']
        def charge(name,n=1):
            cap={'visited':('max_states',50000),'operations':('max_operations',2000000),
                 'transitions':('max_transitions',200000)}[name]
            if totals[name]+n>min(limits[cap[0]],cap[1]):
                raise ValueError('SEARCH_LIMIT')
            totals[name]+=n
        domains={**s['inputs'],**m['variables']}
        cols=sorted(domains)
        def pack(d):
            if set(d)!=set(domains) or any(v not in domains[k] for k,v in d.items()):
                raise ValueError('OUTSIDE_DOMAIN')
            return tuple(d[k] for k in cols)
        def scope(name,st):
            return {name+'.'+k:v for k,v in dict(st,expected_decision=expected[key(st)]).items()}
        used=set()
        def rules(items,ctx,post=False):
            allowed={}
            for r in items:
                if matches(r['when'],ctx):
                    if post:
                        used.add(r['id'])
                    for k,v in r['assert'].items():
                        values=v['in'] if isinstance(v,dict) else [v]
                        vals={resolve(x,ctx) for x in values}
                        allowed[k]=allowed.get(k,vals)&vals
            if post and not allowed:
                raise ValueError('POSTCONDITION_GAP')
            if not all(allowed.values()):
                raise ValueError('CONFLICTING_EXPECTATIONS')
            return all(ctx[k] in values for k,values in allowed.items())
        obs=s.get('observations',[])
        if any(x['occurrence']['max']!=1 for x in obs):
            raise ValueError('UNSUPPORTED_OBSERVATION')
        triggers=set()
        goals=set()
        if expected!=actual:
            issues['policy']=dict(code='UNAPPROVED_BEHAVIOR')
        for values in expected:
            point=dict(zip(keys,values))
            start={**m['initial'],**point}
            init=scope('initial',start)
            queue,parents,index,edges=[],[],{},[]
            def add(node,source):
                if node not in index:
                    charge('visited')
                    index[node]=len(queue)
                    queue.append(node)
                    parents.append(source)
                    edges.append([])
                return index[node]
            add((pack(start),((0,None,None),)*len(obs),True),None)
            can,all_end,good,only_good=False,True,False,True
            for u,(packed,memory,clean) in enumerate(queue):
                state=dict(zip(cols,packed))
                def fail(code,ident='',extra=None):
                    if (code,ident) in issues:
                        return False
                    trace=[] if extra is None else [extra]
                    p=u
                    while parents[p] is not None:
                        p,label=parents[p]
                        trace.append(label)
                    issues[code,ident]=dict(code=code,id=ident,initial=start,
                                            trace=trace[::-1],state=state)
                    return False
                charge('operations',1+len(s['terminal_states'])+len(m['invariants'])+len(m['goals']))
                for inv in m['invariants']:
                    if matches(inv['when'],state):
                        triggers.add(inv['id'])
                        if not matches(inv['assert'],state):
                            clean=fail('INVARIANT_FAILED',inv['id'])
                goals.update(g['id'] for g in m['goals'] if matches(g['state'],state))
                if any(matches(t['when'],state) for t in s['terminal_states']):
                    can=True
                    ctx={**init,**scope('final',state)}
                    counts=True
                    for ob,(count,before,after) in zip(obs,memory):
                        if matches(ob.get('when',{}),ctx):
                            if count<ob['occurrence']['min']:
                                counts=fail('REQUIRED_EVENT_MISSING',ob['id'])
                            if count>ob['occurrence']['max']:
                                counts=fail('EVENT_COUNT_EXCEEDED',ob['id'])
                        if count:
                            ctx.update(scope(ob['id']+'.before',dict(zip(cols,before))))
                            ctx.update(scope(ob['id']+'.after',dict(zip(cols,after))))
                    if counts and not rules(s['postconditions'],ctx,True):
                        clean=fail('WRONG_TERMINAL')
                    good |= clean and counts
                    only_good &= clean and counts
                    continue
                for e in m['transitions']:
                    charge('operations')
                    if e.get('variant',c['variant'])!=c['variant'] or not matches(e['when'],state):
                        continue
                    if e.get('decision',actual[key(state)])!=actual[key(state)]:
                        continue
                    charge('transitions')
                    after={**state,**{k:resolve(v,state) for k,v in e['set'].items()}}
                    nxt=pack(after)
                    ok=clean
                    mem=list(memory)
                    for j,ob in enumerate(obs):
                        if e.get('event',e['id'])!=ob['event']:
                            continue
                        count,first,last=mem[j]
                        mem[j]=(min(2,count+1),first or packed,last or nxt)
                        ctx={**init,**scope(ob['id']+'.before',state),**scope(ob['id']+'.after',after)}
                        if not rules(ob.get('rules',[]),ctx):
                            ok=fail('POSTCONDITION_FAILED',ob['id'],e['id'])
                    edges[u].append(add((nxt,tuple(mem),ok),(u,e['id'])))
                if not edges[u]:
                    all_end=fail('DEADLOCK')
            if has_cycle(edges):
                all_end=False
                issues['cycle']=dict(code='NONTERMINATING_CYCLE',initial=start)
            inputs.append(dict(input=point,**dict(zip(METRICS,[can,all_end,good,all_end and only_good]))))
        for group,seen,code in [('goals',goals,'UNREACHABLE_GOAL'),('invariants',triggers,'VACUOUS_INVARIANT')]:
            for rule in m[group]:
                if rule['id'] not in seen:
                    issues[code,rule['id']]=dict(code=code,id=rule['id'])
        if not issues and used!={r['id'] for r in s['postconditions']}:
            raise ValueError('POSTCONDITION_UNUSED')
        return output('FAIL' if issues else 'PASS_MODEL_ONLY',True)
    except (ValueError,KeyError,TypeError) as exc:
        issues['blocked']=dict(code=str(exc))
        return output('BLOCKED',False)
