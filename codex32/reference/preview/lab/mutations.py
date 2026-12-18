"""Only transitions change within one campaign. Labels are independent test expectations."""
from copy import deepcopy
from .model import load, check, fixed, sha, fixtures

MUTANTS = {
 'M14':'不正公開後に復元', 'M16':'確定直前に住所変更', 'M17':'住所と凍結値を同時に変更',
 'M18':'拒否遷移を削除', 'M19':'確定イベントを省略', 'M20':'出荷後の確定で書き込み',
 'M21':'確定イベントを重複', 'M22':'待機ループを追加', 'M23':'書き込みの許可条件を反転',
}
CONTROL='EQ'
EXTRAS=['published','granted_restored','altered','twice']


def transform(s, name):
    spec = deepcopy(s)
    ts = spec['model']['transitions']
    by = {t['id']:t for t in ts}
    late=dict(phase='granted',shipment='shipped')
    if name=='M14':
        ts.extend([dict(id='publish',when=late,set=dict(phase='published',address='new')),
                   dict(id='restore',when=dict(phase='published'),set=dict(phase='granted_restored',address='old')),
                   dict(id='reject_restored',when=dict(phase='granted_restored'),
                        set=dict(phase='settled'),event='commit_address')])
    elif name in ('M16','M17'):
        changes=dict(phase='altered',address='new')
        if name=='M17':
            changes['frozen']='new'
        ts.extend([dict(id='outside_commit',when=late,set=changes),
                   dict(id='reject_after_change',when=dict(phase='altered'),
                        set=dict(phase='settled'),event='commit_address')])
    elif name=='M18':
        ts.remove(by['reject'])
    elif name=='M19':
        by['write']['event']='skip'
    elif name=='M20':
        by['reject']['set']['address']='new'
    elif name=='M21':
        ts.extend([dict(id='repeat',when=dict(phase='settled'),set=dict(phase='twice'),event='commit_address'),
                   dict(id='finish_twice',when=dict(phase='twice'),set=dict(phase='done'))])
    elif name=='M22':
        ts.append(dict(id='wait',when=dict(phase='granted'),set=dict(phase='granted')))
    elif name=='M23':
        by['write']['decision']=False
    elif name==CONTROL:
        ts.reverse()
    elif name!='normal':
        raise ValueError(name)
    return spec


def comparison(external=None):
    """Two fixed specifications, three identical transition sets. No case-specific invariant."""
    result=[]
    for profile in ['original','freeze']:
        s = load('orders-'+profile+'.yaml')
        s['model']['variables']['phase']+=EXTRAS
        b,c=fixtures()[1:]
        for key in ('normal','M14','M16'):
            mutant=transform(s,key)
            r=check(mutant,b,c)
            data=dict(profile=profile,case=key,reference=fixed(mutant,b,c),report=r)
            if external:
                real=external(mutant,b,c)
                data['v3']=real
                if real['status']!=r['status'] or real['model']['totals']['must_finish_correctly']!=r['must_correct']:
                    raise ValueError('v3 reference disagreement')
            result.append(data)
    return result


def campaign():
    s,b,c=fixtures()
    pin=fixed(s,b,c)
    normal=check(s,b,c,monitor=True)
    if normal['status']!='PASS_MODEL_ONLY':
        return dict(status='BLOCKED',normal=normal,mutants=[])
    rows=[]
    for name in [*MUTANTS, CONTROL]:
        model=transform(s,name)
        if pin!=fixed(model,b,c):
            raise ValueError('ORACLE_CHANGED')
        vanilla=check(model,b,c)
        watched=check(model,b,c,monitor=True)
        result={'FAIL':'KILLED','PASS_MODEL_ONLY':'SURVIVED','BLOCKED':'INCONCLUSIVE'}[watched['status']]
        rows.append(dict(id=name,label=MUTANTS.get(name,'遷移を逆順に並べ替えた対照'),
                         reference=pin,transition_sha256=sha(model['model']['transitions']),
                         model_only=vanilla,with_monitor=watched,classification=result))
    killed=sum(x['classification']=='KILLED' for x in rows[:-1])
    ok=killed==len(MUTANTS) and rows[-1]['classification']=='SURVIVED'
    return dict(status='PASS' if ok else 'BLOCKED',reference=pin,normal=normal,mutants=rows,
                detected=killed,total=len(MUTANTS),control=CONTROL)
