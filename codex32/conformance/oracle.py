"""Approved test conventions for the sample order application."""
from copy import deepcopy

def cases(oracle):
    for actor,shipment in oracle:
        schedules=['single']
        if actor=='admin' and shipment=='pending':
            schedules+=['ship_between','ship_after','replay']
        for schedule in schedules:
            yield dict(id=f'{actor}-{shipment}-{schedule}',shipment=shipment,
                       request=dict(actor=actor,key='r1'), schedule=schedule)


def predict(case,oracle):
    """No access to the candidate, actual database or service."""
    schedule=case['schedule']
    shipment=case['shipment']
    key=case['request']['key']
    actor=case['request']['actor']
    state=dict(orders=[[1,shipment,'old',0]],changes=[],notices=[],receipts=[])
    order=state['orders'][0]
    before=deepcopy(state)
    mid=None
    responses=[]
    events=[]
    def respond(status,result,count):
        responses.append(dict(status=status,body=dict(result=result,updated=count)))
    def ship():
        prior=order[1:]
        order[1]='shipped'
        state['changes'].append(prior+order[1:])
        respond(200,'shipped',1)
        events.append('ship')
    if not oracle[actor,shipment]:
        events.append('check_denied')
        respond(403,'denied',0)
    else:
        events.append('check_granted')
        if schedule=='ship_between':
            ship()
            mid=deepcopy(state)
        if oracle[actor,order[1]]:
            prior=order[1:]
            order[2:]=['new',1]
            state['changes'].append(prior+order[1:])
            state['notices'].append([key])
            state['receipts'].append([key,'updated'])
            respond(200,'updated',1)
            events.append('write')
        else:
            state['receipts'].append([key,'rejected'])
            respond(409,'rejected',0)
            events.append('reject')
        if schedule=='ship_after':
            mid=deepcopy(state)
            ship()
        events.append('finish')
        if schedule=='replay':
            mid=deepcopy(state)
            respond(200,'replayed',0)
    return dict(before=before,mid=mid,after=state,responses=responses), events


def bind_trace(s,c,case,events,expected,oracle):
    """Check the planned event mapping with the finite model. Replay is an extra API contract."""
    from engine31.graph import matches,resolve as value
    def pair_of(s):return s["actor"],s["shipment"]
    model=s['model']
    state=dict(model['initial'],actor=case['request']['actor'],shipment=case['shipment'])
    trace=[]
    for label in events:
        t,=[e for e in model['transitions'] if e['id']==label]
        if (t.get('variant',c['variant'])!=c['variant'] or not matches(t['when'],state)
                or t.get('decision',oracle[pair_of(state)])!=oracle[pair_of(state)]):
            raise ValueError('UNBOUND_EVENT')
        after={**state,**{k:value(v,state) for k,v in t['set'].items()}}
        trace.append(dict(id=label,event=t.get('event',label),before=state,after=after))
        state=after
    if not any(matches(t['when'],state) for t in s['terminal_states']):
        raise ValueError('INCOMPLETE_BINDING')
    if [state['shipment'],state['address']]!=expected['after']['orders'][0][1:3]:
        raise ValueError('INCONSISTENT_BINDING')
    return trace


