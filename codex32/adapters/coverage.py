"""Independent replay checks for the declared instrumentation scope (unsigned)."""
import hashlib
import json

SUPPORTED = [f'{route}_{op}' for route in ('EXPLICIT','SQL','CONTEXT_MANAGER')
             for op in ('COMMIT','ROLLBACK')]
OUTSIDE = ['EXECUTESCRIPT','SAVEPOINT','AUTOCOMMIT_WRITE','CUSTOM_CURSOR',
           'IMPLICIT_CLOSE','EXTERNAL_WRITER','UNINSTRUMENTED_CONNECTION']
SCOPE = 'INSTRUMENTED_SQLITE'
OBSERVED = ['before','after','successful monitored boundaries via separate read connection']
GAPS = ['uncommitted intermediate values','writers outside instrumented factory',
        'intervals between observations','schedules not executed']


def digest(data):
    raw=json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def coverage_gaps(obs,minimum,after,before):
    """Neither trust a caller-provided complete flag nor infer the total from HTTP alone."""
    missing=[]
    try:
        if (obs['scope']!=SCOPE or obs['independent'] is not True or
            obs['supported_boundaries']!=SUPPORTED or obs['unsupported_boundaries']!=OUTSIDE
            or obs['observed']!=OBSERVED or obs['unobserved']!=GAPS):
            missing.append('SCOPE')
        if (obs['complete'] is not True or obs['required_coverage_met'] is not True
                or obs['coverage']!='COMPLETE_WITHIN_SCOPE'):
            missing.append('DECLARATION')
        if obs['errors']!=[] or obs['read_errors']!=[] or obs['unsupported_seen']!=[]:
            missing.append('OBSERVER_ERROR')
        ledger, snapshots=obs['ledger'],obs['boundaries']
        if not isinstance(ledger,list) or not isinstance(snapshots,list):
            return missing+['MALFORMED']
        if (type(obs['boundary_count']) is not int or
            obs['boundary_count']!=len(ledger) or len(ledger)!=len(snapshots)):
            missing.append('COUNT')
        if digest(ledger)!=obs['ledger_sha256']:
            missing.append('LEDGER_HASH')
        for seq,(item,snap) in enumerate(zip(ledger,snapshots),1):
            if (type(item['seq']) is not int or type(snap['seq']) is not int
                    or item['seq']!=seq or snap['seq']!=seq):
                missing.append('SEQUENCE')
            if (item['route']+'_'+item['boundary'] not in SUPPORTED or
                item['route']!=snap['route'] or item['boundary']!=snap['boundary']):
                missing.append('KIND')
            if digest(snap['db'])!=item['snapshot_sha256']:
                missing.append('SNAPSHOT_HASH')
        if sum(item['boundary']=='COMMIT' for item in ledger)<minimum:
            missing.append('MINIMUM_COMMITS')
        if digest(snapshots[-1]['db'] if snapshots else before)!=digest(after):
            missing.append('FINAL_STATE')
    except (KeyError,TypeError,ValueError,AttributeError,IndexError):
        missing.append('MALFORMED')
    return sorted(set(missing))
