"""Unsigned case identity. The driver receives a copy, never the verifier's plan."""
from pathlib import Path
from uuid import uuid4
import hashlib
from adapters.coverage import digest

ROOT=Path(__file__).resolve().parents[1]
CODES={
    'run_id':'RUN_MISMATCH', 'case_id':'CASE_MISMATCH',
    'subject_sha256':'SUBJECT_MISMATCH', 'spec_sha256':'SPEC_MISMATCH',
    'binding_sha256':'BINDING_MISMATCH','request_sha256':'REQUEST_MISMATCH',
    'schedule':'SCHEDULE_MISMATCH', 'baseline_sha256':'BASELINE_MISMATCH',
    'candidate_sha256':'CANDIDATE_MISMATCH','history_sha256':'HISTORY_MISMATCH',
    'api_sha256':'API_MISMATCH','initial_sha256':'INITIAL_MISMATCH',
    'compiled_sha256':'COMPILED_MISMATCH',
}


def new_id():
    return 'RUN-'+uuid4().hex


def subject(mode):
    files=['applications/order.py','applications/setup.py']
    return digest(dict(mode=mode,files={p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest()
                                      for p in files}))


def planned(run_id,case,hashes):
    targets={k+'_sha256':hashes[k] for k in ('subject','spec','binding','baseline',
                                            'candidate','history','api','compiled')}
    return dict(run_id=run_id,case_id=case['id'],schedule=case['schedule'],
                request_sha256=digest(case['request']),
                initial_sha256=digest({'shipment':case['shipment']}),**targets)


def seal(observation,identity):
    # Capture at the acquisition boundary, before returning data to the verifier.
    observation['identity']=identity
    observation['observation_sha256']=digest(observation)


def discrepancies(expected,obs,plan):
    ref=expected.get('identity')
    seen=obs.get('identity') if isinstance(obs,dict) else None
    if not isinstance(ref,dict) or not isinstance(seen,dict) or set(ref)!=set(CODES) or set(seen)!=set(CODES):
        return [dict(code='IDENTITY_MISSING')]
    faults=[dict(code=code,field=key) for key,code in CODES.items()
            if not isinstance(seen[key],str) or not seen[key] or seen[key]!=ref[key]]
    if ref['binding_sha256']!=digest(plan):
        faults.append(dict(code='BINDING_MISMATCH',field='active_binding'))
    try:
        intact=obs.get('observation_sha256')==digest({k:v for k,v in obs.items() if k!='observation_sha256'})
    except (TypeError,ValueError):
        intact=False
    if not intact:
        faults.append(dict(code='OBSERVATION_HASH_MISMATCH'))
    return faults
