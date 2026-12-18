"""Recheck a finished local run without executing the application. Unsigned evidence only."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import sys
import json
from applications.order import MODES
from conformance.comparison import strict_json,sha,validator,same,binding,assess
from conformance.publication import file_sha
from conformance.identity import planned,subject
from conformance.oracle import cases,predict,bind_trace
from engine31.graph import decisions
from engine31.history import compile_history,load_history
from mutation.campaign import fixtures


def require(condition,why):
    if not condition:
        raise ValueError(why)


def read(path):
    return strict_json(path.read_bytes())


def checked_cases(report,run_id,mode,rules):
    """Reconstruct expected identities and results from local fixtures, not the reported plan."""
    s,b,c=fixtures()
    plan=binding()
    compiled=compile_history(s,rules)
    hashes=dict(spec=sha(s),compiled=sha(compiled),baseline=sha(b),candidate=sha(c),
                subject=subject(mode),binding=sha(plan),history=sha(rules),
                api=sha(validator(plan['response_schema']).schema))
    require(report['run_id']==run_id,'RUN_MISMATCH')
    require(report['mode']==mode,'SUBJECT_MISMATCH')
    require(same(report['sha256'],hashes),'INPUT_HASH_MISMATCH')
    validator('evidence31.schema.json').validate(report)
    require(report['model_report']['status']=='PASS_MODEL_ONLY','MODEL_NOT_PASSED')
    require(report['model_report']['sha256']==dict(spec=sha(compiled),baseline=sha(b),candidate=sha(c)),
            'MODEL_INPUT_MISMATCH')
    _,_,oracle,_=decisions(s,b,c)
    canonical=[]
    for case,item in zip(cases(oracle),report['cases'],strict=True):
        require(same(case,item['case']),'CASE_MISMATCH')
        expected,labels=predict(case,oracle)
        expected['identity']=planned(run_id,case,hashes)
        require(same(expected,item['expected']),'PLAN_MISMATCH')
        trace=bind_trace(s,c,case,labels,expected,oracle)
        require(same(trace,item['planned_trace']),'TRACE_MISMATCH')
        issues=assess(expected,item['observed'],plan)
        require(not any(x['code'] in ('OBSERVATION_INCOMPLETE','SNAPSHOT_MISSING') for x in issues),
                'OBSERVATION_INCOMPLETE')
        require(same(issues,item['issues']),'DIAGNOSTIC_MISMATCH')
        require(item['status']==('FAIL' if issues else 'PASS'),'VERDICT_MISMATCH')
        # Normalize only after the run-specific bindings have been checked.
        row=deepcopy(item)
        obs=row['observed']['observation']
        del obs['identity']['run_id'],obs['observation_sha256'],row['expected']['identity']['run_id']
        canonical.append(row)
    wanted='FAIL' if any(t['issues'] for t in canonical) else 'PASS_IMPLEMENTATION'
    require(report['status']==report['implementation']==wanted,'IMPLEMENTATION_MISMATCH')
    return canonical


def audit(root,pointer='latest.json',history=None):
    ref=read(root/pointer)
    run_id=ref['run_id']
    require(re.fullmatch(r'RUN-[a-f0-9]{32}',run_id) is not None,'BAD_RUN_ID')
    require(ref['final'] is True,'RUN_NOT_FINISHED')
    folder=root/'runs'/run_id
    for key,name in [('manifest','manifest.json'),('review','review.html'),('summary','summary.json')]:
        require(ref[key]==f'runs/{run_id}/{name}','POINTER_MISMATCH')
    require(file_sha(folder/'manifest.json')==ref['manifest_sha256'],'MANIFEST_DIGEST')
    manifest=read(folder/'manifest.json')
    require(manifest['run_id']==run_id and manifest['final'] is True,'MANIFEST_MISMATCH')
    files={p.name:file_sha(p) for p in folder.iterdir() if p.is_file() and p.name!='manifest.json'}
    require(files==manifest['files'],'FILE_HASH_MISMATCH')
    summary=read(folder/'summary.json')
    require(summary['run_id']==run_id and ref['status']==summary['status'],'SUMMARY_MISMATCH')
    require(summary['integration']=='BLOCKED','INTEGRATION_NOT_BLOCKED')
    require(run_id in (folder/'review.html').read_text(encoding='utf-8'),'REVIEW_MISMATCH')
    if pointer=='latest.json':
        for name in ('review.html','summary.json'):
            require(file_sha(root/name)==files[name],'STALE_ROOT_COPY')
    out=dict(run_id=run_id,status=summary['status'],files=len(files),hashes_verified=True,
             implementation=summary['implementation'],integration='BLOCKED')
    if summary['status']!='PASS':
        require(pointer!='latest-success.json','SUCCESS_POINTER_MISMATCH')
        out['replay']='NOT_RUN'
        return out
    require(summary['expectations_met'] is True and set(summary['evidence'])==set(MODES),'SUMMARY_INCOMPLETE')
    rules=load_history(history)
    normalized={}
    for mode in MODES:
        r=read(folder/(mode+'.json'))
        require(sha(r)==summary['evidence'][mode],'REPORT_MISMATCH')
        normalized[mode]=checked_cases(r,run_id,mode,rules)
    out.update(replay='MATCH',cases=sum(map(len,normalized.values())),
               semantic_cases_sha256=sha(normalized))
    return out


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,default=Path(__file__).resolve().parent/'reports')
    parser.add_argument('--history',type=Path)
    parser.add_argument('--last-success',action='store_true')
    args=parser.parse_args()
    try:
        result=audit(args.out,'latest-success.json' if args.last_success else 'latest.json',args.history)
    except Exception as e:
        result=dict(status='BLOCKED',code='AUDIT_ERROR',detail=str(e)[:250])
    print(json.dumps(result,indent=2,ensure_ascii=False))
    return {'PASS':0,'FAIL':1}.get(result['status'],2)


if __name__=='__main__':
    sys.exit(main())
