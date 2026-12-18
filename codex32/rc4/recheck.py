"""Load the host verifier without importing the candidate application."""
import sys,types,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
MODES=('correct','stale','wrong_reply','missing_write','extra_notice','publish_restore','double_apply','bool_reply','internal_restore','rollback')
sys.modules['applications']=types.ModuleType('applications')
sys.modules['applications.order']=types.ModuleType('applications.order')
sys.modules['applications.order'].MODES=MODES
from audit import audit,require,read
from trust32.protocol import artifacts
from conformance.comparison import same

def main():
    if sys.argv[1]=='pins':
        return artifacts()
    base=Path(sys.argv[2])
    outcome=audit(base,'latest.json')
    if sys.argv[1]=='replay':
        return outcome
    need=json.load(sys.stdin)
    require(outcome['status']=='PASS' and outcome['run_id']==need['rid'] and outcome['cases']==70
            and outcome['semantic_cases_sha256']==need['semantic'],'EXTERNAL_REPLAY_FAILED')
    from mutation.campaign import matrix
    folder=base/'runs'/need['rid']
    rows=matrix()
    require(len(rows)==22 and all(r['match'] for r in rows) and
            same(rows,read(folder/'differential.json')),'MODEL_RECHECK_FAILED')
    for mode,count in zip(MODES,(0,1,3,4,3,1,1,7,1,0),strict=True):
        require(sum(c['status']=='FAIL' for c in read(folder/(mode+'.json'))['cases'])==count,'MODE_MISMATCH')
    return outcome
if __name__=='__main__':
    print(json.dumps(dict(value=main())))
