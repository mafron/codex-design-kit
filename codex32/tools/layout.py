"""Unsigned packaging test. Only invokes legacy run.py. Does not start the RC4 signing path."""
from pathlib import Path
import sys,tempfile,subprocess,json
R=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(R/'rc4'))
from worker import project,snapshot,call,SEMANTIC,read
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp).resolve()
    kit,out,stage=(root/s for s in ('kit','out','stage'))
    project(kit)
    p=subprocess.run([sys.executable,'-B','run.py','--out',str(out)],cwd=kit,check=True,stdout=subprocess.PIPE,timeout=240)
    rid=read(out/'latest.json')['run_id']
    snapshot(out,stage,rid)
    replay=call('recheck.py',['campaign',stage],dict(rid=rid,semantic=SEMANTIC))
    print(json.dumps(dict(scope='UNSIGNED_PACKAGING_TEST',worker_isolation='NOT_RUN',signed=False,model_patterns=22,
             replay=replay,release='BLOCKED',integration='BLOCKED'),indent=2))
