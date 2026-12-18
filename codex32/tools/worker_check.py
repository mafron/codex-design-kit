"""Unsigned qualification in an isolated process. No access to operational keys."""
import sys,tempfile,secrets,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'rc4'))
from core import call,sha,read,fingerprint,Ed25519PrivateKey
from worker import measurements,execute,launch
from acl import NAMES,ASSETS
out=dict(scope='WORKER_ONLY_SYNTHETIC_TARGETS',status='BLOCKED',fallback=False,release='BLOCKED',integration='BLOCKED',signed=False)
try:
    with tempfile.TemporaryDirectory() as d:
        base=Path(d)
        for target in [*ASSETS.values(),'verifier/approved.json']:
            path=base/target
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(secrets.token_bytes(64))
        t=dict(version='3.2-RC7-Rebuild',uids={name:48101+i for i,name in enumerate(NAMES)},
               keys={k:Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex() for k in NAMES},
               code=fingerprint(),measurements=measurements())
        trial=base/'preflight'
        trial.mkdir()
        launch(base,t,trial,trial/'output',None,secrets.token_hex(32))
        body=execute(base,t,dict(target='RUN-'+secrets.token_hex(16)),base/'stage')
        out.update(status='PASS',environment=body['execution_environment'],replay=body['replay'])
except Exception as e:out['code']=str(e)
print(json.dumps(out,indent=2))
raise SystemExit(0 if out['status']=='PASS' else 2)
