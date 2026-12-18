"""RC7-Rebuild offline audit with an external approval key AND external policy digest."""
import argparse,sys,json
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent/'rc2')]
from core import read,encode,need
from history import audit_history,digest,reason
from trust import approved
from acl import verify_probes

def inspect_site(site,root_key,pin,proof=None):
    try:
        t=approved(read(site/'approval.json'),root_key,pin)
        canonical=encode(t)+b'\n'
        need((site/'trust.json').read_bytes()==canonical,'POLICY_FILE_MISMATCH')
        if proof:
            q=read(proof)
            verify_probes(t,q['proof'],q['probe_nonce'])
        x=audit_history(site,pin=digest(canonical))
        import cancellations
        reports=site/'public/reports'
        h=read(site/'public/anchor/head.json')
        items=cancellations.verify(t,reports,read(site/'cancellations.json'),h)
        x['cancellations']=dict(count=len(items),status='MATCH')
        x.update(approval='VALID',initial_probes='VALID' if proof else 'NOT_REQUESTED')
        return x
    except Exception as e:
        return dict(status='BLOCKED',release='BLOCKED',integration='BLOCKED',code=reason(e),freshness='UNKNOWN')

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('site',type=Path)
    p.add_argument('--root-key',required=True)
    p.add_argument('--pin',required=True)
    p.add_argument('--probes',type=Path)
    a=p.parse_args()
    print(json.dumps(inspect_site(a.site,a.root_key,a.pin,a.probes),indent=2))
    raise SystemExit(2)
