"""Optional compatibility run against an explicitly supplied trusted Design Kit v3.0 root."""
import argparse
import json
import subprocess
import sys
from pathlib import Path
from lab.mutations import comparison
from lab.model import ROOT, fixtures, load

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('v3',type=Path)
    parser.add_argument('--legacy-tests',action='store_true')
    args=parser.parse_args()
    root=args.v3.resolve()
    if not (root/'engine/check.py').is_file():
        raise SystemExit('Expected codex-design root containing engine/check.py')
    if args.legacy_tests:
        subprocess.run([sys.executable,'-B','test_all.py'],check=True,cwd=root)
    sys.path.insert(0,str(root))
    from engine.check import check
    from engine.data import load as load_v3
    _,b,c=fixtures()
    s=load_v3(root/'examples/v3/orders.yaml')
    ref=load('orders-original.yaml')
    if s!=ref or b!=load_v3(root/'examples/orders/baseline.json') or c!=load_v3(root/'examples/orders/candidate.json'):
        raise SystemExit('BLOCKED: original fixtures differ from reconstructed fixtures')
    rows=comparison(check)
    output=ROOT/'results'/'original-run.json'
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(rows,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('Original v3 engine agreed on all six fixture statuses and must_finish_correctly counts.')
if __name__=='__main__':
    main()
