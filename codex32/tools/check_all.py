from pathlib import Path
import sys,subprocess,argparse
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser()
p.add_argument('--v3-root',type=Path)
p.add_argument('--rc2-root',type=Path)
a=p.parse_args()
def check(args):
    subprocess.run([sys.executable,*args],cwd=ROOT,check=True)
check(['-B','test_rc.py']+(['--v3-root',str(a.v3_root.resolve())] if a.v3_root else []))
for f in ('compat','test_roles','test_migration','layout','test_recovery','test_cancel','preconditions','test_index','check_drill'):
    check(['-I','-B','tools/'+f+'.py'])
if a.rc2_root:
    check(['-I','-B','tools/compat.py','--rc2-root',str(a.rc2_root.resolve())])
print('Local regressions OK. OS isolation NOT tested by this command. RELEASE BLOCKED.')
