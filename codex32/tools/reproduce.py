from pathlib import Path
import sys,tempfile,shutil,json
R=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(R/'rc'),str(R/'rc2')]
from history import audit_history,read
def evaluate(missing,extra):
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp)/'archive'
        shutil.copytree(R/'example-rc',base)
        p=base/'public/reports'
        rid=read(p/'latest.json')['run_id']
        if missing:
            (p/'runs'/rid/'correct.json').unlink()
        if extra:
            (p/'runs/unknown').mkdir()
        return audit_history(base)
if __name__=='__main__':
    print(json.dumps({k:evaluate(m,e) for k,m,e in [
        ('baseline',False,False),('latest_missing',True,False),
        ('unregistered',False,True),('both',True,True)]},indent=2))
