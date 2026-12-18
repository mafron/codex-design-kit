import sys,unittest,contextlib,subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_recovery import Site,bind,lab,drill,offline,ROOT
def test_session(base):
    s=bind(lab.Session(base))
    code="""import sys
sys.path.insert(0,sys.argv[1])
from witness import *
p=Path(sys.argv[2])
serve(p,read(p/'approved.json')['policy'],Ed25519PrivateKey.from_private_bytes(bytes.fromhex((p/'secret').read_text())),control=0)"""
    @contextlib.contextmanager
    def serve():
        with subprocess.Popen([sys.executable,'-I','-B','-c',code,str(ROOT/'rc4'),str(base/'witness')],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
            try:yield int(p.stdout.readline())
            finally:
                p.stdin.close()
                p.wait(timeout=10)
    s.witness=serve
    return s
class Drill(Site):
    def test_drill_sequence(self):
        report=drill.exercise(self.s,test_session)
        self.assertEqual(report['status'],'PASS')
        result=offline.inspect_site(self.s.site,self.root['approver'],self.root['pin'])
        self.assertEqual(result['code'],'LIVE_WITNESS_REQUIRED')
        self.assertEqual(result['cancellations']['count'],1)
        self.assertEqual(result['cases'],70)
        self.counts(self.s,1)
if __name__=='__main__':unittest.main(verbosity=2)
