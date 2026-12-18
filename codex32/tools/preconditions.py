"""Reconstructed nine conditions from the RC7 report. Isolated temporary test sites only."""
import sys,sqlite3,json,hashlib,unittest
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'tools'))
from test_recovery import Site
from core import read,write,sha
import lab
CASES=[('VERIFIED','receipt'),('VERIFIED','summary'),('SIGNED','receipt'),('AFTER_FINISH','receipt'),
       ('PARTIAL_PUBLIC','receipt'),('AFTER_PUBLIC','receipt'),('VERIFIED','clean'),('VERIFIED','missing'),('COMPLETED','index')]
def inspect(s):
    with sqlite3.connect(s.db.as_uri()+'?mode=ro',uri=True) as db:
        events=db.execute('select count(*) from events').fetchone()[0]
        pending=db.execute('select pending from state').fetchone()[0] is not None
        indexes=list(db.execute('select * from reservations order by request'))
    db.close()
    def tree(p):
        return {str(q.relative_to(p)):hashlib.sha256(q.read_bytes()).hexdigest() for q in sorted(p.rglob('*')) if q.is_file()}
    return dict(signatures=len(list((s.base/'issuer').glob('issued-*.json'))),events=events,
                published=len(list((s.s.r/'attestations').glob('*.json'))),pending=pending,
                journal=s.j.exists(),journal_sha256=sha(read(s.j)) if s.j.exists() else None,
                head=read(s.s.a/'head.json')['sequence'],index_sha256=sha(indexes),
                files_sha256=sha(tree(s.s.site)),transactions_sha256=sha(tree(s.dir)))
def probe(fn):
    try:return fn()
    except ValueError as e:return str(e)
class Guards(Site):
    outcomes=[]
    def run_one(self,n):
        phase,kind=CASES[n]
        x=dict(phase=phase,condition=kind)
        self.outcomes.append(x)
        if kind=='index':
            self.s.issue()
            self.sql("delete from reservations where disposition='REGISTERED'")
            x['audit']=probe(lambda:self.s.cancellation_audit()['status'])
            x['recover']=probe(lambda:self.s.recover()['result'])
            self.assertEqual([x['audit'],x['recover']],['REGISTERED_INDEX_MISMATCH']*2)
            return
        self.crash('RESERVED')
        cancelled=self.s.recover()
        self.crash(phase)
        suffix='.json' if kind=='summary' else '.cancelled.json'
        file=self.dir/(cancelled['request']+suffix)
        good=file.read_bytes()
        if kind=='receipt':write(file,dict(read(file),signature='wrong'))
        if kind=='summary':write(file,dict(read(file),ticket=None))
        if kind=='missing':file.unlink()
        x['before']=inspect(self)
        session=self.resume()
        try:x['outcome']=session.recover()['result']
        except ValueError as e:
            x['outcome']=str(e)
            x['reported']=lab.failure(e,session).get('recovery')
        x['after']=inspect(self)
        x['changed']=x['after']!=x['before']
        if kind in ('clean','missing'):
            self.assertEqual(x['outcome'],'COMPLETED')
            self.assertEqual(file.read_bytes(),good)
        else:
            self.assertEqual(x['outcome'],'LOCAL_RECEIPT_CONFLICT' if kind=='receipt' else 'RECOVERY_SUMMARY_CONFLICT')
            self.assertFalse(x['changed'])
            report=x['reported']
            for k in ('preconditions_verified','new_signature_created','new_event_registered','new_publication_created'):
                self.assertIs(report[k],False)
            self.assertTrue(report['journal_preserved'] and report['retryable_after_repair'])
            file.write_bytes(good)
            x['after_repair']=self.resume().recover()['result']
            self.assertEqual(x['after_repair'],'COMPLETED')
        self.assertEqual(self.resume().recover()['result'],'CLEAN')
        self.counts(self.s,1)
        self.assertEqual(len(list((self.base/'issuer').glob('issued-*.json'))),1)
        x['converged']=True
for i in range(len(CASES)):
    setattr(Guards,'test_%02d'%(i+1),lambda self,i=i:self.run_one(i))
if __name__=='__main__':
    run=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Guards))
    print(json.dumps(Guards.outcomes,indent=2))
    raise SystemExit(not run.wasSuccessful())
