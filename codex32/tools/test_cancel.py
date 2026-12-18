"""Recovery evidence and journal fault injection, confined to independent temporary test sites."""
import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_recovery import Site
from core import read,write,encode,decode,entry
import cancellations,recovery
class Evidence(Site):
    def abort(self):
        self.crash('RESERVED')
        result=self.s.recover()
        self.receipt=self.dir/(result['request']+'.cancelled.json')
        self.summary=self.dir/(result['request']+'.json')
        return result
    def test_cancel_conflict_no_overwrite(self):
        self.abort()
        write(self.receipt,{})
        with self.assertRaisesRegex(ValueError,'LOCAL_RECEIPT_CONFLICT'):self.s.recover()
        self.assertEqual(read(self.receipt),{})
    def test_missing_record(self):
        self.abort()
        self.sql('delete from cancellations')
        with self.assertRaisesRegex(ValueError,'WITNESS_CANCELLATION_MISSING'):self.s.recover()
    def test_bad_signature(self):
        self.abort()
        row=read(self.receipt)
        row['signature']='bad'
        self.sql('update cancellations set receipt=?',(encode(row),))
        with self.assertRaisesRegex(ValueError,'BAD_CANCEL_RECEIPT'):self.s.recover()
    def test_reuse(self):
        self.abort()
        before=self.receipt.stat().st_ino
        self.s.recover()
        self.assertEqual(self.receipt.stat().st_ino,before)
    def restore(self,which):
        self.abort()
        files={'one':[self.receipt],'two':[self.summary],'both':[self.receipt,self.summary]}[which]
        original={p:p.read_bytes() for p in files}
        for p in files:p.unlink()
        with self.assertRaisesRegex(ValueError,'CANCELLATION_HISTORY_INCOMPLETE'):self.s.cancellation_audit()
        self.assertEqual(self.s.recover()['cancellations']['restored_files'],len(files))
        for p,b in original.items():self.assertEqual(p.read_bytes(),b)
    def test_foreign_receipt(self):
        self.abort()
        write(self.dir/'alien.cancelled.json',read(self.receipt))
        with self.assertRaisesRegex(ValueError,'UNREGISTERED_CANCELLATION'):self.s.recover()
    def test_stale_challenge(self):
        self.abort()
        p,_=cancellations.query(self.s,self.s.h)
        with self.assertRaisesRegex(ValueError,'STALE_CANCELLATION_RESPONSE'):
            cancellations.verify(self.s.t,self.s.r,p,self.s.h,'old')
    def test_mixed_gap(self):
        self.abort()
        self.receipt.unlink()
        write(self.summary,dict(read(self.summary),ticket=None))
        with self.assertRaisesRegex(ValueError,'RECOVERY_SUMMARY_CONFLICT'):self.s.recover()
        self.assertFalse(self.receipt.exists())
    def test_bad_journal(self):
        self.crash('RESERVED')
        write(self.j,dict(read(self.j),signature='wrong'))
        with self.assertRaisesRegex(ValueError,'JOURNAL_SIGNATURE_INVALID'):self.s.recover()
        self.counts(self.s,0,True)
    def test_journal_absent(self):
        self.crash('RESERVED')
        self.j.unlink()
        with self.assertRaisesRegex(ValueError,'ORPHAN_RESERVATION'):self.s.recover()
    def test_bad_proposal(self):
        self.crash('VERIFIED')
        j=read(self.j)
        j['proposal']['body']['authorization']='bad'
        write(self.j,j)
        with self.assertRaisesRegex(ValueError,'ROLE_UNAUTHORIZED'):self.s.recover()
        self.counts(self.s,0,True)
    def test_payload(self):
        self.crash('VERIFIED')
        j=read(self.j)
        j['proposal']['payload']['correct.json']='YWJj'
        write(self.j,j)
        with self.assertRaisesRegex(ValueError,'PUBLIC_FILE_HASH'):self.s.recover()
        self.counts(self.s,0,True)
    def test_bad_event(self):
        self.crash('SIGNED')
        j=read(self.j)
        j['event']['signature']='bad'
        write(self.j,j)
        with self.assertRaisesRegex(ValueError,'INVALID_SIGNATURE'):self.s.recover()
        self.counts(self.s,0,True)
    def test_incomplete_publication(self):
        self.crash('PARTIAL_PUBLIC')
        file=self.s.r/'runs'/self.rid/'correct.json'
        write(file,{})
        with self.assertRaisesRegex(ValueError,'PUBLICATION_CONFLICT'):self.s.recover()
        self.assertEqual(read(file),{})
        self.assertTrue(self.j.exists())
    def test_no_ticket(self):
        self.crash('PREFLIGHT_OK')
        self.assertIsNone(self.s.recover()['ticket'])
        self.assertEqual(self.s.cancellation_audit()['count'],0)
    def test_wrong_head(self):
        self.s.issue()
        write(self.s.a/'head.json',{})
        with self.assertRaisesRegex(ValueError,'PUBLIC_HEAD_MISMATCH'):self.s.recover()
    def test_conflicting_published(self):
        self.crash('AFTER_PUBLIC')
        write(entry(self.s.r,1),{})
        with self.assertRaisesRegex(ValueError,'PUBLICATION_CONFLICT'):self.s.recover()
        self.assertTrue(self.j.exists())
    def test_three_crashes(self):
        self.crash('AFTER_BEGIN')
        self.crash('AFTER_ABANDON',recover=True)
        self.crash('AFTER_CANCEL',recover=True)
        self.assertTrue(self.resume().recover()['ticket'])
        self.assertEqual(self.resume().recover()['result'],'CLEAN')
        self.assertEqual(self.resume().cancellation_audit()['count'],1)
    def test_block_new_issue(self):
        self.crash('VERIFIED')
        with self.assertRaisesRegex(ValueError,'RECOVERY_REQUIRED'):self.s.issue()
        self.counts(self.s,0,True)
for k in ('one','two','both'):
    setattr(Evidence,'test_restore_'+k,lambda self,k=k:self.restore(k))
if __name__=='__main__':unittest.main(verbosity=2)
