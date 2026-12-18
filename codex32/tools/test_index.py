import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_recovery import Site
from core import read,write,entry
class Index(Site):
    def verify(self,setup,query,error):
        if setup=='run':self.s.issue()
        if setup=='open':self.crash('RESERVED')
        if setup=='cancel':
            self.crash('RESERVED')
            self.s.recover()
        if setup=='revoke':
            self.s.issue()
            self.s.issue(self.rid)
        self.sql(query)
        with self.assertRaisesRegex(ValueError,error):self.s.recover()
    def test_previous_gap_before_next_signature(self):
        self.crash('VERIFIED')
        self.sql('delete from reservations')
        with self.assertRaisesRegex(ValueError,'RESERVATION_INDEX_MISMATCH'):self.s.recover()
        self.assertTrue(self.j.exists())
        self.assertFalse(list((self.base/'issuer').glob('issued-*')))
    def inject(self,action):
        self.crash('RESERVED')
        a=self.s.recover()
        file=self.dir/(a['request']+'.cancelled.json')
        good=file.read_bytes()
        self.crash('VERIFIED')
        orig=self.s.ask
        def call(r,op,d=None):
            result=orig(r,op,d)
            if op==action:write(file,{})
            return result
        self.s.ask=call
        with self.assertRaisesRegex(ValueError,'LOCAL_RECEIPT_CONFLICT'):self.s.recover()
        self.assertTrue(self.s.recovery_effects['new_signature_created'])
        self.assertEqual(self.s.recovery_effects['new_event_registered'],action=='finish')
        self.assertFalse(self.s.recovery_effects['new_publication_created'])
        self.assertEqual(read(self.j)['phase'],'SIGNED')
        self.assertFalse(entry(self.s.r,1).exists())
        file.write_bytes(good)
        self.assertEqual(self.resume().recover()['result'],'COMPLETED')
        self.counts(self.s,1)
    def test_changed_after_signing(self):self.inject('issue')
    def test_changed_after_registration(self):self.inject('finish')
    def test_previous_signature_reused(self):
        self.crash('AFTER_ISSUE')
        x=self.resume().recover()
        self.assertFalse(x['effects']['new_signature_created'])
        self.assertTrue(x['effects']['new_event_registered'])
    def test_conflict_prevents_cancel(self):
        self.crash('RESERVED')
        a=self.s.recover()
        self.crash('AFTER_BEGIN')
        file=self.dir/(a['request']+'.cancelled.json')
        good=file.read_bytes()
        write(file,{})
        with self.assertRaisesRegex(ValueError,'LOCAL_RECEIPT_CONFLICT'):self.s.recover()
        self.assertTrue(self.s.recovery_effects['journal_preserved'])
        self.counts(self.s,0,True)
        file.write_bytes(good)
        self.assertEqual(self.resume().recover()['result'],'ABORTED')
for k,setup,sql,error in [
 ('event_key','run',"update reservations set request='bad'",'REGISTERED_INDEX_MISMATCH'),
 ('event_ticket','run',"update reservations set ticket='bad'",'REGISTERED_INDEX_MISMATCH'),
 ('extra_registered','run',"insert into reservations values('x','y','REGISTERED')",'REGISTERED_INDEX_MISMATCH'),
 ('revocation_is_registered','revoke',"delete from reservations where rowid=2",'REGISTERED_INDEX_MISMATCH'),
 ('unknown_state','open',"update reservations set disposition='X'",'UNKNOWN_RESERVATION_DISPOSITION'),
 ('open_wrong_request','open',"update reservations set request='bad'",'RESERVATION_INDEX_MISMATCH'),
 ('cancel_wrong_ticket','cancel',"update reservations set ticket='bad'",'CANCEL_INDEX_MISMATCH'),
 ('missing_cancel_index','cancel','delete from reservations','CANCEL_INDEX_MISMATCH')]:
    setattr(Index,'test_'+k,lambda self,*args,x=(setup,sql,error):self.verify(*x))
if __name__=='__main__':unittest.main(verbosity=2)
