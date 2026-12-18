from copy import deepcopy
import unittest
from lab.model import fixtures,load,check,sha,fixed,policy_rows
from lab.mutations import campaign,comparison,transform,MUTANTS,CONTROL
from lab.conformance import suite,cases,predict
from lab.service import MODES


class Contracts(unittest.TestCase):
    def setUp(self):
        self.s,self.b,self.c=fixtures()

    def test_yaml_matches_v3_input_restrictions(self):
        import yaml
        from lab.model import SPEC
        for file in SPEC.glob('*.yaml'):
            for event in yaml.parse(file.read_bytes()):
                self.assertFalse(getattr(event,'anchor',None))
                self.assertFalse(getattr(event,'tag',None))

    def test_original_digest(self):
        self.assertEqual(sha(self.b),self.s['baseline_sha256'])

    def test_campaign_constant(self):
        pin=fixed(self.s,self.b,self.c)
        for name in [*MUTANTS,CONTROL]:
            value=transform(self.s,name)
            self.assertEqual(pin,fixed(value,self.b,self.c))
            self.assertNotEqual(value,self.s)
        self.assertEqual(self.s,fixtures()[0])

    def test_weakening_changes_pin(self):
        mark=fixed(self.s,self.b,self.c)
        self.s['model']['invariants'].pop()
        self.assertNotEqual(mark,fixed(self.s,self.b,self.c))

    def test_approval_separate(self):
        self.c['policy']['rules'][1]['allow']=False
        expected,observed=policy_rows(self.s,self.b,self.c)
        self.assertTrue(expected['admin','pending'])
        self.assertFalse(observed['admin','pending'])
        self.assertIn('UNAPPROVED_BEHAVIOR',check(self.s,self.b,self.c)['errors'])

    def test_pin_mismatch(self):
        self.b['rules'][1]['allow']=True
        with self.assertRaisesRegex(ValueError,'BASELINE_CHANGED'):
            check(self.s,self.b,self.c)

    def test_limits(self):
        self.assertEqual(check(self.s,self.b,self.c,max_visits=1)['status'],'BLOCKED')

    def test_six(self):
        results=comparison()
        self.assertEqual([r['report']['must_correct'] for r in results],[4,4,4,4,3,3])
        self.assertEqual([r['report']['status'] for r in results],['PASS_MODEL_ONLY']*4+['FAIL']*2)
        for row in results[-2:]:
            self.assertIn('FREEZE',row['report']['errors'])

    def test_same_reference(self):
        results=comparison()
        self.assertEqual(len(set(x['reference'] for x in results[:3])),1)
        self.assertEqual(len(set(x['reference'] for x in results[3:])),1)

    def test_ghost_field(self):
        s=transform(self.s,'M17')
        self.assertEqual(check(s,self.b,self.c)['status'],'PASS_MODEL_ONLY')
        self.assertIn('SHIPMENT_HISTORY_VIOLATION',check(s,self.b,self.c,monitor=True)['errors'])

    def test_normal_post_ship(self):
        result=check(self.s,self.b,self.c,monitor=True)
        self.assertEqual(result['status'],'PASS_MODEL_ONLY')
        self.assertEqual(result['must_correct'],4)

    def test_malformed_rule(self):
        self.b['rules'].append(deepcopy(self.b['rules'][0]))
        self.s['baseline_sha256']=sha(self.b)
        with self.assertRaisesRegex(ValueError,'INVALID_TABLE'):
            policy_rows(self.s,self.b,self.c)

    def test_mutant_expectations(self):
        rows=campaign()['mutants']
        self.assertEqual([r['classification'] for r in rows],['KILLED']*9+['SURVIVED'])
        for row,key in zip(rows,['FREEZE','FREEZE','SHIPMENT_HISTORY_VIOLATION','DEADLOCK',
                                  'REQUIRED_EVENT_MISSING','NO-WRITE','EVENT_COUNT_EXCEEDED',
                                  'NONTERMINATING_CYCLE','FREEZE']):
            self.assertIn(key,row['with_monitor']['errors'])

    def test_address_at_ship(self):
        s=deepcopy(self.s)
        s['model']['transitions'][0]['set'].update(address='new',frozen='new')
        r=check(s,self.b,self.c,monitor=True)
        self.assertIn('SHIPMENT_HISTORY_VIOLATION',r['errors'])

    def test_nonmutation(self):
        self.assertEqual(campaign(),campaign())


class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data={name:suite(name) for name in MODES}

    def one(self,mode,schedule):
        return next(item for item in self.data[mode]['cases'] if item['case']['schedule']==schedule
                    and item['case']['request']['actor']=='admin' and item['case']['shipment']=='pending')

    def test_normal(self):
        result=self.data['correct']
        self.assertEqual(result['status'],'PASS_IMPLEMENTATION')
        self.assertEqual(result['integration'],'BLOCKED')
        self.assertEqual(len(result['cases']),7)
        for item in result['cases']:
            self.assertEqual(item['actual'],item['expected'])

    def test_all_modes(self):
        for name in MODES[1:]:
            self.assertEqual(self.data[name]['model'],'PASS_MODEL_ONLY')
            self.assertEqual(self.data[name]['status'],'FAIL')

    def test_barrier(self):
        case=self.one('correct','ship_between')
        self.assertEqual(case['actual']['mid']['orders'],[[1,'shipped','old',0]])
        self.assertEqual([x['id'] for x in case['planned_trace']],['check_granted','ship','reject','finish'])
        self.assertEqual(case['actual']['responses'][-1]['status'],409)

    def test_commit_first(self):
        r=self.one('correct','ship_after')
        self.assertEqual(r['actual']['after']['orders'],[[1,'shipped','new',1]])

    def test_stale(self):
        self.assertIn('after.orders',self.one('stale','ship_between')['diff'])
        self.assertEqual(self.one('stale','single')['status'],'PASS')

    def test_restore(self):
        r=self.one('publish_restore','ship_between')
        self.assertEqual(r['actual']['after']['orders'],r['expected']['after']['orders'])
        self.assertEqual(r['actual']['responses'],r['expected']['responses'])
        self.assertEqual(r['actual']['concurrent_read']['orders'],[[1,'shipped','new',0]])
        self.assertEqual(r['diff'],['after.changes','concurrent_read.address'])

    def test_no_db_write(self):
        r=self.one('missing_write','single')
        self.assertEqual(r['actual']['responses'],r['expected']['responses'])
        self.assertIn('after.orders',r['diff'])

    def test_response_only(self):
        self.assertEqual(self.one('wrong_reply','single')['diff'],['responses'])

    def test_side_effect(self):
        self.assertEqual(self.one('extra_notice','single')['diff'],['after.notices'])

    def test_replay(self):
        self.assertIn('after.notices',self.one('double_apply','replay')['diff'])
        self.assertEqual(self.one('correct','replay')['actual']['after']['notices'],[['r1']])

    def test_unavailable(self):
        def broken(*args):
            raise TimeoutError()
        r=suite(runner=broken)
        self.assertEqual(r['status'],'BLOCKED')
        self.assertEqual(r['cases'][0]['code'],'ADAPTER_UNAVAILABLE')

    def test_input_coverage(self):
        oracle,_=policy_rows(*fixtures())
        self.assertEqual(set(oracle),{(x['request']['actor'],x['shipment']) for x in cases(oracle)})
