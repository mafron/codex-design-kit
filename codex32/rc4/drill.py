"""Signed recovery drill for a fresh test site only."""
import os
from core import read,need,entry
def exercise(s,session):
    need(s.h['sequence']==0 and not (s.base/'transactions').exists(),'FRESH_DRILL_SITE_REQUIRED')
    def reconnect():
        x=session(s.base)
        x.resume(s.root['approver'],s.root['pin'])
        return x
    def cut(role,action,resuming=False):
        r,w=os.pipe()
        pid=os.fork()
        if pid==0:
            os.close(r)
            try:
                x=reconnect()
                orig=x.ask
                def ask(name,op,data=None):
                    response=orig(name,op,data)
                    if name==role and op==action:os._exit(79)
                    return response
                x.ask=ask
                if resuming:x.recover()
                else:x.issue()
            except Exception as e:os.write(w,str(e).encode()[:500])
            os._exit(80)
        os.close(w)
        status=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
        msg=os.read(r,500).decode(errors='replace')
        os.close(r)
        need(status==79,msg or 'CUT_NOT_REACHED')
    cut('witness','begin')
    cut('witness','cancel',True)
    aborted=reconnect().recover()
    need(aborted['result']=='ABORTED' and aborted['ticket'] and aborted['cancellations']['count']==1,'CANCEL_DRILL_FAILED')
    cut('issuer','issue')
    done=reconnect().recover()
    again=reconnect().recover()
    need(done['result']=='COMPLETED' and again['result']=='CLEAN','SIGNING_DRILL_FAILED')
    x=reconnect()
    body=read(entry(x.r,1))['payload']
    need(body['run_id']==done['target']==body['execution_environment']['run_id'] and x.h['sequence']==1,'RUN_ID_MISMATCH')
    with x.witness() as port:
        x.audit(port)
        verdict=x.audit(port)
    need(verdict['status']=='PASS' and verdict['cases']==70 and verdict['cancellations']['count']==1
         and verdict['freshness_basis']=='LIVE_WITNESS_AND_CHECKPOINT','DRILL_AUDIT_FAILED')
    return dict(status='PASS',cancelled=aborted,registered=done,repeated=again,audit=verdict)
