"""Trust is supplied by an out-of-band approver public key and a separately pinned digest."""
from core import need,read,policy,sign,check,encode,sha,hashlib

def approval(t,key):
    return dict(policy=t,signature=sign(key,'approve-policy',t))

def approved(bundle,root_public,pin):
    t=bundle['policy']
    need(root_public==t['keys']['approver'],'WRONG_APPROVER')
    check(root_public,'approve-policy',t,bundle['signature'],'BAD_POLICY_SIGNATURE')
    need(pin==sha(t),'POLICY_PIN_MISMATCH')
    policy(t)
    return t
