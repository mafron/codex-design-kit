from core import check,sha,need,decode
import http.client,secrets
def fetch(port,nonce):
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=4)
    try:
        conn.request('GET','/v1/head/'+nonce)
        response=conn.getresponse()
        need(response.status==200,'WITNESS_UNAVAILABLE')
        return decode(response.read(16384))
    except (OSError,http.client.HTTPException) as exc:
        raise ValueError('WITNESS_UNAVAILABLE') from exc
    finally:
        conn.close()

def validate(t,receipt,nonce=None):
    p=receipt['payload']
    check(t['keys']['witness'],'live',p,receipt['signature'],'BAD_WITNESS_SIGNATURE')
    need(p['policy']==sha(t),'WITNESS_POLICY_MISMATCH')
    if nonce is not None:
        need(p['nonce']==nonce,'REPLAYED_WITNESS_RESPONSE')
    need(p['busy'] is False,'WITNESS_PENDING')
    return p['head']

def live(port,t):
    nonce=secrets.token_hex(32)
    receipt=fetch(port,nonce)
    return validate(t,receipt,nonce),receipt

