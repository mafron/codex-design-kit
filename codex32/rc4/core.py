"""Shared protocol. No kit or application imports in the authority processes."""
import hashlib, json, os, re, sys, tempfile, subprocess
from base64 import b64decode, b64encode
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
ROLES=('verifier','revoker','issuer','witness')
ZERO='0'*64

def need(test,code):
    if not test:
        raise ValueError(code)

def encode(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()

def decode(b):
    def pairs(rows):
        d=dict(rows)
        need(len(d)==len(rows),'DUPLICATE_KEY')
        return d
    def bad(x):
        raise ValueError('INVALID_NUMBER')
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)

def read(p):
    need(p.is_file() and not p.is_symlink(),'FILE_UNAVAILABLE')
    return decode(p.read_bytes())

def write(p,x):
    fd,name=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(encode(x)+b'\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(name,p)
        syncdir(p.parent)
    finally:
        Path(name).unlink(missing_ok=True)

def sha(x):
    return hashlib.sha256(encode(x)).hexdigest()

def fingerprint():
    pats=['assurance/*.json','tools/verify_model.py','rc2/*.py','rc4/*.py','*.py','rc/*.py','trust32/*.py','adapters/*.py','applications/*.py',
          'engine31/*.py','conformance/*.py','mutation/*.py','spec/*','contracts/*.json',
          'reference/preview/**/*.py','reference/preview/results/*.json']
    return sha({p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
                for pattern in pats for p in ROOT.glob(pattern) if p.is_file()})

def policy(t):
    from acl import distinct,NAMES
    distinct(t['uids'])
    keys=t['keys']
    need(set(keys)==set(NAMES) and len(set(keys.values()))==len(NAMES),'ROLE_KEY_COLLISION')
    for k in keys.values():
        need(re.fullmatch('[0-9a-f]{64}',k),'BAD_KEY')
    need(t['version']=='3.2-RC7-Rebuild' and t['code']==fingerprint(),'KIT_CHANGED')

def message(domain,payload):
    pre='CDK32RC7-Rebuild/'+domain
    return pre.encode()+b'\0'+bytes.fromhex(sha(payload))

def sign(key,domain,payload):
    return b64encode(key.sign(message(domain,payload))).decode()

def check(public,domain,payload,sig,code):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
            b64decode(sig,validate=True),message(domain,payload))
    except (InvalidSignature,ValueError,TypeError) as exc:
        raise ValueError(code) from exc

def role(kind):
    need(kind in ('RUN','REVOKE'),'BAD_OPERATION')
    return 'verifier' if kind=='RUN' else 'revoker'

def check_body(t,p):
    body=dict(p)
    sig=body.pop('authorization')
    r=role(body['kind'])
    check(t['keys'][r],r,body,sig,'ROLE_UNAUTHORIZED')
    need(body['chain_id']==t['chain_id'] and body['policy']==sha(t)
         and body['evidence_version']=='3.2-RC7-Rebuild','CHAIN_MISMATCH')
    need(body['key_id']==hashlib.sha256(bytes.fromhex(t['keys']['issuer'])).hexdigest(),'KEY_MISMATCH')
    need(re.fullmatch(r'RUN-[a-f0-9]{32}',body['run_id']),'BAD_RUN_ID')
    from acl import verify_probes
    permit=body['permit']
    ticket=permit['ticket']
    check(t['keys']['witness'],'ticket',ticket,permit['signature'],'INVALID_TICKET')
    need(body['ticket']==sha(ticket) and ticket['target']==body['run_id'] and ticket['kind']==body['kind']
         and ticket['policy']==sha(t) and ticket['head']==head(t,body['sequence']-1,body['previous_manifest_sha256']),
         'TICKET_MISMATCH')
    verify_probes(t,body['probes'],ticket['nonce'])
    if r=='verifier':
        from worker import validate
        validate(t,body)
        ref,obs=body['pointer'],body['replay']
        need(ref['run_id']==obs['run_id']==body['run_id'] and ref['final'] is True
             and ref['status']==obs['status'] and obs['integration']=='BLOCKED'
             and body['artifacts']==t['pinned'] and ref['status'] in ('PASS','BLOCKED','FAIL'),'INVALID_RUN')
        if ref['status']=='PASS':
            need(obs['replay']=='MATCH' and obs['cases']==70,'BAD_REPLAY')
    else:
        need(ticket['reason']==body['reason'] and 0<len(body['reason'].strip())<=300,'REASON_REQUIRED')

def check_event(t,e,seq,prev):
    need(set(e)=={'payload','signature'},'INVALID_ENVELOPE')
    p=e['payload']
    check(t['keys']['issuer'],'issuer',p,e['signature'],'INVALID_SIGNATURE')
    check_body(t,p)
    need(type(p['sequence']) is int and p['sequence']==seq and
         p['previous_manifest_sha256']==prev,'CHAIN_FORK')
    return p

def head(t,seq=0,digest=ZERO):
    return dict(sequence=seq,digest=digest,pending=False,chain_id=t['chain_id'],
                pinned=t['pinned'],public_key=t['keys']['issuer'])

def entry(r,i):
    return r/'attestations'/f'{i:010d}.json'

def call(script,args=(),data=None):
    cmd=[sys.executable,'-I','-B',str(HERE/script),*map(str,args)]
    proc=subprocess.run(cmd,input=encode(data),capture_output=True,cwd=ROOT,timeout=300)
    need(proc.returncode==0,'PROCESS_FAILED')
    reply=decode(proc.stdout)
    if 'error' in reply:
        raise ValueError(reply['error'])
    return reply['value']

def dispatch(main):
    try:
        result=main(sys.argv[1:],decode(sys.stdin.buffer.read()))
        print(encode(dict(value=result)).decode())
    except Exception as exc:
        print(encode(dict(error=str(exc)[:120] or 'PROCESS_ERROR')).decode())

def syncdir(folder):
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
