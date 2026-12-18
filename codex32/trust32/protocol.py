"""Public verification rules. head.json must be supplied by an independent trusted store."""
import base64
import hashlib
import re
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from audit import read, require
from conformance.comparison import ROOT, sha, same
from conformance.publication import file_sha

ZERO = '0' * 64
PREFIX = b'CodexDesignKit/3.2/entry-sha256\x00'


def message(payload):
    return PREFIX + bytes.fromhex(sha(payload))


def artifacts():
    def tree(*patterns):
        return sha({p.relative_to(ROOT).as_posix(): file_sha(p)
                    for pat in patterns for p in ROOT.glob(pat) if p.is_file()})
    return dict(subject_sha256=tree('applications/*.py'),
                policy_sha256=tree('spec/*', 'contracts/*.json'),
                verifier_sha256=tree('run.py','audit.py','rc2_checks.py','audit32.py',
                                     'issuer.py','trust32/*.py','engine31/*.py','mutation/*.py',
                                     'conformance/*.py','adapters/*.py','reference/preview/**/*.py',
                                     'reference/preview/results/*.json'))


def separate(*folders):
    paths = [p.resolve() for p in folders]
    for i, a in enumerate(paths):
        for b in paths[:i]:
            require(not a.is_relative_to(b) and not b.is_relative_to(a), 'OVERLAPPING_DOMAINS')


def event_path(root, seq):
    return root / 'attestations' / f'{seq:010d}.json'


def load_log(root, anchor):
    separate(root, anchor)
    require((anchor/'head.json').is_file(), 'ANCHOR_MISSING')
    head = read(anchor/'head.json')
    require(head['pending'] is False, 'ISSUANCE_INCOMPLETE')
    count = head['sequence']
    require(type(count) is int and count >= 0, 'INVALID_HEAD')
    pub = bytes.fromhex(head['public_key'])
    key = Ed25519PublicKey.from_public_bytes(pub)
    key_id = hashlib.sha256(pub).hexdigest()
    folder = root/'attestations'
    require(folder.is_dir() and not folder.is_symlink(), 'LOG_MISSING')
    require(len(list(folder.iterdir())) == count, 'LOG_LENGTH_MISMATCH')
    prev, runs, revoked = ZERO, {}, set()
    for seq in range(1, count+1):
        path = event_path(root,seq)
        require(path.is_file() and not path.is_symlink(), 'SEQUENCE_GAP')
        record = read(path)
        require(set(record) == {'payload','signature'}, 'INVALID_ENVELOPE')
        p = record['payload']
        try:
            sig = base64.b64decode(record['signature'], validate=True)
            key.verify(sig, message(p))
        except (InvalidSignature, TypeError, ValueError) as exc:
            raise ValueError('INVALID_SIGNATURE') from exc
        require(p['key_id'] == key_id and p['chain_id'] == head['chain_id']
                and p['evidence_version'] == '3.2', 'TRUST_DOMAIN_MISMATCH')
        require(same(p['sequence'],seq), 'SEQUENCE_GAP')
        require(p['previous_manifest_sha256'] == prev, 'BROKEN_CHAIN')
        rid = p['run_id']
        require(re.fullmatch('RUN-[0-9a-f]{32}',rid), 'BAD_RUN_ID')
        if p['kind'] == 'RUN':
            require(rid not in runs, 'RUN_REUSED')
            require(p['pointer']['run_id'] == rid and p['pointer']['final'] is True
                    and p['pointer']['status'] in ('PASS','FAIL','BLOCKED'), 'BAD_RECEIPT')
            runs[rid] = p
        else:
            require(p['kind']=='REVOKE' and rid in runs and rid not in revoked, 'BAD_REVOCATION')
            revoked.add(rid)
        prev = sha(record)
    require(head['digest'] == prev, 'HEAD_MISMATCH')
    return head, runs, revoked


def targets(runs):
    ordered = list(runs.values())
    current = ordered[-1] if ordered else None
    success = next((r for r in reversed(ordered) if r['pointer']['status']=='PASS'), None)
    return current, success


def check_indexes(root, runs):
    # The two references are one publication. Never silently fall back to an older PASS.
    for name, entry, code in zip(('latest.json','latest-success.json'),targets(runs),
                                 ('STALE_LATEST_POINTER','STALE_SUCCESS_POINTER'),strict=True):
        p = root/name
        require(not p.is_symlink(), 'BAD_REFERENCE')
        if entry:
            require(p.is_file() and same(read(p),entry['pointer']),code)
        else:
            require(not p.exists(),code)
    folder = root/'runs'
    require(folder.is_dir() and not folder.is_symlink() and
            {p.name for p in folder.iterdir()} == set(runs), 'UNREGISTERED_OR_MISSING_RUN')
