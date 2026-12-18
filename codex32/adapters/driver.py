"""HTTP client, independent SQLite observer and deterministic interleaving driver."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from applications.order import serving
from applications.setup import reset
from conformance.comparison import strict_json,sha
from conformance.identity import seal,subject
from .observer import Monitor,observe


def request(server,operation,body):
    data=json.dumps(body).encode()
    with closing(http.client.HTTPConnection(*server.server_address,timeout=9)) as conn:
        conn.request('POST',operation,data,{'Content-Type':'application/json'})
        reply=conn.getresponse()
        raw=reply.read()
        try:
            payload=strict_json(raw)
        except (ValueError,UnicodeError):
            return dict(status=reply.status,body=None,parse_error='INVALID_JSON')
        return dict(status=reply.status,body=payload)


def execute(case,mode,plan,reader=observe):
    schedule=case['schedule']
    identity=dict(case['_identity'])
    identity.update(case_id=case['id'],schedule=schedule,subject_sha256=subject(mode),
                    binding_sha256=sha(plan),request_sha256=sha(case['request']),
                    initial_sha256=sha({'shipment':case['shipment']}))
    racing=schedule=='ship_between'
    with TemporaryDirectory(prefix='order-') as folder:
        path=Path(folder)/'test.sqlite'
        reset(path,case['shipment'])
        watcher=Monitor(path,plan,reader)
        before=observe(path,plan)
        with serving(path,mode,racing,watcher.connect) as server:
            def update():
                return request(server,plan['paths']['address'],case['request'])
            def ship():
                return request(server,plan['paths']['ship'],{})
            middle=None
            if racing:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future=pool.submit(update)
                    try:
                        if not server.checked.wait(4):
                            raise TimeoutError('address precheck barrier')
                        shipment=ship()
                        middle=observe(path,plan)
                    finally:
                        server.resume.set()
                    replies=[shipment,future.result(timeout=10)]
            elif schedule=='ship_after':
                replies=[update()]
                middle=observe(path,plan)
                replies.append(ship())
            elif schedule=='replay':
                replies=[update()]
                middle=observe(path,plan)
                replies.append(update())
            elif schedule=='single':
                replies=[update()]
            else:
                raise ValueError('unknown schedule')
        observation=watcher.evidence()
        seal(observation,identity)
        return dict(before=before,mid=middle,after=observe(path,plan),
                    responses=replies,observation=observation)
