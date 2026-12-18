"""HTTP client, independent SQLite observer and deterministic interleaving driver."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from .service import serving


def reset(path,shipment):
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
        CREATE TABLE orders(id INTEGER PRIMARY KEY,shipment TEXT,address TEXT,revision INTEGER);
        CREATE TABLE notices(key TEXT);
        CREATE TABLE receipts(key TEXT PRIMARY KEY,result TEXT);
        CREATE TABLE observations(seq INTEGER PRIMARY KEY,pre_ship TEXT,pre_addr TEXT,
             pre_rev INTEGER,post_ship TEXT,post_addr TEXT,post_rev INTEGER);
        CREATE TRIGGER observe AFTER UPDATE ON orders BEGIN
          INSERT INTO observations VALUES(NULL,OLD.shipment,OLD.address,OLD.revision,
                                           NEW.shipment,NEW.address,NEW.revision);
        END;
        """)
        db.execute("INSERT INTO orders VALUES(1,?,'old',0)",(shipment,))
        db.commit()


def observe(path):
    with closing(sqlite3.connect(path)) as db:
        db.execute('BEGIN')
        return {k:[list(row) for row in db.execute(sql)] for k,sql in {
            'orders':'SELECT id,shipment,address,revision FROM orders ORDER BY id',
            'changes':'SELECT pre_ship,pre_addr,pre_rev,post_ship,post_addr,post_rev FROM observations ORDER BY seq',
            'notices':'SELECT key FROM notices ORDER BY rowid',
            'receipts':'SELECT key,result FROM receipts ORDER BY key'}.items()}


def request(server,operation,body):
    data=json.dumps(body).encode()
    with closing(http.client.HTTPConnection(*server.server_address,timeout=9)) as conn:
        conn.request('POST','/orders/1/'+operation,data,{'Content-Type':'application/json'})
        reply=conn.getresponse()
        payload=json.loads(reply.read())
        return dict(status=reply.status,body=payload)


def execute(case,mode):
    schedule=case['schedule']
    racing=schedule=='ship_between'
    with TemporaryDirectory(prefix='order-') as folder:
        path=Path(folder)/'test.sqlite'
        reset(path,case['shipment'])
        before=observe(path)
        with serving(path,mode,racing) as server:
            def update():
                return request(server,'address',case['request'])
            def ship():
                return request(server,'ship',{})
            middle=None
            visible=None
            if racing:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future=pool.submit(update)
                    try:
                        if not server.checked.wait(4):
                            raise TimeoutError('address precheck barrier')
                        shipment=ship()
                        middle=observe(path)
                    finally:
                        server.resume.set()
                    if mode=='publish_restore':
                        try:
                            if not server.published.wait(4):
                                raise TimeoutError('publication barrier')
                            visible=observe(path)
                        finally:
                            server.observed.set()
                    replies=[shipment,future.result(timeout=10)]
            elif schedule=='ship_after':
                replies=[update()]
                middle=observe(path)
                replies.append(ship())
            elif schedule=='replay':
                replies=[update()]
                middle=observe(path)
                replies.append(update())
            elif schedule=='single':
                replies=[update()]
            else:
                raise ValueError('unknown schedule')
        result=dict(before=before,mid=middle,after=observe(path),responses=replies)
        if visible is not None:
            result['concurrent_read']=visible
        return result
