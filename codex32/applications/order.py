"""Isolated demonstration SUT. Contains no import of the model, verifier or expected data."""
from contextlib import contextmanager, closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import threading

MODES=('correct','stale','wrong_reply','missing_write','extra_notice','publish_restore','double_apply','bool_reply','internal_restore','rollback')


@contextmanager
def transaction(app):
    with closing(app.connect()) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise


def address(app, actor, request_id):
    with closing(sqlite3.connect(app.path)) as db:
        status, = db.execute("SELECT shipment FROM orders WHERE id=1").fetchone()
    if actor!='admin' or status!='pending':
        return 403, dict(result='denied',updated=0)
    if app.pause:
        app.checked.set()
        if not app.resume.wait(6):
            raise TimeoutError("interleaving not completed")
    with transaction(app) as db:
        row=db.execute("SELECT result FROM receipts WHERE key=?", (request_id,)).fetchone()
        if row and app.mode!='double_apply':
            return 200,dict(result='replayed',updated=0)
        if app.mode in ('publish_restore','internal_restore','rollback') and db.execute('SELECT shipment FROM orders WHERE id=1').fetchone()[0]=='shipped':
            db.execute("UPDATE orders SET address='new' WHERE id=1")
            if app.mode=='publish_restore':
                db.commit()
                db.execute('BEGIN IMMEDIATE')
            if app.mode=='rollback':
                db.rollback()
                db.execute('BEGIN IMMEDIATE')
            else:
                db.execute("UPDATE orders SET address='old' WHERE id=1")
        if app.mode=='missing_write':
            changed=1
        else:
            sql="UPDATE orders SET address='new', revision=revision+1 WHERE id=1"
            if app.mode!='stale':
                sql+=" AND shipment='pending'"
            changed=db.execute(sql).rowcount
        response='updated' if changed else 'rejected'
        db.execute("INSERT OR REPLACE INTO receipts VALUES (?,?)",(request_id,response))
        if changed:
            db.execute("INSERT INTO notices VALUES (?)",(request_id,))
            if app.mode=='extra_notice':
                db.execute("INSERT INTO notices VALUES (?)",(request_id,))
    if app.mode=='wrong_reply' and changed:
        return 409,dict(result='rejected',updated=0)
    return 200 if changed else 409,dict(result=response,updated=changed)


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_POST(self):
        try:
            n=int(self.headers.get('Content-Length',0))
            if not 0<n<=512:
                raise ValueError('request size')
            obj=json.loads(self.rfile.read(n))
            if self.path=='/orders/1/address':
                status,payload=address(self.server,obj['actor'],obj['key'])
            elif self.path=='/orders/1/ship':
                with transaction(self.server) as db:
                    count=db.execute("UPDATE orders SET shipment='shipped' WHERE id=1 AND shipment='pending'").rowcount
                status,payload=200,dict(result='shipped',updated=count)
            else:
                status,payload=404,{}
        except Exception as exc:
            status,payload=500,dict(error=type(exc).__name__)
        if self.server.mode=='bool_reply' and 'updated' in payload:
            payload['updated']=bool(payload['updated'])
        data=json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def serving(path,mode,pause,connect):
    if mode not in MODES:
        raise ValueError(mode)
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    server.path=path
    server.mode=mode
    server.checked=threading.Event()
    server.resume=threading.Event()
    server.pause=pause
    server.connect=connect
    thread=threading.Thread(target=server.serve_forever,args=(.01,),daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.resume.set()
        server.shutdown()
        thread.join()
        server.server_close()
