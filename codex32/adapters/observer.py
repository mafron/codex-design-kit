"""Test-only instrumentation. Monitor only the declared connection factory and routes."""
import sqlite3
import threading
from contextlib import closing
from .coverage import SUPPORTED, OUTSIDE, SCOPE, OBSERVED, GAPS, digest


def select(view):
    def fields(keys):
        return ','.join('"'+k+'"' for k in keys)
    return f'SELECT {fields(view["columns"])} FROM "{view["table"]}" ORDER BY {fields(view["order"])}'


def observe(path,binding):
    with closing(sqlite3.connect(path)) as db:
        db.execute('PRAGMA query_only=1')
        db.execute('BEGIN')
        return {name:[list(r) for r in db.execute(select(v))] for name,v in binding['views'].items()}


class Monitor:
    def __init__(self,path,binding,read=observe):
        self.path,self.binding,self.read=path,binding,read
        self.log=[]
        self.ledger=[]
        self.errors=[]
        self.unsupported=[]
        self.lock=threading.RLock()

    def gap(self,kind):
        with self.lock:
            if kind not in self.unsupported:
                self.unsupported.append(kind)

    def record(self,kind,route):
        # Allocate the occurrence BEFORE attempting the independent read.
        with self.lock:
            seq=len(self.ledger)+1
            key=dict(seq=seq,boundary=kind,route=route)
            entry={**key,'snapshot_sha256':None}
            self.ledger.append(entry)
            try:
                data=self.read(self.path,self.binding)
                if not isinstance(data,dict) or data.keys()!=self.binding['views'].keys():
                    raise ValueError('invalid database read')
                entry['snapshot_sha256']=digest(data)
                self.log.append(dict(**key,db=data))
            except Exception as exc:
                self.errors.append(dict(**key,error=type(exc).__name__))

    def evidence(self):
        from copy import deepcopy
        with self.lock:
            ok=not self.errors and not self.unsupported and len(self.log)==len(self.ledger)
            return deepcopy(dict(scope=SCOPE,independent=True,complete=ok,required_coverage_met=ok,
                coverage='COMPLETE_WITHIN_SCOPE' if ok else 'PARTIAL',
                observed=OBSERVED,unobserved=GAPS,supported_boundaries=SUPPORTED,
                unsupported_boundaries=OUTSIDE,unsupported_seen=self.unsupported,
                boundary_count=len(self.ledger),ledger=self.ledger,ledger_sha256=digest(self.ledger),
                errors=self.errors,read_errors=self.errors,boundaries=self.log))

    def connect(self):
        monitor=self

        class Cursor(sqlite3.Cursor):
            def execute(self,*args,**kwargs):
                return self.connection._run('SQL',super().execute,*args,**kwargs)

            def executemany(self,*args,**kwargs):
                return self.connection._run('SQL',super().executemany,*args,**kwargs)

            def executescript(self,*args,**kwargs):
                monitor.gap('EXECUTESCRIPT')
                return super().executescript(*args,**kwargs)

        class Connection(sqlite3.Connection):
            def __init__(self,*args,**kw):
                super().__init__(*args,**kw)
                self._pending=None
                self.set_authorizer(self._authorize)

            def _authorize(self,action,a,b,db,trigger):
                # SQLite reports parsed transaction operations (including END).
                # Preparation alone does not prove success. _run checks completion.
                if action==sqlite3.SQLITE_SAVEPOINT:
                    monitor.gap('SAVEPOINT')
                if action==sqlite3.SQLITE_TRANSACTION and a in ('COMMIT','ROLLBACK'):
                    if self._pending is None:
                        monitor.gap('UNWRAPPED_TRANSACTION')
                    else:
                        self._pending.append(a)
                return sqlite3.SQLITE_OK

            def _run(self,route,func,*args,**kw):
                if self._pending is not None:
                    monitor.gap('NESTED_DRIVER_CALL')
                    return func(*args,**kw)
                active=self.in_transaction
                changes=self.total_changes
                self._pending=[]
                try:
                    result=func(*args,**kw)
                except BaseException:
                    if active and not self.in_transaction:
                        monitor.gap('FAILED_TRANSACTION_EXIT')
                    raise
                else:
                    if active and not self.in_transaction:
                        if len(self._pending)!=1:
                            monitor.gap('AMBIGUOUS_BOUNDARY')
                        else:
                            monitor.record(self._pending[0],route)
                    elif self._pending:
                        monitor.gap('UNCONFIRMED_BOUNDARY')
                    elif not active and not self.in_transaction and self.total_changes!=changes:
                        monitor.gap('AUTOCOMMIT_WRITE')
                    return result
                finally:
                    self._pending=None

            def cursor(self,factory=Cursor):
                if factory is not Cursor:
                    monitor.gap('CUSTOM_CURSOR')
                return super().cursor(factory)

            def execute(self,*args,**kw):
                return self.cursor().execute(*args,**kw)

            def executemany(self,*args,**kw):
                return self.cursor().executemany(*args,**kw)

            def executescript(self,*args,**kw):
                return self.cursor().executescript(*args,**kw)

            def commit(self):
                return self._run('EXPLICIT',super().commit)

            def rollback(self):
                return self._run('EXPLICIT',super().rollback)

            def __exit__(self,*args):
                return self._run('CONTEXT_MANAGER',super().__exit__,*args)

            def close(self):
                try:
                    if self.in_transaction:
                        monitor.gap('IMPLICIT_CLOSE')
                except sqlite3.ProgrammingError:
                    pass
                return super().close()

        # The authorizer operates at prepare time. Avoid reusing prepared statements.
        return sqlite3.connect(self.path,timeout=4,factory=Connection,cached_statements=0)
