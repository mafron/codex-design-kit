import sqlite3
from contextlib import closing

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


