"""SQLite alert storage."""
import sqlite3

COLS = ["rule_id", "title", "level", "mitre", "entity", "ts", "events"]


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute(f"CREATE TABLE IF NOT EXISTS alerts ({','.join(COLS)}, UNIQUE(rule_id, entity, ts))")
    return db


def save(db, alerts):
    with db:
        db.executemany(f"INSERT OR IGNORE INTO alerts VALUES ({','.join('?' * len(COLS))})",
                       [[a[c] for c in COLS] for a in alerts])


def all_alerts(db):
    return [dict(r) for r in db.execute("SELECT * FROM alerts ORDER BY ts DESC")]
