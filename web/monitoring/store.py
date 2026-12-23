"""One local SQLite volume. The collector can record a PostgreSQL outage."""
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

DAY = 86400
SEVERITY = {"disabled": 0, "healthy": 1, "unknown": 2, "warning": 3, "critical": 4}


def number(name, default, low=1, high=365):
    try:
        return min(high, max(low, int(os.getenv("HEALTH_" + name, default))))
    except ValueError:
        return default


@contextmanager
def database(create=False):
    path = Path(os.getenv("HEALTH_DIR", "/app/health")) / "health.sqlite3"
    if not create and not path.is_file():
        raise FileNotFoundError
    with_connection = sqlite3.connect(path, timeout=3)
    with_connection.row_factory = sqlite3.Row
    try:
        with with_connection as db:
            if create:
                db.executescript("""
                    CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY, ts INTEGER, data TEXT);
                    CREATE TABLE IF NOT EXISTS web_sample (id INTEGER PRIMARY KEY, ts INTEGER, data TEXT);
                    CREATE TABLE IF NOT EXISTS history (ts INTEGER PRIMARY KEY, data TEXT);
                    CREATE TABLE IF NOT EXISTS rollup (ts INTEGER PRIMARY KEY, data TEXT);
                    CREATE TABLE IF NOT EXISTS incidents (
                      id INTEGER PRIMARY KEY, code TEXT, name TEXT, level TEXT, detail TEXT,
                      action TEXT, started INTEGER, last_alert INTEGER, recovered INTEGER,
                      good INTEGER DEFAULT 0, ack TEXT, ack_time INTEGER, mute_until INTEGER DEFAULT 0);
                    CREATE UNIQUE INDEX IF NOT EXISTS one_active ON incidents(code)
                      WHERE recovered IS NULL;
                    CREATE TABLE IF NOT EXISTS audit (
                      incident INTEGER, ts INTEGER, actor TEXT, event TEXT);
                    CREATE TABLE IF NOT EXISTS evidence (name TEXT PRIMARY KEY, ts INTEGER);
                """)
            yield db
    finally:
        with_connection.close()


def previous(db):
    row = db.execute("SELECT ts,data FROM state WHERE id=1").fetchone()
    return (row["ts"], json.loads(row["data"])) if row else (0, {})


def check(name, level, detail, action, **extras):
    return dict(name=name, level=level, detail=detail, action=action, **extras)


def incident(db, ts, key, item):
    """Advance exactly once per independent observation, including recovery."""
    row = db.execute("SELECT * FROM incidents WHERE code=? AND recovered IS NULL", (key,)).fetchone()
    level = item["level"]
    event = None
    if row and level in ("healthy", "disabled"):
        if row["good"] >= 2 or level == "disabled":
            db.execute("UPDATE incidents SET recovered=? WHERE id=?", (ts, row["id"]))
            event = "Recovered" if level == "healthy" else "Disabled"
        else:
            db.execute("UPDATE incidents SET good=good+1 WHERE id=?", (row["id"],))
    elif level in ("warning", "critical"):
        if not row:
            db.execute("""INSERT INTO incidents(code,name,level,detail,action,started,last_alert)
                          VALUES(?,?,?,?,?,?,?)""",
                       (key, item["name"], level, item["detail"], item["action"], ts, ts))
            event = "Opened"
        else:
            if row["level"] != "critical" and level == "critical":
                event = "Escalated"
            elif level == "critical" and ts-row["last_alert"] >= 21600 and ts >= row["mute_until"]:
                event = "Reminder"
            db.execute("""UPDATE incidents SET good=0,level=?,detail=?,action=?,last_alert=?
                          WHERE id=?""", (level, item["detail"], item["action"],
                                          ts if event else row["last_alert"], row["id"]))
    elif row:
        db.execute("UPDATE incidents SET good=0 WHERE id=?", (row["id"],))
    if event:
        ident = row["id"] if row else db.execute("SELECT last_insert_rowid()").fetchone()[0]
        db.execute("INSERT INTO audit VALUES(?,?,?,?)", (ident, ts, "Monitor", event))
        if not row or ts >= row["mute_until"]:
            return f"{event} · {item['name']} · {level} — {item['detail']}"


def update_incident(db, ts, ident, actor, action):
    changes = {
        "ack": ("ack=?,ack_time=?", (actor, ts), "Acknowledged"),
        "mute": ("mute_until=?", (ts+3600,), "Muted for one hour"),
        "resume": ("mute_until=?", (0,), "Notifications resumed"),
    }
    if action not in changes:
        return False
    clause, values, label = changes[action]
    changed = db.execute("UPDATE incidents SET "+clause+" WHERE id=? AND recovered IS NULL",
                         (*values, ident)).rowcount
    if changed:
        db.execute("INSERT INTO audit VALUES(?,?,?,?)", (ident, ts, actor, label))
    return bool(changed)


def rollup(db, ts):
    """Compact completed 15-minute windows. Preserve extrema and missing metrics."""
    first = ts-ts%900-900
    rows = db.execute("SELECT data FROM history WHERE ts>=? AND ts<?", (first, first+900))
    data = {}
    for row in rows:
        for key, value in json.loads(row[0]).items():
            data.setdefault(key, []).append(value)
    if data:
        summary = {k: [min(v), max(v), round(sum(v)/len(v), 4), len(v)] for k, v in data.items()}
        db.execute("INSERT OR REPLACE INTO rollup VALUES(?,?)", (first, json.dumps(summary)))
    db.execute("DELETE FROM history WHERE ts<?", (ts-number("RAW_HOURS", 24, 1, 168)*3600,))
    db.execute("DELETE FROM rollup WHERE ts<?", (ts-number("SUMMARY_DAYS", 30, 7)*DAY,))
    db.execute("DELETE FROM incidents WHERE recovered<?", (ts-number("INCIDENT_DAYS", 90)*DAY,))
    db.execute("DELETE FROM audit WHERE incident NOT IN (SELECT id FROM incidents)")


def save(db, ts, state, metrics, observations):
    events = []
    for key, item in observations.items():
        event = incident(db, ts, key, item)
        if event:
            events.append(event)
    db.execute("INSERT OR REPLACE INTO history VALUES(?,?)", (ts, json.dumps(metrics)))
    last, _ = previous(db)
    if ts//900 != last//900:
        rollup(db, ts)
    db.execute("INSERT OR REPLACE INTO state VALUES(1,?,?)", (ts, json.dumps(state)))
    return events


def evidence(db, key, ts):
    if key not in ("backup", "restore"):
        raise ValueError
    db.execute("INSERT OR REPLACE INTO evidence VALUES(?,?)", (key, ts))
