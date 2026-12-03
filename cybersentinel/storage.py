"""SQLite event storage shared by the detector and the response module."""
import json
import sqlite3
from pathlib import Path


def connect(path):
    connection = sqlite3.connect(str(path), timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def initialize(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with connect(path) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY,
                timestamp REAL NOT NULL,
                kind TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                username TEXT,
                details TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS event_lookup
            ON events(source_ip, kind, timestamp);
            CREATE TABLE IF NOT EXISTS blocks (
                source_ip TEXT PRIMARY KEY,
                blocked_until REAL NOT NULL
            );
        """)


def record(db, now, kind, source_ip, username=None, **details):
    # Passwords and request bodies are deliberately excluded from event storage.
    db.execute(
        "INSERT INTO events(timestamp,kind,source_ip,username,details) VALUES (?,?,?,?,?)",
        (now, kind, source_ip, username, json.dumps(details)),
    )


def recent_events(db, limit=100):
    rows = db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))
    result = []
    for row in rows:
        event = dict(row)
        event["details"] = json.loads(event["details"])
        result.append(event)
    return result
