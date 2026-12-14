"""Local SQLite storage shared by the gateway, backend, dashboard and trainers."""

import json
import os
import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from telemetry import Telemetry

ROOT = Path(os.getenv("IOT_DATA_DIR") or Path(__file__).resolve().parent)
DB = ROOT / "database" / "gateway.sqlite3"
BLOCKING_EVENTS = {
    "DIGITAL_TWIN_ANOMALY",
    "AI_ANOMALY",
    "RATE_LIMIT_BLOCK",
    "AUTH_FAILURE",
    "IP_BLOCKED_HIT",
    "QUARANTINED_DEVICE_HIT",
}


def timestamp():
    return datetime.now(UTC).isoformat(timespec="seconds")


def _legacy(path, default):
    file = ROOT / path
    return json.loads(file.read_text(encoding="utf-8")) if file.exists() else default


def _initialize(db):
    # Serialize the first open across the API, gateway and dashboard. A crash
    # rolls back both the import and schema version, so the next open can retry.
    db.execute("BEGIN IMMEDIATE")
    if db.execute("PRAGMA user_version").fetchone()[0]:
        return
    db.execute("CREATE TABLE traffic (timestamp TEXT, data TEXT NOT NULL)")
    db.execute(
        "CREATE TABLE events (timestamp TEXT, event TEXT, device TEXT, ip TEXT, details TEXT)"
    )
    db.execute("CREATE INDEX event_type ON events(event)")
    db.execute("CREATE TABLE addresses (ip TEXT PRIMARY KEY, blocked INTEGER NOT NULL)")
    db.execute("CREATE TABLE quarantine (device TEXT PRIMARY KEY, since REAL NOT NULL)")

    for row in _legacy("logs/traffic_logs.json", []):
        try:
            item = Telemetry.model_validate(row.get("data"))
        except ValidationError:
            continue
        _insert_reading(db, row.get("timestamp"), item)
    for row in _legacy("logs/security_events.json", []):
        # Historical details were free-form and may contain sensitive values.
        db.execute(
            "INSERT INTO events VALUES (?,?,?,?,NULL)",
            tuple(row.get(k) for k in ("timestamp", "event", "device", "ip")),
        )
    threats = _legacy("database/threat_db.json", {})
    for flag, name in enumerate(("suspicious_ips", "blocked_ips")):
        db.executemany(
            "INSERT OR REPLACE INTO addresses VALUES (?,?)",
            ((ip, flag) for ip in threats.get(name, [])),
        )
    devices = _legacy("database/quarantine_db.json", {}).get("quarantined_devices", {})
    db.executemany("INSERT INTO quarantine VALUES (?,?)", devices.items())
    db.execute("PRAGMA user_version = 1")


@contextmanager
def connection():
    DB.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(DB, timeout=10)) as db, db:
        db.row_factory = sqlite3.Row
        if not db.execute("PRAGMA user_version").fetchone()[0]:
            _initialize(db)
        yield db


def _insert_reading(db, when, item):
    # Explicit projection also protects callers that pass a Submission subclass.
    data = {"device_id": item.device_id, **item.readings}
    db.execute("INSERT INTO traffic VALUES (?,?)", (when, json.dumps(data, allow_nan=False)))


def save_log(item: Telemetry):
    with connection() as db:
        _insert_reading(db, timestamp(), item)


def readings(limit=None):
    with connection() as db:
        query = "SELECT * FROM traffic ORDER BY rowid"
        if limit is None:
            rows = db.execute(query)
        else:
            rows = reversed(db.execute(query + " DESC LIMIT ?", (limit,)).fetchall())
        return [{"timestamp": row["timestamp"], "data": json.loads(row["data"])} for row in rows]


def dashboard_snapshot(cutoff):
    with connection() as db:
        counts = {
            row[0]: row[1]
            for row in db.execute("SELECT event, count(*) FROM events GROUP BY event")
        }
        events = [
            dict(row) for row in db.execute("SELECT * FROM events ORDER BY rowid DESC LIMIT 50")
        ]
        addresses = [
            dict(row) for row in db.execute("SELECT * FROM addresses ORDER BY blocked DESC, ip")
        ]
        quarantine = [
            dict(row)
            for row in db.execute(
                "SELECT * FROM quarantine WHERE since > ? ORDER BY since DESC", (cutoff,)
            )
        ]
        devices = [
            dict(row)
            for row in db.execute(
                "SELECT device, count(*) AS events FROM events WHERE device IS NOT NULL "
                "GROUP BY device ORDER BY events DESC, device LIMIT 10"
            )
        ]
        return counts, events, addresses, quarantine, devices
