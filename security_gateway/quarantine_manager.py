import time

from storage import connection

QUARANTINE_TIME = 300


def quarantine_device(device_id):
    with connection() as db:
        db.execute("INSERT OR REPLACE INTO quarantine VALUES (?, ?)", (device_id, time.time()))


def is_quarantined(device_id):
    with connection() as db:
        return (
            db.execute(
                "SELECT 1 FROM quarantine WHERE device = ? AND since > ?",
                (device_id, time.time() - QUARANTINE_TIME),
            ).fetchone()
            is not None
        )


def remove_device(device_id):
    with connection() as db:
        db.execute("DELETE FROM quarantine WHERE device = ?", (device_id,))
