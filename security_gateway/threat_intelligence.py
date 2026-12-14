from storage import connection


def block_ip(ip):
    with connection() as db:
        db.execute("INSERT OR REPLACE INTO addresses VALUES (?, 1)", (ip,))


def mark_suspicious(ip):
    with connection() as db:
        db.execute("INSERT OR IGNORE INTO addresses VALUES (?, 0)", (ip,))


def is_blocked(ip):
    with connection() as db:
        return (
            db.execute("SELECT 1 FROM addresses WHERE ip = ? AND blocked = 1", (ip,)).fetchone()
            is not None
        )


def is_suspicious(ip):
    with connection() as db:
        return db.execute("SELECT 1 FROM addresses WHERE ip = ?", (ip,)).fetchone() is not None
