import json

from storage import connection, timestamp

from .alert_manager import send_alert


def log_event(event_type, device_id=None, ip=None, details=None):
    if isinstance(details, dict):
        details = json.dumps(details, allow_nan=False)
    with connection() as db:
        db.execute(
            "INSERT INTO events VALUES (?,?,?,?,?)",
            (timestamp(), event_type, device_id, ip, details),
        )
    send_alert(event_type, device_id, ip, details)
