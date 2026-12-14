import os

import requests

# Set these as environment variables before running the gateway:
#   export TELEGRAM_BOT_TOKEN="123456:ABC-DEF..."
#   export TELEGRAM_CHAT_ID="your_chat_id"
# Get a bot token from @BotFather on Telegram, and your chat_id by
# messaging your bot once and checking:
#   https://api.telegram.org/bot<TOKEN>/getUpdates
BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID")

# Only these event types page you -- everything else still gets logged
# in SQLite as before, just without an alert.
ALERTABLE_EVENTS = {
    "DIGITAL_TWIN_ANOMALY",
    "AI_ANOMALY",
    "RATE_LIMIT_BLOCK",
    "FINGERPRINT_MISMATCH",
}

_warned_not_configured = False


def send_alert(event_type, device_id=None, ip=None, details=None):

    global _warned_not_configured

    if event_type not in ALERTABLE_EVENTS:
        return

    if not BOT_TOKEN or not CHAT_ID:
        if not _warned_not_configured:
            print(
                "[alert_manager] TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not set -- "
                "alerts are disabled, events still logged normally."
            )
            _warned_not_configured = True
        return

    message = (
        f"🚨 IoT Security Alert: {event_type}\nDevice: {device_id}\nIP: {ip}\nDetails: {details}"
    )

    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"

    try:
        requests.post(url, json={"chat_id": CHAT_ID, "text": message}, timeout=5)
    except requests.exceptions.RequestException:
        print("[alert_manager] Failed to send Telegram alert")
