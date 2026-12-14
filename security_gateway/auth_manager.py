from functools import lru_cache
from pathlib import Path
from secrets import compare_digest

import yaml

CONFIG_DIR = Path(__file__).resolve().parents[1] / "configs"


@lru_cache(maxsize=1)
def _load(path, modified):
    with path.open(encoding="utf-8") as file:
        return (yaml.safe_load(file) or {}).get("devices", {})


def load_device_config():
    path = CONFIG_DIR / "device_config.local.yaml"
    if not path.exists():
        path = CONFIG_DIR / "device_config.yaml"
    return _load(path, path.stat().st_mtime_ns)


def authenticate_device(device_id, api_key):
    key = load_device_config().get(device_id, {}).get("api_key")
    return bool(key and api_key and compare_digest(str(key).encode(), api_key.encode()))


def verify_fingerprint(device_id, chip_id=None, firmware_version=None):
    """Optional fingerprint mismatches are logged without copying untrusted metadata."""
    expected = load_device_config().get(device_id, {}).get("fingerprint", {})
    for field, value in (("chip_id", chip_id), ("firmware_version", firmware_version)):
        if value is not None and expected.get(field) and value != expected[field]:
            return False, f"{field} mismatch"
    return True, None
