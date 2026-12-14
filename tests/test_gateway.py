"""Local regression tests. Use a temporary data directory and no external services."""

import json
import time
from concurrent.futures import ThreadPoolExecutor

import joblib
import jwt
import pytest
import requests
from fastapi.testclient import TestClient

import storage
from ai_detection_engine import model_training
from api_server import server
from security_gateway import auth_manager, jwt_manager, rate_limiter, security_logger
from security_gateway import gateway_server as gateway
from security_gateway.quarantine_manager import is_quarantined
from security_gateway.threat_intelligence import is_blocked
from telemetry import Telemetry

AUTH = {"device_id": "device1", "api_key": "demo-device-key"}
MESSAGE = {**AUTH, "temperature": 25}


@pytest.fixture(autouse=True)
def local(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "ROOT", tmp_path)
    monkeypatch.setattr(storage, "DB", tmp_path / "database/gateway.sqlite3")
    monkeypatch.setattr(auth_manager, "CONFIG_DIR", tmp_path)
    (tmp_path / "device_config.local.yaml").write_text(
        "devices:\n  device1:\n    api_key: demo-device-key\n    fingerprint: {chip_id: board1}\n"
        "  device2:\n    api_key: different-key\n"
    )
    monkeypatch.setattr(gateway, "model_bundle", None)
    monkeypatch.setattr(rate_limiter, "request_counter", {})
    monkeypatch.setattr(gateway, "BACKEND_KEY", "private")
    monkeypatch.setattr(server, "BACKEND_KEY", "private")
    monkeypatch.setattr(security_logger, "send_alert", lambda *args: None)
    monkeypatch.setattr(
        gateway.requests, "post", lambda *a, **k: pytest.fail("Unexpected network call")
    )


@pytest.fixture
def client(monkeypatch):
    backend = TestClient(server.app)

    def forward(url, json, headers, **kwargs):
        assert set(json) <= {"device_id", "temperature", "humidity"}
        assert not kwargs["allow_redirects"]
        return backend.post("/device/data", json=json, headers=headers)

    monkeypatch.setattr(gateway.requests, "post", forward)
    return TestClient(gateway.app)


def test_storage_requires_gateway():
    assert TestClient(server.app).post("/device/data", json=MESSAGE).status_code == 403
    assert not storage.DB.exists()


def test_api_key_stays_at_gateway(client):
    result = client.post(
        "/device/data", json={**MESSAGE, "password": "private", "chip_id": "other"}
    )
    assert result.status_code == 200
    assert storage.readings()[0]["data"] == {"device_id": "device1", "temperature": 25}
    assert b"demo-device-key" not in storage.DB.read_bytes()
    counts, _, addresses, _, _ = storage.dashboard_snapshot(0)
    assert counts == {"FINGERPRINT_MISMATCH": 1}
    assert addresses[0]["blocked"] == 0


def test_token_binding_and_precedence(client):
    token = client.post("/auth/token", json=AUTH).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert (
        client.post(
            "/device/data", json={"device_id": "device1", "humidity": 45}, headers=headers
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/device/data", json={**MESSAGE, "device_id": "device2"}, headers=headers
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/device/data", json=MESSAGE, headers={"Authorization": "Bearer bad"}
        ).status_code
        == 401
    )
    assert len(storage.readings()) == 1


def test_expired_and_missing_expiration():
    payload = {"device_id": "device1", "iat": int(time.time()) - 60}
    for body in (payload, {**payload, "exp": int(time.time()) - 10}):
        token = jwt.encode(body, jwt_manager.SECRET_KEY, algorithm="HS256")
        assert jwt_manager.verify_token(token) is None


@pytest.mark.parametrize(
    "body",
    [
        [],
        None,
        AUTH,
        {**MESSAGE, "device_id": []},
        {**MESSAGE, "humidity": True},
        {**MESSAGE, "gas": "bad"},
    ],
)
def test_invalid_payload(client, body):
    response = client.post("/device/data", json=body)
    assert response.status_code == 422
    assert AUTH["api_key"] not in response.text


def test_nonfinite_input(client):
    response = client.post(
        "/device/data",
        content='{"device_id":"device1","temperature":1e400}',
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 422


def test_first_failed_login_creates_state(client):
    assert client.post("/auth/token", json={**AUTH, "api_key": "wrong"}).status_code == 401
    assert storage.dashboard_snapshot(0)[0] == {"AUTH_FAILURE": 1}


def test_quarantine_and_expiry(client, monkeypatch):
    monkeypatch.setattr(
        "security_gateway.quarantine_manager.time", type("Clock", (), {"time": lambda: 1000})
    )
    assert client.post("/device/data", json={**MESSAGE, "temperature": 100}).status_code == 403
    assert is_quarantined("device1")
    assert client.post("/auth/token", json=AUTH).status_code == 403
    assert client.post("/device/data", json=MESSAGE).status_code == 403
    assert not storage.readings()
    monkeypatch.setattr(
        "security_gateway.quarantine_manager.time", type("Clock", (), {"time": lambda: 1300})
    )
    assert not is_quarantined("device1")
    assert not storage.dashboard_snapshot(1000)[3]
    assert client.post("/device/data", json=MESSAGE).status_code == 200


def test_rate_limit_is_shared(client, monkeypatch):
    monkeypatch.setattr(rate_limiter, "BLOCK_LIMIT", 2)
    client.post("/auth/token", json=AUTH)
    client.post("/device/data", json=MESSAGE)
    assert client.post("/device/data", json=MESSAGE).status_code == 429
    assert client.post("/auth/token", json=AUTH).status_code == 403
    assert is_blocked("testclient")


def test_backend_failure_is_sanitized(client, monkeypatch):
    def fail(*args, **kwargs):
        raise requests.Timeout("private URL")

    monkeypatch.setattr(gateway.requests, "post", fail)
    response = client.post("/device/data", json=MESSAGE)
    assert response.status_code == 502
    assert "private" not in response.text


def test_legacy_import_is_once_and_drops_keys(tmp_path):
    legacy = tmp_path / "logs"
    legacy.mkdir()
    (legacy / "traffic_logs.json").write_text(json.dumps([{"timestamp": "then", "data": MESSAGE}]))
    (legacy / "security_events.json").write_text(
        json.dumps([{"event": "AUTH_FAILURE", "details": AUTH}])
    )
    storage.DB.parent.mkdir()
    (storage.DB.parent / "threat_db.json").write_text(
        '{"suspicious_ips":["ip"],"blocked_ips":["ip"]}'
    )
    (storage.DB.parent / "quarantine_db.json").write_text('{"quarantined_devices":{"device1":100}}')
    assert len(storage.readings()) == len(storage.readings()) == 1
    assert AUTH["api_key"].encode() not in storage.DB.read_bytes()
    counts, _, addresses, devices, _ = storage.dashboard_snapshot(99)
    assert counts == {"AUTH_FAILURE": 1}
    assert addresses == [{"ip": "ip", "blocked": 1}]
    assert devices == [{"device": "device1", "since": 100}]
    assert AUTH["api_key"] in (legacy / "traffic_logs.json").read_text()


def test_partial_import_is_rolled_back(tmp_path):
    storage.DB.parent.mkdir()
    path = storage.DB.parent / "threat_db.json"
    path.write_text("{")
    with pytest.raises(json.JSONDecodeError):
        storage.readings()
    path.write_text('{"blocked_ips":["blocked"]}')
    assert is_blocked("blocked")


def test_concurrent_writes_and_recent_window():
    def save(i):
        storage.save_log(Telemetry(device_id=f"d{i}", temperature=25))

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(save, range(50)))
    assert len({row["data"]["device_id"] for row in storage.readings()}) == 50
    assert storage.readings(limit=3) == storage.readings()[-3:]


def test_locally_trained_model(tmp_path, monkeypatch):
    path = tmp_path / "model.pkl"
    monkeypatch.setattr(model_training, "MODEL_FILE", path)
    for i in range(20):
        storage.save_log(Telemetry(device_id="device1", temperature=24 + i / 10, humidity=45))
    model_training.train_model()
    monkeypatch.setattr(gateway, "model_bundle", joblib.load(path))
    assert not gateway.anomalous({"temperature": 25})
