import os

import joblib
import pandas as pd
import requests
from fastapi import Request
from fastapi.responses import JSONResponse

from ai_detection_engine.digital_twin import digital_twin_check
from storage import ROOT
from telemetry import Submission, TokenRequest, create_app

from .auth_manager import authenticate_device, load_device_config, verify_fingerprint
from .jwt_manager import TOKEN_TTL_SECONDS, issue_token, verify_token
from .quarantine_manager import is_quarantined, quarantine_device
from .rate_limiter import is_rate_limited
from .security_logger import log_event
from .threat_intelligence import block_ip, is_blocked, mark_suspicious

app = create_app("IoT security gateway")
BACKEND_KEY = os.getenv("IOT_BACKEND_KEY")
API_SERVER = f"http://127.0.0.1:{int(os.getenv('IOT_API_PORT', '8000'))}/device/data"
MODEL_PATH = ROOT / "database" / "anomaly_model.pkl"
# Only use a locally trained artifact. Never unpickle a model from source control.
model_bundle = joblib.load(MODEL_PATH) if MODEL_PATH.is_file() else None


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": model_bundle is not None}


def denied(reason, code, **extra):
    return JSONResponse({"status": "blocked", "reason": reason, **extra}, status_code=code)


def check_client(ip):
    if is_blocked(ip):
        log_event("IP_BLOCKED_HIT", ip=ip)
        return denied("IP blocked by threat intelligence", 403)
    if is_rate_limited(ip):
        block_ip(ip)
        log_event("RATE_LIMIT_BLOCK", ip=ip)
        return denied("Too many requests - IP blocked", 429)
    return None


def check_device(ip, device_id, authenticated):
    if not authenticated:
        mark_suspicious(ip)
        log_event("AUTH_FAILURE", device_id, ip)
        return denied("Authentication failed", 401)
    if is_quarantined(device_id):
        mark_suspicious(ip)
        log_event("QUARANTINED_DEVICE_HIT", device_id, ip)
        return denied("Device quarantined", 403)
    return None


@app.post("/auth/token")
def get_token(data: TokenRequest, request: Request):
    ip = request.client.host
    refusal = check_client(ip)
    if refusal:
        return refusal
    refusal = check_device(ip, data.device_id, authenticate_device(data.device_id, data.api_key))
    if refusal:
        return refusal
    return {
        "status": "success",
        "token": issue_token(data.device_id),
        "expires_in": TOKEN_TTL_SECONDS,
    }


def anomalous(readings):
    if model_bundle is None:
        return False
    columns = model_bundle["columns"]
    medians = model_bundle["medians"]
    row = [readings.get(name, medians[name]) for name in columns]
    frame = pd.DataFrame([row], columns=columns)
    return model_bundle["model"].predict(frame)[0] == -1


@app.post("/device/data")
def gateway(data: Submission, request: Request):
    # FastAPI runs sync handlers in its thread pool. SQLite, inference and the
    # backend HTTP call must not block the server's async event loop.
    ip = request.client.host
    refusal = check_client(ip)
    if refusal:
        return refusal

    device = data.device_id
    header = request.headers.get("authorization")
    if header is None:
        authenticated = authenticate_device(device, data.api_key)
    else:
        scheme, _, token = header.partition(" ")
        authenticated = (
            scheme.lower() == "bearer"
            and verify_token(token.strip()) == device
            and device in load_device_config()
        )
    refusal = check_device(ip, device, authenticated)
    if refusal:
        return refusal

    matches, reason = verify_fingerprint(device, data.chip_id, data.firmware_version)
    if not matches:
        mark_suspicious(ip)
        log_event("FINGERPRINT_MISMATCH", device, ip, reason)

    readings = data.readings
    valid, violations = digital_twin_check(device, readings)
    if not valid:
        quarantine_device(device)
        log_event("DIGITAL_TWIN_ANOMALY", device, ip, "; ".join(violations))
        return denied("Digital twin anomaly - device quarantined", 403, violations=violations)
    if anomalous(readings):
        quarantine_device(device)
        log_event("AI_ANOMALY", device, ip, readings)
        return denied("AI anomaly detected", 403)

    if not BACKEND_KEY:
        return JSONResponse({"status": "error", "reason": "Backend key missing"}, status_code=503)
    try:
        response = requests.post(
            API_SERVER,
            json={"device_id": device, **readings},
            headers={"X-Gateway-Key": BACKEND_KEY},
            timeout=5,
            allow_redirects=False,
        )
        if response.status_code == 200 and response.json().get("status") == "success":
            return {"status": "success", "message": "Data received"}
    except (requests.RequestException, ValueError, AttributeError):
        pass
    return JSONResponse({"status": "error", "reason": "Storage unavailable"}, status_code=502)
