import os
import secrets

from fastapi import Header, HTTPException

from storage import save_log
from telemetry import Telemetry, create_app

app = create_app("IoT telemetry storage")
BACKEND_KEY = os.environ.get("IOT_BACKEND_KEY")


@app.get("/")
def home():
    return {"message": "IoT API Security Platform Running"}


@app.post("/device/data")
def receive_device_data(data: Telemetry, x_gateway_key: str = Header(default="")):
    if not BACKEND_KEY or not secrets.compare_digest(x_gateway_key.encode(), BACKEND_KEY.encode()):
        raise HTTPException(status_code=403, detail="Gateway authentication required")
    save_log(data)
    return {"status": "success", "message": "Data received"}
