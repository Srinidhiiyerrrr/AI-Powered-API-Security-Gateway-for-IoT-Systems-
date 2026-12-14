# IoT security gateway

A local FastAPI gateway checks a device's identity and sensor readings before accepting telemetry. The Streamlit dashboard shows readings, blocked requests and active quarantines. Use it on a development machine with synthetic data.

![Dashboard showing seven example temperature readings, one warning and two blocked requests](docs/overview.png)

## Start a local demo

Use Python 3.12 and run commands from the repository root.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python start_all.py
```

On Windows, activate with `.venv\Scripts\activate`. After setup, `start_all.bat` on Windows and `./start_all.sh` on macOS or Linux also use the local environment. Ctrl+C stops all three services. A service failure shuts down its peers and returns a nonzero exit code.

| Service | Local address | Purpose |
| --- | --- | --- |
| Dashboard | [Open dashboard](http://127.0.0.1:8501) | Refresh to see new events and the latest 500 accepted messages |
| Gateway | [API reference](http://127.0.0.1:9000/docs) | Device authentication and sensor validation |
| Backend | [Status](http://127.0.0.1:8000/) | Private writes from the gateway |

### Send one reading

In another terminal, send a reading with the bundled **public demo key**.

```sh
curl -i http://127.0.0.1:9000/device/data \
  -H 'Content-Type: application/json' \
  -d '{"device_id":"device1","api_key":"KEY123","temperature":25,"humidity":45}'
```

Expect HTTP 200 and `"status":"success"`. Open **Telemetry** and press **Refresh**. The dashboard groups each sensor by device. Temperature, humidity, gas, pressure and battery accept finite numbers. Include at least one reading.

### Use an expiring token

Send the device ID and key once to `POST /auth/token`. Supply the returned token in the Authorization header for up to one hour.

```sh
curl http://127.0.0.1:9000/auth/token \
  -H 'Content-Type: application/json' \
  -d '{"device_id":"device1","api_key":"KEY123"}'

curl http://127.0.0.1:9000/device/data \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <token>' \
  -d '{"device_id":"device1","chip_id":"ESP32_001","firmware_version":"1.0.0","temperature":25}'
```

| HTTP status | Meaning |
| --- | --- |
| 401 | Check the device identity, API key or token |
| 403 | Device quarantined, sensor anomaly or address blocked |
| 422 | Invalid request body |
| 429 | More than 20 requests from one address in 10 seconds across the two endpoints. The address remains blocked in this dataset |
| 502 / 503 | Storage unavailable or shared backend key missing |

A fingerprint mismatch raises a warning. Values outside device limits or an anomaly detected by a trained model trigger a five-minute quarantine. The dashboard distinguishes warnings from blocks and counts an address once.

## Configuration and privacy

- The launcher binds services to loopback. The bundled YAML contains shared sample keys. Keep the demo local. For private configuration, copy `configs/device_config.yaml` to the ignored `configs/device_config.local.yaml`, remove unused devices and assign a unique random key to each device. The local file replaces the demo configuration. Keep secrets out of tracked firmware.
- The launcher shares a random backend key between the gateway and storage service. JWT signing keys also rotate at restart unless you supply a private `GATEWAY_JWT_SECRET` of at least 32 random bytes.
- Optional Telegram delivery sends event type, device ID, IP and details outside the machine when both `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` are configured. The dashboard makes no external geolocation requests.
- Set `IOT_API_PORT` to change the backend port. Set `IOT_DATA_DIR` to an absolute path for a separate dataset. The default is the repository root. Use a fresh directory for a new demo.
- This is a single-worker lab application. In-memory throttling, local HTTP and a dashboard without login require an isolated environment. Keep the dashboard and storage service private.

### Existing data

Back up old local files before upgrading. On first use, SQLite imports valid readings from `logs/traffic_logs.json`, event summaries from `logs/security_events.json`, and address and quarantine state from `database/`. The import runs once per new database. Invalid sensor records are skipped. A JSON parse failure rolls back the import so you can repair the source and retry.

New writes go to `database/gateway.sqlite3`. Only the device ID and known sensor values enter traffic storage. Old JSON files are unchanged and may contain credentials. Restrict access to them, review old reports and rotate exposed keys. Keep the database private because security events include IP addresses.

### Optional anomaly detection

The gateway starts with deterministic range checks. Collect representative readings, run `python -m ai_detection_engine.model_training` from the root and restart. The Isolation Forest, feature order and medians are saved in `database/anomaly_model.pkl`. Check [gateway health](http://127.0.0.1:9000/health) for `model_loaded`. Only use models you trained locally. Loading a pickle can execute code.

### Development

For separate service processes, set the same private `IOT_BACKEND_KEY` in the backend and gateway environments. Start each from the root in its own terminal. If using a custom port, update the backend command and set `IOT_API_PORT` for the gateway.

```sh
python -m uvicorn api_server.server:app --port 8000
python -m uvicorn security_gateway.gateway_server:app --port 9000 --no-proxy-headers
python -m streamlit run monitoring_dashboard/dashboard_server.py
```

Run the local tests with temporary storage and mocked service calls.

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

[ESP8266 hardware notes](esp32_devices/README.md) · [Device profiles](configs/device_config.yaml) · [Regression tests](tests/test_gateway.py)
