"""Run all three local services and clean up the others if any service exits."""

import os
import secrets
import signal
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PYTHON = sys.executable
API_PORT = str(int(os.getenv("IOT_API_PORT", "8000")))
SERVICES = {
    "API": [PYTHON, "-m", "uvicorn", "api_server.server:app", "--port", API_PORT],
    "Gateway": [
        PYTHON,
        "-m",
        "uvicorn",
        "security_gateway.gateway_server:app",
        "--port",
        "9000",
        "--no-proxy-headers",
    ],
    "Dashboard": [
        PYTHON,
        "-m",
        "streamlit",
        "run",
        "monitoring_dashboard/dashboard_server.py",
        "--server.address=127.0.0.1",
        "--server.port=8501",
        "--server.headless=true",
        "--browser.gatherUsageStats=false",
    ],
}


def stream(proc, name):
    with proc.stdout:
        for line in proc.stdout:
            print(f"[{name}] {line.rstrip()}", flush=True)


def main():
    stop = threading.Event()
    children = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    key = os.getenv("IOT_BACKEND_KEY") or secrets.token_hex(32)
    print(
        f"Local API on {API_PORT} · Gateway on 9000 · Dashboard at http://127.0.0.1:8501",
        flush=True,
    )
    try:
        for name, command in SERVICES.items():
            if stop.is_set():
                break
            env = os.environ.copy()
            if name != "Gateway":
                for setting in ("GATEWAY_JWT_SECRET", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
                    env.pop(setting, None)
            if name == "Dashboard":
                env.pop("IOT_BACKEND_KEY", None)
            else:
                env["IOT_BACKEND_KEY"] = key
            proc = subprocess.Popen(
                command,
                cwd=ROOT,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
            )
            children[name] = proc
            threading.Thread(target=stream, args=(proc, name), daemon=True).start()
        while not stop.wait(0.25):
            for name, proc in children.items():
                code = proc.poll()
                if code is not None:
                    print(
                        f"{name} stopped unexpectedly (exit {code}). Shutting down.",
                        file=sys.stderr,
                    )
                    return code or 1
        return 0
    finally:
        for proc in children.values():
            if proc.poll() is None:
                proc.terminate()
        for proc in children.values():
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    sys.exit(main())
