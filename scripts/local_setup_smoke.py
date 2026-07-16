"""Start the local API exactly as documented and exercise public and authenticated routes."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
BASE_URL = "http://127.0.0.1:5000"


def ensure_documented_port_is_available() -> None:
    """Prevent an existing service from producing a false-positive smoke result."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", 5000))
        except OSError as error:
            raise RuntimeError("documented API port 5000 is already in use") from error


def request_json(method: str, path: str, payload: Any = None, token: str = "") -> dict[str, Any]:
    body = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(f"{BASE_URL}{path}", data=body, headers=headers, method=method)
    with urlopen(request, timeout=5) as response:  # nosec B310
        return json.loads(response.read().decode())


def wait_until_ready(process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"API exited during startup with code {process.returncode}")
        try:
            health = request_json("GET", "/health")
            if health.get("status") == "healthy":
                return
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError):
            time.sleep(0.25)
    raise RuntimeError("API did not become healthy within 30 seconds")


def run() -> None:
    ensure_documented_port_is_available()
    with tempfile.TemporaryDirectory(prefix="odp-local-smoke-") as temp_dir:
        database = Path(temp_dir) / "open_deception.db"
        environment = os.environ.copy()
        environment.update(
            {
                "API_ENVIRONMENT": "development",
                "API_DEBUG": "false",
                "ADMIN_PASSWORD": "admin123",
                "DATABASE_URL": f"sqlite:///{database.as_posix()}",
                "JWT_SECRET_KEY": "local-setup-smoke-secret-that-is-long-enough",
                "VIEWER_PASSWORD": "viewer123",
            }
        )
        process = subprocess.Popen(  # noqa: S603
            [
                sys.executable,
                "-m",
                "uvicorn",
                "api.app:app",
                "--host",
                "127.0.0.1",
                "--port",
                "5000",
            ],
            cwd=ROOT,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            wait_until_ready(process)
            login = request_json("POST", "/auth/token", {"username": "admin", "password": "admin123"})
            token = str(login.get("access_token", ""))
            if not token:
                raise RuntimeError("documented API token request did not return an access token")
            assets = request_json("GET", "/assets", token=token)
            if not assets.get("success"):
                raise RuntimeError(f"authenticated asset listing failed: {assets}")
        finally:
            process.terminate()
            try:
                output, _ = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                output, _ = process.communicate(timeout=5)
            if process.returncode not in (0, 1):
                print(output, file=sys.stderr)


def main() -> int:
    try:
        run()
    except (RuntimeError, OSError, HTTPError, URLError, json.JSONDecodeError) as error:
        print(f"Local setup smoke failed: {error}", file=sys.stderr)
        return 1
    print("Local setup smoke verified health, login, and authenticated asset listing")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
