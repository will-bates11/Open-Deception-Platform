"""Generate real API and honeypot traffic and verify exported metrics."""

import json
import os
import re
import socket
import sys
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from smoke_credentials import admin_password

BASE_URL = os.getenv("ODP_API_URL", "http://localhost:5000").rstrip("/")
HONEYPOT_URL = os.getenv("ODP_HTTP_HONEYPOT_URL", "http://localhost:10009").rstrip("/")
METRIC_LINE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{[^}]*\})?\s+([^\s]+)", re.MULTILINE)


def request(method: str, url: str, payload: Any = None, token: str | None = None, headers: dict | None = None) -> bytes:
    body = json.dumps(payload).encode() if payload is not None else None
    request_headers = {"Content-Type": "application/json", **(headers or {})}
    if token:
        request_headers["Authorization"] = f"Bearer {token}"
    operation = Request(url, data=body, headers=request_headers, method=method)
    try:
        with urlopen(operation, timeout=15) as response:  # nosec B310
            return response.read()
    except HTTPError as error:
        if url.startswith(HONEYPOT_URL):
            return error.read()
        detail = error.read().decode(errors="replace")
        raise RuntimeError(f"{method} {url} returned HTTP {error.code}: {detail}") from error
    except URLError as error:
        raise RuntimeError(f"{method} {url} failed: {error.reason}") from error


def request_json(method: str, path: str, payload: Any = None, token: str | None = None) -> dict[str, Any]:
    return json.loads(request(method, f"{BASE_URL}{path}", payload, token).decode())


def scrape() -> str:
    return request("GET", f"{BASE_URL}/metrics").decode()


def metric_total(metrics: str, name: str) -> float:
    return sum(float(value) for metric, value in METRIC_LINE.findall(metrics) if metric == name)


def wait_for_honeypot() -> None:
    port = int(HONEYPOT_URL.rsplit(":", 1)[1])
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.25)
    raise RuntimeError(f"HTTP honeypot did not start on port {port}")


def run() -> None:
    login = request_json(
        "POST",
        "/auth/token",
        {"username": "admin", "password": admin_password()},
    )
    token = str(login.get("access_token", ""))
    if not token:
        raise RuntimeError("API token response did not contain an access token")

    before = scrape()
    asset_id = ""
    try:
        deployed = request_json(
            "POST",
            "/assets",
            {"type": "http", "config": {"port": 10009}},
            token,
        )
        asset_id = str(deployed.get("data", {}).get("id", ""))
        if not asset_id:
            raise RuntimeError(f"HTTP asset deployment did not return an ID: {deployed}")

        wait_for_honeypot()
        request("GET", f"{HONEYPOT_URL}/probe", headers={"User-Agent": "sqlmap monitoring smoke"})
        deadline = time.monotonic() + 5
        after = scrape()
        while (
            metric_total(after, "honeypot_active_connections") > metric_total(before, "honeypot_active_connections")
            and time.monotonic() < deadline
        ):
            time.sleep(0.25)
            after = scrape()

        increasing = (
            "http_requests_total",
            "honeypot_deployments_total",
            "honeypot_events_total",
            "honeypot_connections_total",
            "honeypot_attack_attempts_total",
        )
        failures = [name for name in increasing if metric_total(after, name) <= metric_total(before, name)]
        required = (
            "honeypot_assets",
            "active_honeypots",
            "honeypot_process_cpu_usage_percent",
            "honeypot_process_memory_usage_bytes",
            "honeypot_memory_limit_bytes",
            "honeypot_disk_usage_bytes",
            "honeypot_disk_total_bytes",
        )
        failures.extend(
            name for name in required if metric_total(after, name) <= 0 and name != "honeypot_process_cpu_usage_percent"
        )
        if metric_total(after, "honeypot_active_connections") > metric_total(before, "honeypot_active_connections"):
            failures.append("honeypot_active_connections did not return to baseline")
        if failures:
            raise RuntimeError(f"Metrics did not reflect generated traffic: {', '.join(failures)}")
    finally:
        if asset_id:
            request_json("DELETE", f"/assets/{asset_id}", token=token)


def main() -> int:
    try:
        run()
    except (RuntimeError, ValueError, json.JSONDecodeError) as error:
        print(f"Monitoring smoke test failed: {error}", file=sys.stderr)
        return 1
    print("Monitoring smoke test generated traffic and observed metric changes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
