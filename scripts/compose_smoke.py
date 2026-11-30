"""Exercise the running Compose API and verify SQLite persistence."""

import argparse
import json
import os
import sys
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from smoke_credentials import admin_password

BASE_URL = os.getenv("ODP_API_URL", "http://localhost:5000").rstrip("/")
SMOKE_PORT = int(os.getenv("ODP_SMOKE_PORT", "10000"))


def request_json(method: str, path: str, payload: Any = None, token: str | None = None) -> dict[str, Any]:
    """Send an API request and return its decoded JSON response."""
    body = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    request = Request(f"{BASE_URL}{path}", data=body, headers=headers, method=method)
    try:
        with urlopen(request, timeout=15) as response:  # nosec B310
            return json.loads(response.read().decode())
    except HTTPError as exc:
        detail = exc.read().decode(errors="replace")
        raise RuntimeError(f"{method} {path} returned HTTP {exc.code}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"{method} {path} failed: {exc.reason}") from exc


def login() -> str:
    """Log in with the administrator account configured for this deployment."""
    response = request_json(
        "POST",
        "/auth/token",
        {"username": "admin", "password": admin_password()},
    )
    token = response.get("access_token")
    if not token:
        raise RuntimeError("API token response did not contain an access token")
    return str(token)


def create_asset() -> str:
    """Deploy an asset, confirm it is listed, and confirm alerts are readable."""
    token = login()
    response = request_json(
        "POST",
        "/assets",
        {"type": "http", "config": {"host": "127.0.0.1", "port": SMOKE_PORT}},
        token,
    )
    asset_id = response.get("data", {}).get("id")
    if not asset_id:
        raise RuntimeError(f"Asset deployment did not return an ID: {response}")

    assets = request_json("GET", "/assets", token=token).get("data", {}).get("assets", [])
    if asset_id not in {asset.get("id") for asset in assets}:
        raise RuntimeError(f"Deployed asset {asset_id} was not returned by the list endpoint")

    alerts = request_json("GET", "/alerts", token=token).get("data", {})
    if alerts.get("total", 0) < 1:
        raise RuntimeError("Deployment did not produce a readable alert event")

    return str(asset_id)


def verify_and_cleanup(asset_id: str) -> None:
    """Verify an asset survived API recreation, then remove it."""
    token = login()
    assets = request_json("GET", "/assets", token=token).get("data", {}).get("assets", [])
    if asset_id not in {asset.get("id") for asset in assets}:
        raise RuntimeError(f"Asset {asset_id} did not survive API container recreation")

    response = request_json("DELETE", f"/assets/{asset_id}", token=token)
    if response.get("data", {}).get("status") != "removed":
        raise RuntimeError(f"Asset cleanup failed: {response}")

    remaining = request_json("GET", "/assets", token=token).get("data", {}).get("assets", [])
    if asset_id in {asset.get("id") for asset in remaining}:
        raise RuntimeError(f"Asset {asset_id} remained after cleanup")


def main() -> int:
    parser = argparse.ArgumentParser()
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("create")
    verify = subcommands.add_parser("verify")
    verify.add_argument("asset_id")
    args = parser.parse_args()

    try:
        if args.command == "create":
            print(create_asset())
        else:
            verify_and_cleanup(args.asset_id)
            print(f"Verified persistence and removed {args.asset_id}")
    except RuntimeError as exc:
        print(f"Compose smoke test failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
