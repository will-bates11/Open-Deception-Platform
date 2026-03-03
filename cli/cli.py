import argparse
import getpass
import os
import sys
from pathlib import Path

import requests

DEFAULT_API_URL = "http://localhost:5000"
TOKEN_PATH = Path.home() / ".odp-token"


def get_api_url(args):
    """Return the API base URL from CLI flag, env var, or default."""
    if getattr(args, "api_url", None):
        return args.api_url
    return os.environ.get("OPEN_DECEPTION_API_URL", DEFAULT_API_URL)


def get_auth_headers(args):
    """Return Authorization header dict. Priority: --token flag > token file > empty."""
    token = getattr(args, "token", None)
    if not token:
        try:
            token = TOKEN_PATH.read_text().strip()
        except (OSError, FileNotFoundError):
            token = None
    if token:
        return {"Authorization": f"Bearer {token}"}
    return {}


def _unwrap_response(response):
    response.raise_for_status()
    payload = response.json()
    if not payload.get("success", False):
        raise RuntimeError(payload.get("message", "Request failed"))
    return payload.get("data")


# ---- subcommand handlers ----

def login(args):
    """Authenticate and save token to ~/.odp-token."""
    api_url = get_api_url(args)
    username = input("Username: ")
    password = getpass.getpass("Password: ")

    response = requests.post(
        f"{api_url}/auth/login",
        json={"username": username, "password": password},
        timeout=10,
    )
    response.raise_for_status()
    data = response.json()
    token = data.get("access_token")
    if not token:
        print("Login failed: no access_token in response", file=sys.stderr)
        sys.exit(1)

    TOKEN_PATH.write_text(token)
    print(f"Token saved to {TOKEN_PATH}")


def status(args):
    """Check API health status."""
    api_url = get_api_url(args)
    headers = get_auth_headers(args)

    response = requests.get(f"{api_url}/health", headers=headers, timeout=10)
    response.raise_for_status()
    data = response.json()
    print(f"Status: {data.get('status', 'unknown')}")
    for key, value in data.items():
        if key != "status":
            print(f"  {key}: {value}")


def alerts(args):
    """List recent alerts."""
    api_url = get_api_url(args)
    headers = get_auth_headers(args)
    limit = getattr(args, "limit", 20)

    response = requests.get(
        f"{api_url}/alerts", params={"limit": limit}, headers=headers, timeout=10
    )
    data = _unwrap_response(response) or {}
    alert_list = data.get("alerts", [])
    total = data.get("total", len(alert_list))

    print(f"Alerts ({len(alert_list)} of {total}):")
    if not alert_list:
        print("(none)")
        return
    for alert in alert_list:
        ts = alert.get("timestamp", "?")
        severity = alert.get("severity", "?")
        event_type = alert.get("event_type", "?")
        honeypot = alert.get("honeypot_type", "?")
        print(f"  [{ts}] {severity.upper():8s} {event_type} (honeypot={honeypot})")


def list_assets(args):
    """List deployed honeypot assets."""
    api_url = get_api_url(args)
    headers = get_auth_headers(args)

    response = requests.get(f"{api_url}/assets", headers=headers, timeout=10)
    data = _unwrap_response(response) or {}
    assets = data.get("assets", [])
    print("Deployed Assets:")
    if not assets:
        print("(none)")
        return
    for asset in assets:
        print(f"ID: {asset.get('id')}, Type: {asset.get('type')}, Status: {asset.get('status')}")


def deploy_asset(args):
    """Deploy a new honeypot asset."""
    api_url = get_api_url(args)
    headers = get_auth_headers(args)

    config = {}
    if args.port is not None:
        config["port"] = args.port
    if args.host:
        config["host"] = args.host

    response = requests.post(
        f"{api_url}/assets/deploy",
        json={"type": args.type, "config": config},
        headers=headers,
        timeout=10,
    )
    asset = _unwrap_response(response)
    print("Deployed Asset:")
    print(asset)


def remove_asset(args):
    """Remove a deployed honeypot asset."""
    api_url = get_api_url(args)
    headers = get_auth_headers(args)

    response = requests.post(
        f"{api_url}/assets/remove",
        json={"id": args.id},
        headers=headers,
        timeout=10,
    )
    result = _unwrap_response(response)
    print(result)


def main():
    parser = argparse.ArgumentParser(description="Open Deception Platform CLI")
    parser.add_argument(
        "--api-url",
        default=None,
        help="API base URL (overrides OPEN_DECEPTION_API_URL env var)",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="Bearer token for authentication (overrides ~/.odp-token)",
    )

    subparsers = parser.add_subparsers(dest="command")

    # login
    subparsers.add_parser("login", help="Authenticate and save token")

    # status
    subparsers.add_parser("status", help="Check API health")

    # alerts
    alerts_parser = subparsers.add_parser("alerts", help="List recent alerts")
    alerts_parser.add_argument(
        "--limit", type=int, default=20, help="Max alerts to show (default: 20)"
    )

    # list
    subparsers.add_parser("list", help="List deployed assets")

    # deploy
    deploy_parser = subparsers.add_parser("deploy", help="Deploy a new asset")
    deploy_parser.add_argument("type", help="Type of asset to deploy (e.g., http, ftp)")
    deploy_parser.add_argument("--port", type=int, help="Optional port for the asset")
    deploy_parser.add_argument(
        "--host", default="0.0.0.0", help="Host bind address (default: 0.0.0.0)"
    )

    # remove
    remove_parser = subparsers.add_parser("remove", help="Remove an asset")
    remove_parser.add_argument("id", help="ID of the asset to remove")

    args = parser.parse_args()

    if args.command == "login":
        login(args)
    elif args.command == "status":
        status(args)
    elif args.command == "alerts":
        alerts(args)
    elif args.command == "list":
        list_assets(args)
    elif args.command == "deploy":
        deploy_asset(args)
    elif args.command == "remove":
        remove_asset(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
