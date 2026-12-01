"""Command-line client for the Open Deception Platform API."""

import argparse
import getpass
import json
import os
import sys
from pathlib import Path
from urllib.parse import quote

import requests

DEFAULT_API_URL = "http://localhost:5000"
TOKEN_PATH = Path.home() / ".odp-token"
TOKEN_ENV = "ODP_TOKEN"
TIMEOUT_SECONDS = 10


class CliError(Exception):
    """A failure that is reported to the user as a message, not a traceback."""


def get_api_url(args):
    """Return the API base URL from CLI flag, env var, or default."""
    if getattr(args, "api_url", None):
        return args.api_url
    return os.environ.get("OPEN_DECEPTION_API_URL", DEFAULT_API_URL)


def get_auth_headers(args):
    """Return Authorization header dict. Priority: --token flag > ODP_TOKEN > token file > empty."""
    token = getattr(args, "token", None) or os.environ.get(TOKEN_ENV)
    if not token:
        try:
            token = TOKEN_PATH.read_text().strip()
        except (OSError, FileNotFoundError):
            token = None
    if token:
        return {"Authorization": f"Bearer {token}"}
    return {}


def _save_token(token):
    """Store the bearer token readable by the current user only."""
    descriptor = os.open(TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(token)
    # The mode argument of os.open does not apply to a file that already existed.
    os.chmod(TOKEN_PATH, 0o600)


def _error_message(response):
    """Extract the most specific error text from an API error response."""
    try:
        detail = response.json().get("detail")
    except (ValueError, AttributeError):
        detail = None
    if isinstance(detail, str):
        return detail
    if isinstance(detail, dict):
        return str(detail.get("message") or detail)
    if isinstance(detail, list):
        problems = []
        for item in detail:
            if isinstance(item, dict):
                location = ".".join(str(part) for part in item.get("loc", []) if part not in ("body", "query"))
                problems.append(f"{location}: {item.get('msg')}" if location else str(item.get("msg")))
        if problems:
            return "; ".join(problems)
    return getattr(response, "reason", None) or "request failed"


def _check(response):
    """Raise a CliError carrying the API's own message for an error response."""
    status = getattr(response, "status_code", None)
    if not isinstance(status, int) or status < 400:
        response.raise_for_status()
        return response
    message = _error_message(response)
    if status == 401:
        message += ". Run 'login' to authenticate, or pass --token."
    raise CliError(f"{message} (HTTP {status})")


def _unwrap_response(response):
    _check(response)
    payload = response.json()
    if not payload.get("success", False):
        raise CliError(payload.get("message", "Request failed"))
    return payload.get("data")


def _emit(args, data, render):
    """Print machine-readable JSON with --json, otherwise the human-readable form."""
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        render(data)


def _listener(asset):
    config = asset.get("config") or {}
    if config.get("port") is None:
        return "unknown"
    return f"{config.get('host', '0.0.0.0')}:{config['port']}"


def _describe_asset(asset):
    line = (
        f"ID: {asset.get('id')}, Type: {asset.get('type')}, Status: {asset.get('status')}, Listener: {_listener(asset)}"
    )
    if asset.get("status_reason"):
        line += f", Reason: {asset['status_reason']}"
    return line


# ---- subcommand handlers ----


def login(args):
    """Authenticate and save token to ~/.odp-token."""
    api_url = get_api_url(args)
    username = input("Username: ")
    password = getpass.getpass("Password: ")
    response = requests.post(
        f"{api_url}/auth/token",
        json={"username": username, "password": password},
        timeout=TIMEOUT_SECONDS,
    )
    _check(response)
    data = response.json()
    token = data.get("access_token")
    if not token:
        raise CliError("Login failed: no access_token in response")
    _save_token(token)
    print(f"Token saved to {TOKEN_PATH}")


def logout(args):
    """Revoke the current token and delete the saved token file."""
    headers = get_auth_headers(args)
    if headers:
        response = requests.post(f"{get_api_url(args)}/auth/logout", headers=headers, timeout=TIMEOUT_SECONDS)
        # An already expired or revoked token needs no revocation.
        if getattr(response, "status_code", 200) != 401:
            _check(response)
    try:
        TOKEN_PATH.unlink()
    except FileNotFoundError:
        pass
    print("Logged out")


def status(args):
    """Check API health status."""
    api_url = get_api_url(args)
    headers = get_auth_headers(args)
    response = requests.get(f"{api_url}/health", headers=headers, timeout=TIMEOUT_SECONDS)
    _check(response)
    data = response.json()

    def render(payload):
        print(f"Status: {payload.get('status', 'unknown')}")
        for key, value in payload.items():
            if key != "status":
                print(f"  {key}: {value}")

    _emit(args, data, render)


def alerts(args):
    """List recent alerts."""
    api_url = get_api_url(args)
    headers = get_auth_headers(args)
    params = {"limit": getattr(args, "limit", 20)}
    for name in ("offset", "severity", "protocol", "event_type", "source_ip", "honeypot_id", "time_from", "time_to"):
        value = getattr(args, name, None)
        if value not in (None, ""):
            params[name] = value
    response = requests.get(f"{api_url}/alerts", params=params, headers=headers, timeout=TIMEOUT_SECONDS)
    data = _unwrap_response(response) or {}

    def render(payload):
        alert_list = payload.get("alerts", [])
        total = payload.get("total", len(alert_list))
        print(f"Alerts ({len(alert_list)} of {total}):")
        if not alert_list:
            print("(none)")
            return
        for alert in alert_list:
            ts = alert.get("timestamp", "?")
            severity = alert.get("severity", "?")
            event_type = alert.get("event_type", "?")
            honeypot = alert.get("honeypot_type", "?")
            source = alert.get("source_ip") or "-"
            print(f"  [{ts}] {severity.upper():8s} {event_type} (honeypot={honeypot}, source={source})")

    _emit(args, data, render)


def list_assets(args):
    """List deployed honeypot assets."""
    api_url = get_api_url(args)
    headers = get_auth_headers(args)
    response = requests.get(f"{api_url}/assets", headers=headers, timeout=TIMEOUT_SECONDS)
    data = _unwrap_response(response) or {}

    def render(payload):
        assets = payload.get("assets", [])
        print("Deployed Assets:")
        if not assets:
            print("(none)")
            return
        for asset in assets:
            print(_describe_asset(asset))

    _emit(args, data, render)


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
        f"{api_url}/assets",
        json={"type": args.type, "config": config},
        headers=headers,
        timeout=TIMEOUT_SECONDS,
    )
    asset = _unwrap_response(response)
    _emit(args, asset, lambda payload: print(f"Deployed Asset:\n{_describe_asset(payload)}"))


def remove_asset(args):
    """Remove a deployed honeypot asset."""
    api_url = get_api_url(args)
    headers = get_auth_headers(args)
    response = requests.delete(
        f"{api_url}/assets/{quote(args.id, safe='')}",
        headers=headers,
        timeout=TIMEOUT_SECONDS,
    )
    result = _unwrap_response(response)
    _emit(args, result, lambda payload: print(f"Removed asset {payload.get('id', args.id)}"))


def control_asset(args):
    """Start, stop, or restart a deployed asset."""
    response = requests.post(
        f"{get_api_url(args)}/assets/{quote(args.id, safe='')}/actions/{args.command}",
        headers=get_auth_headers(args),
        timeout=TIMEOUT_SECONDS,
    )
    asset = _unwrap_response(response)
    _emit(args, asset, lambda payload: print(_describe_asset(payload)))


def show_asset(args):
    """Show one asset."""
    response = requests.get(
        f"{get_api_url(args)}/assets/{quote(args.id, safe='')}",
        headers=get_auth_headers(args),
        timeout=TIMEOUT_SECONDS,
    )
    asset = _unwrap_response(response)
    _emit(args, asset, lambda payload: print(_describe_asset(payload)))


def _parse_setting(text):
    """Parse KEY=VALUE where VALUE is JSON when possible, otherwise a string."""
    key, separator, raw = text.partition("=")
    if not separator or not key:
        raise CliError(f"Invalid setting '{text}': expected KEY=VALUE")
    try:
        return key, json.loads(raw)
    except ValueError:
        return key, raw


def update_config(args):
    """Update the configuration of a deployed asset."""
    config = dict(_parse_setting(item) for item in (args.set or []))
    if args.port is not None:
        config["port"] = args.port
    if not config:
        raise CliError("Nothing to change: pass --port or --set KEY=VALUE")
    response = requests.put(
        f"{get_api_url(args)}/assets/{quote(args.id, safe='')}/config",
        json=config,
        headers=get_auth_headers(args),
        timeout=TIMEOUT_SECONDS,
    )
    asset = _unwrap_response(response)
    _emit(args, asset, lambda payload: print(_describe_asset(payload)))


def capacity(args):
    """Show deployment quota and host resource status."""
    response = requests.get(f"{get_api_url(args)}/capacity", headers=get_auth_headers(args), timeout=TIMEOUT_SECONDS)
    data = _unwrap_response(response) or {}

    def render(payload):
        print(f"Deployments allowed: {'yes' if payload.get('available') else 'no'}")
        usage, limits = payload.get("usage", {}), payload.get("limits", {})
        print(f"  Assets: {usage.get('global_assets')} of {limits.get('global_assets')}")
        for reason in payload.get("reasons", []):
            print(f"  Blocked: {reason.get('message')}")

    _emit(args, data, render)


def plugins(args):
    """List plugins, or enable or disable one."""
    api_url = get_api_url(args)
    headers = get_auth_headers(args)
    action = getattr(args, "action", None)
    if action in ("enable", "disable"):
        if not args.name:
            raise CliError(f"plugins {action} requires a plugin name")
        response = requests.post(
            f"{api_url}/plugins/{quote(args.name, safe='')}/{action}", headers=headers, timeout=TIMEOUT_SECONDS
        )
        _check(response)
        payload = response.json()
        _emit(args, payload, lambda data: print(data.get("message", f"Plugin {args.name} {action}d")))
        return
    response = requests.get(f"{api_url}/plugins", headers=headers, timeout=TIMEOUT_SECONDS)
    data = _unwrap_response(response) or {}

    def render(payload):
        print("Plugins:")
        for plugin in payload.get("plugins", []):
            state = "enabled" if plugin.get("enabled") else "disabled"
            print(f"  {plugin.get('name')} {plugin.get('version')} ({state})")
        for warning in payload.get("warnings", []):
            print(f"  Warning: {warning}")

    _emit(args, data, render)


def analytics(args):
    """Show credential, source, or session analytics."""
    params = {"limit": args.limit}
    for name in ("time_from", "time_to"):
        if getattr(args, name, None):
            params[name] = getattr(args, name)
    response = requests.get(
        f"{get_api_url(args)}/analytics/{args.command}",
        params=params,
        headers=get_auth_headers(args),
        timeout=TIMEOUT_SECONDS,
    )
    data = _unwrap_response(response) or {}

    def render(payload):
        rows = payload.get(args.command, [])
        if not rows:
            print("(none)")
            return
        for row in rows:
            print("  " + ", ".join(f"{key}={value}" for key, value in row.items()))

    _emit(args, data, render)


def _new_password(args):
    """Return the new password from --password-stdin or an interactive prompt."""
    if getattr(args, "password_stdin", False):
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("New password: ")
        if password != getpass.getpass("Repeat new password: "):
            raise CliError("Passwords do not match")
    if not password:
        raise CliError("Password must not be empty")
    return password


def users(args):
    """List accounts, create one, reset a password, or change an account's state."""
    api_url = get_api_url(args)
    headers = get_auth_headers(args)
    action = args.action
    if action == "list":
        response = requests.get(f"{api_url}/users", headers=headers, timeout=TIMEOUT_SECONDS)
        data = _unwrap_response(response) or {}

        def render(payload):
            print("Users:")
            for user in payload.get("users", []):
                state = "active" if user.get("is_active") else "inactive"
                print(f"  {user.get('username')} ({user.get('role')}, {state})")

        _emit(args, data, render)
        return
    if not args.username:
        raise CliError(f"users {action} requires a username")
    name = quote(args.username, safe="")
    if action == "create":
        response = requests.post(
            f"{api_url}/users",
            json={"username": args.username, "password": _new_password(args), "role": args.role},
            headers=headers,
            timeout=TIMEOUT_SECONDS,
        )
    elif action == "passwd":
        response = requests.put(
            f"{api_url}/users/{name}/password",
            json={"password": _new_password(args)},
            headers=headers,
            timeout=TIMEOUT_SECONDS,
        )
    else:
        response = requests.post(f"{api_url}/users/{name}/{action}", headers=headers, timeout=TIMEOUT_SECONDS)
    _check(response)
    payload = response.json()
    _emit(args, payload, lambda data: print(data.get("message", "Done")))


def change_password(args):
    """Change the password of the signed-in account."""
    current = getpass.getpass("Current password: ")
    response = requests.post(
        f"{get_api_url(args)}/auth/password",
        json={"current_password": current, "new_password": _new_password(args)},
        headers=get_auth_headers(args),
        timeout=TIMEOUT_SECONDS,
    )
    _check(response)
    try:
        TOKEN_PATH.unlink()
    except FileNotFoundError:
        pass
    print("Password updated. Run 'login' to sign in again.")


def build_parser():
    parser = argparse.ArgumentParser(description="Open Deception Platform CLI")
    parser.add_argument(
        "--api-url",
        default=None,
        help="API base URL (overrides OPEN_DECEPTION_API_URL env var)",
    )
    parser.add_argument(
        "--token",
        default=None,
        help=f"Bearer token (overrides {TOKEN_ENV} and ~/.odp-token). Prefer {TOKEN_ENV}: "
        "command-line arguments are visible to other local users.",
    )
    parser.add_argument("--json", action="store_true", help="Print the API response data as JSON")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("login", help="Authenticate and save token").set_defaults(handler=login)
    subparsers.add_parser("logout", help="Revoke the token and delete the saved copy").set_defaults(handler=logout)
    subparsers.add_parser("status", help="Check API health").set_defaults(handler=status)

    alerts_parser = subparsers.add_parser("alerts", help="List recent alerts")
    alerts_parser.add_argument("--limit", type=int, default=20, help="Max alerts to show (default: 20)")
    alerts_parser.add_argument("--offset", type=int, help="Number of alerts to skip")
    alerts_parser.add_argument("--severity", choices=["low", "medium", "high", "critical"])
    alerts_parser.add_argument("--protocol", help="Protocol, for example ssh")
    alerts_parser.add_argument("--event-type", dest="event_type")
    alerts_parser.add_argument("--source-ip", dest="source_ip")
    alerts_parser.add_argument("--asset", dest="honeypot_id", help="Asset ID")
    alerts_parser.add_argument("--from", dest="time_from", help="ISO 8601 lower time bound")
    alerts_parser.add_argument("--to", dest="time_to", help="ISO 8601 upper time bound")
    alerts_parser.set_defaults(handler=alerts)

    subparsers.add_parser("list", help="List deployed assets").set_defaults(handler=list_assets)

    deploy_parser = subparsers.add_parser("deploy", help="Deploy a new asset")
    deploy_parser.add_argument("type", help="Type of asset to deploy (e.g., http, ftp)")
    deploy_parser.add_argument("--port", type=int, help="Optional port for the asset")
    deploy_parser.add_argument("--host", default=None, help="Host bind address (default: chosen by the API)")
    deploy_parser.set_defaults(handler=deploy_asset)

    remove_parser = subparsers.add_parser("remove", help="Remove an asset")
    remove_parser.add_argument("id", help="ID of the asset to remove")
    remove_parser.set_defaults(handler=remove_asset)

    show_parser = subparsers.add_parser("show", help="Show one asset")
    show_parser.add_argument("id", help="ID of the asset")
    show_parser.set_defaults(handler=show_asset)

    for action in ("start", "stop", "restart"):
        action_parser = subparsers.add_parser(action, help=f"{action.capitalize()} an asset")
        action_parser.add_argument("id", help="ID of the asset")
        action_parser.set_defaults(handler=control_asset)

    config_parser = subparsers.add_parser("config", help="Update the configuration of an asset")
    config_parser.add_argument("id", help="ID of the asset")
    config_parser.add_argument("--port", type=int, help="New listener port")
    config_parser.add_argument("--set", action="append", metavar="KEY=VALUE", help="Set a configuration field")
    config_parser.set_defaults(handler=update_config)

    subparsers.add_parser("capacity", help="Show deployment capacity").set_defaults(handler=capacity)

    plugins_parser = subparsers.add_parser("plugins", help="List plugins, or enable or disable one")
    plugins_parser.add_argument("action", nargs="?", choices=["list", "enable", "disable"], default="list")
    plugins_parser.add_argument("name", nargs="?", help="Plugin name for enable or disable")
    plugins_parser.set_defaults(handler=plugins)

    users_parser = subparsers.add_parser("users", help="Manage accounts (administrators only)")
    users_parser.add_argument("action", choices=["list", "create", "passwd", "activate", "deactivate"])
    users_parser.add_argument("username", nargs="?")
    users_parser.add_argument("--role", choices=["admin", "viewer"], default="viewer", help="Role for a new account")
    users_parser.add_argument("--password-stdin", action="store_true", help="Read the new password from standard input")
    users_parser.set_defaults(handler=users)

    passwd_parser = subparsers.add_parser("passwd", help="Change your own password")
    passwd_parser.add_argument(
        "--password-stdin", action="store_true", help="Read the new password from standard input"
    )
    passwd_parser.set_defaults(handler=change_password)

    for name, description in (
        ("credentials", "Show the most used captured credentials"),
        ("sources", "Show the most active source addresses"),
        ("sessions", "Show recent sessions"),
    ):
        analytics_parser = subparsers.add_parser(name, help=description)
        analytics_parser.add_argument("--limit", type=int, default=20)
        analytics_parser.add_argument("--from", dest="time_from", help="ISO 8601 lower time bound")
        analytics_parser.add_argument("--to", dest="time_to", help="ISO 8601 upper time bound")
        analytics_parser.set_defaults(handler=analytics)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 0
    try:
        handler(args)
    except CliError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except requests.exceptions.ConnectionError:
        print(f"Error: cannot reach the API at {get_api_url(args)}", file=sys.stderr)
        return 1
    except requests.exceptions.Timeout:
        print(f"Error: the API at {get_api_url(args)} did not respond in time", file=sys.stderr)
        return 1
    except requests.exceptions.RequestException as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
