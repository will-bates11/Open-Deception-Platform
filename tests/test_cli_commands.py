"""CLI behavior: error reporting, token storage, and lifecycle commands."""

import json
import os
import socket
import stat
from types import SimpleNamespace

import pytest
import requests
from fastapi.testclient import TestClient

from api.app import app
from cli import cli


def _response(status_code, payload=None, reason="Error"):
    response = requests.models.Response()
    response.status_code = status_code
    response.reason = reason
    response._content = json.dumps(payload).encode() if payload is not None else b"not json"
    return response


@pytest.fixture
def token_file(tmp_path, monkeypatch):
    path = tmp_path / ".odp-token"
    monkeypatch.setattr(cli, "TOKEN_PATH", path)
    monkeypatch.delenv(cli.TOKEN_ENV, raising=False)
    monkeypatch.delenv("OPEN_DECEPTION_API_URL", raising=False)
    return path


def _stub(monkeypatch, method, response):
    calls = []

    def fake(url, **kwargs):
        calls.append((url, kwargs))
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(cli.requests, method, fake)
    return calls


ERROR_CASES = [
    (["list"], "get", _response(401, {"detail": "Authentication required"}), ["Authentication required", "login"]),
    (
        ["deploy", "http"],
        "post",
        _response(
            400, {"detail": {"code": "deployment_failed", "message": "TCP port 8080 is already in use by asset a1"}}
        ),
        ["TCP port 8080 is already in use by asset a1", "HTTP 400"],
    ),
    (
        ["deploy", "HTTP"],
        "post",
        _response(422, {"detail": [{"loc": ["body", "type"], "msg": "String should match pattern"}]}),
        ["type: String should match pattern"],
    ),
    (
        ["remove", "nope"],
        "delete",
        _response(404, {"detail": {"code": "asset_not_found", "message": "Asset nope was not found"}}),
        ["Asset nope was not found", "HTTP 404"],
    ),
    (
        ["status"],
        "get",
        requests.exceptions.ConnectionError("refused"),
        ["cannot reach the API at http://localhost:5000"],
    ),
    (["status"], "get", requests.exceptions.Timeout("slow"), ["did not respond in time"]),
    (["list"], "get", _response(500, None, reason="Internal Server Error"), ["Internal Server Error", "HTTP 500"]),
    (["capacity"], "get", _response(403, {"detail": "Insufficient permissions"}), ["Insufficient permissions"]),
]


@pytest.mark.parametrize("argv,method,outcome,expected", ERROR_CASES)
def test_errors_are_reported_as_messages_with_nonzero_exit(
    token_file, monkeypatch, capsys, argv, method, outcome, expected
):
    _stub(monkeypatch, method, outcome)

    exit_code = cli.main(argv)

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.err.startswith("Error: ")
    assert "Traceback" not in captured.err + captured.out
    for text in expected:
        assert text in captured.err


def test_no_command_prints_help_and_succeeds(token_file, capsys):
    assert cli.main([]) == 0
    assert "usage:" in capsys.readouterr().out


def test_login_stores_the_token_readable_by_the_owner_only(token_file, monkeypatch):
    token_file.write_text("old-token")
    os.chmod(token_file, 0o644)
    _stub(monkeypatch, "post", _response(200, {"access_token": "new-token", "role": "admin"}))
    monkeypatch.setattr(cli, "input", lambda prompt="": "admin", raising=False)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "secret")

    assert cli.main(["login"]) == 0

    assert token_file.read_text() == "new-token"
    if os.name == "posix":
        assert stat.S_IMODE(token_file.stat().st_mode) == 0o600


def test_failed_login_reports_the_api_message_and_keeps_no_token(token_file, monkeypatch, capsys):
    _stub(monkeypatch, "post", _response(401, {"detail": "Invalid username or password"}))
    monkeypatch.setattr(cli, "input", lambda prompt="": "admin", raising=False)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "wrong")

    assert cli.main(["login"]) == 1

    assert "Invalid username or password" in capsys.readouterr().err
    assert not token_file.exists()


def test_token_precedence_is_flag_then_environment_then_file(token_file, monkeypatch):
    token_file.write_text("file-token\n")
    assert cli.get_auth_headers(SimpleNamespace(token=None)) == {"Authorization": "Bearer file-token"}
    monkeypatch.setenv(cli.TOKEN_ENV, "env-token")
    assert cli.get_auth_headers(SimpleNamespace(token=None)) == {"Authorization": "Bearer env-token"}
    assert cli.get_auth_headers(SimpleNamespace(token="flag-token")) == {"Authorization": "Bearer flag-token"}


def test_logout_revokes_the_token_and_removes_the_file(token_file, monkeypatch, capsys):
    token_file.write_text("saved-token")
    calls = _stub(monkeypatch, "post", _response(200, {"success": True}))

    assert cli.main(["logout"]) == 0

    assert calls[0][0].endswith("/auth/logout")
    assert calls[0][1]["headers"] == {"Authorization": "Bearer saved-token"}
    assert not token_file.exists()


def test_logout_with_an_expired_token_still_removes_the_file(token_file, monkeypatch):
    token_file.write_text("expired")
    _stub(monkeypatch, "post", _response(401, {"detail": "Invalid or expired token"}))

    assert cli.main(["logout"]) == 0
    assert not token_file.exists()


def test_deploy_omits_host_unless_requested(token_file, monkeypatch):
    calls = _stub(monkeypatch, "post", _response(200, {"success": True, "data": {"id": "a", "config": {"port": 1}}}))

    cli.main(["deploy", "http"])
    cli.main(["deploy", "http", "--port", "8081", "--host", "127.0.0.1"])

    assert calls[0][1]["json"] == {"type": "http", "config": {}}
    assert calls[1][1]["json"] == {"type": "http", "config": {"port": 8081, "host": "127.0.0.1"}}


def test_alert_filters_are_passed_to_the_api(token_file, monkeypatch):
    calls = _stub(monkeypatch, "get", _response(200, {"success": True, "data": {"alerts": [], "total": 0}}))

    cli.main(
        [
            "alerts",
            "--severity",
            "high",
            "--protocol",
            "ssh",
            "--source-ip",
            "192.0.2.1",
            "--from",
            "2026-01-01T00:00:00Z",
        ]
    )

    assert calls[0][1]["params"] == {
        "limit": 20,
        "severity": "high",
        "protocol": "ssh",
        "source_ip": "192.0.2.1",
        "time_from": "2026-01-01T00:00:00Z",
    }


def test_config_settings_parse_json_values(token_file, monkeypatch, capsys):
    calls = _stub(monkeypatch, "put", _response(200, {"success": True, "data": {"id": "a", "config": {}}}))

    assert (
        cli.main(["config", "a", "--port", "9000", "--set", "accept_auth=false", "--set", "hostname=mx.example"]) == 0
    )
    assert calls[0][1]["json"] == {"accept_auth": False, "hostname": "mx.example", "port": 9000}

    assert cli.main(["config", "a"]) == 1
    assert cli.main(["config", "a", "--set", "novalue"]) == 1
    assert "KEY=VALUE" in capsys.readouterr().err


def test_plugin_toggle_requires_a_name(token_file, capsys):
    assert cli.main(["plugins", "enable"]) == 1
    assert "requires a plugin name" in capsys.readouterr().err


@pytest.fixture
def live_cli(token_file, monkeypatch):
    """Route the CLI's HTTP calls into the real application."""
    with TestClient(app) as client:
        for method in ("get", "post", "put", "delete"):

            def call(url, _method=method, **kwargs):
                kwargs.pop("timeout", None)
                return getattr(client, _method)(url.replace("http://api.test", ""), **kwargs)

            monkeypatch.setattr(cli.requests, method, call)
        yield lambda *argv: cli.main(["--api-url", "http://api.test", *argv])


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def test_full_asset_lifecycle_through_the_cli(live_cli, capsys, monkeypatch):
    monkeypatch.delenv("HONEYPOT_TCP_PORT_RANGE", raising=False)
    port, new_port = _free_port(), _free_port()

    assert live_cli("--json", "deploy", "http", "--port", str(port), "--host", "127.0.0.1") == 0
    asset = json.loads(capsys.readouterr().out)
    asset_id = asset["id"]
    try:
        assert asset["config"]["port"] == port

        assert live_cli("list") == 0
        assert f"Listener: 127.0.0.1:{port}" in capsys.readouterr().out

        assert live_cli("stop", asset_id) == 0
        assert "Status: stopped" in capsys.readouterr().out
        assert live_cli("start", asset_id) == 0
        assert "Status: running" in capsys.readouterr().out
        assert live_cli("restart", asset_id) == 0
        capsys.readouterr()

        assert live_cli("config", asset_id, "--port", str(new_port)) == 0
        assert f"Listener: 127.0.0.1:{new_port}" in capsys.readouterr().out

        assert live_cli("show", asset_id) == 0
        assert asset_id in capsys.readouterr().out
        assert live_cli("--json", "alerts", "--asset", asset_id, "--limit", "5") == 0
        assert json.loads(capsys.readouterr().out)["total"] >= 1
    finally:
        assert live_cli("remove", asset_id) == 0
    assert f"Removed asset {asset_id}" in capsys.readouterr().out

    assert live_cli("stop", asset_id) == 1
    assert "was not found" in capsys.readouterr().err


def test_read_commands_against_the_real_api(live_cli, capsys):
    for argv in (["status"], ["capacity"], ["plugins"], ["credentials"], ["sources"], ["sessions", "--limit", "5"]):
        assert live_cli(*argv) == 0, argv
    capsys.readouterr()

    assert live_cli("plugins", "enable", "does-not-exist") == 1
    assert "was not found" in capsys.readouterr().err
    assert live_cli("alerts", "--from", "garbage") == 1
    assert "time_from" in capsys.readouterr().err


def test_cli_dependency_is_pinned():
    from pathlib import Path

    requirement = (Path(__file__).resolve().parents[1] / "cli" / "requirements.txt").read_text().strip()

    assert requirement.startswith("requests") and any(operator in requirement for operator in ("~=", "==", ">="))


def test_user_management_through_the_cli(live_cli, capsys, monkeypatch):
    import io
    import uuid

    username = f"cli-{uuid.uuid4().hex[:8]}"
    monkeypatch.setattr("sys.stdin", io.StringIO("cli-strong-password-1\n"))
    assert live_cli("users", "create", username, "--role", "viewer", "--password-stdin") == 0
    capsys.readouterr()

    assert live_cli("users", "list") == 0
    assert f"{username} (viewer, active)" in capsys.readouterr().out

    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert live_cli("users", "passwd", username, "--password-stdin") == 1
    assert "at least 12 characters" in capsys.readouterr().err

    assert live_cli("users", "deactivate", username) == 0
    assert live_cli("users", "list") == 0
    assert f"{username} (viewer, inactive)" in capsys.readouterr().out
    assert live_cli("users", "deactivate", "no-such-user") == 1
    assert live_cli("users", "passwd") == 1
    assert "requires a username" in capsys.readouterr().err
