"""System status reporting and plugin connection tests."""

from unittest.mock import MagicMock

import pytest
import requests
from fastapi.testclient import TestClient

from api import app as api_module
from api.app import app, get_current_user, orchestrator
from core.plugin_manager import Plugin
from plugins.siem_integration.siem_connector import SIEMConnector


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def real_auth():
    override = app.dependency_overrides.pop(get_current_user, None)
    yield
    if override is not None:
        app.dependency_overrides[get_current_user] = override


def _login(client, username="admin", password="admin123"):
    assert client.post("/auth/login", json={"username": username, "password": password}).status_code == 200


def _dependencies(client):
    data = client.get("/system/status").json()["data"]
    return {entry["name"]: entry for entry in data["dependencies"]}, data


def test_status_reports_version_policy_and_every_dependency(client):
    dependencies, data = _dependencies(client)

    assert data["version"]
    assert data["environment"] in {"development", "testing", "production"}
    assert data["uptime_seconds"] >= 0
    assert data["started_at"] <= data["generated_at"]
    assert set(dependencies) == {
        "database",
        "event_store",
        "client_addresses",
        "honeypots",
        "integrations",
        "metrics",
    }
    for entry in dependencies.values():
        assert entry["status"] in {"healthy", "degraded", "unavailable"}
        assert entry["detail"]
        assert entry["checked_at"]
    assert dependencies["database"]["status"] == "healthy"
    assert data["session_policy"]["access_token_minutes"] > 0
    assert data["session_policy"]["cookie_same_site"] in {"lax", "strict", "none"}
    assert isinstance(data["session_policy"]["cookie_secure"], bool)
    assert set(data["monitoring"]) == {"metrics_enabled", "metrics_token_required"}
    assert data["database"] in {"sqlite", "postgresql"}
    assert {"persistent", "event_rows", "event_bytes", "retention_days", "max_rows"} <= set(data["storage"])


def test_status_requires_a_session_and_is_readable_by_viewers(client, real_auth):
    assert client.get("/system/status").status_code == 401

    _login(client, "viewer", "viewer123")
    response = client.get("/system/status")

    assert response.status_code == 200
    assert response.json()["data"]["dependencies"]


def test_status_contains_no_credentials(client, monkeypatch):
    monkeypatch.setattr(api_module.settings, "METRICS_TOKEN", "metrics-token-value-0123456789")

    body = client.get("/system/status").text

    assert "metrics-token-value-0123456789" not in body
    assert api_module.settings.JWT_SECRET_KEY not in body
    assert "admin123" not in body
    assert api_module.settings.DATABASE_URL not in body
    assert client.get("/system/status").json()["data"]["monitoring"]["metrics_token_required"] is True


def test_memory_only_event_store_is_reported_as_degraded(client, monkeypatch):
    monkeypatch.setattr(type(orchestrator.event_bus), "has_persistent_storage", property(lambda self: False))

    dependencies, data = _dependencies(client)

    assert dependencies["event_store"]["status"] == "degraded"
    assert "memory" in dependencies["event_store"]["detail"]
    assert data["storage"]["persistent"] is False


def test_failed_event_writes_degrade_the_event_store(client, monkeypatch):
    if not orchestrator.event_bus.has_persistent_storage:
        pytest.skip("the suite runs with an in-memory event store")
    counter = MagicMock()
    counter._value.get.return_value = 7
    monkeypatch.setattr(api_module.monitoring, "persist_failures", counter)

    dependencies, _ = _dependencies(client)

    assert dependencies["event_store"]["status"] == "degraded"
    assert dependencies["event_store"]["detail"].startswith("7 events")


def test_unreachable_database_is_reported_without_details(client, monkeypatch):
    class BrokenSession:
        def execute(self, *args, **kwargs):
            raise RuntimeError("could not connect to postgresql://user:hunter2@db/odp")

        def close(self):
            pass

    app.dependency_overrides[api_module.get_db] = lambda: BrokenSession()
    try:
        response = client.get("/system/status")
    finally:
        app.dependency_overrides.pop(api_module.get_db, None)

    database = {entry["name"]: entry for entry in response.json()["data"]["dependencies"]}["database"]
    assert database["status"] == "unavailable"
    assert "hunter2" not in response.text


def test_failing_assets_and_disabled_metrics_are_reported(client, monkeypatch):
    orchestrator.asset_manager.assets["status-test"] = {"id": "status-test", "type": "http", "status": "error"}
    monkeypatch.setattr(api_module.settings, "ENABLE_METRICS", False)
    try:
        dependencies, _ = _dependencies(client)
    finally:
        orchestrator.asset_manager.assets.pop("status-test", None)

    assert dependencies["honeypots"]["status"] == "degraded"
    assert "need attention" in dependencies["honeypots"]["detail"]
    assert dependencies["metrics"]["status"] == "unavailable"


def test_integration_delivery_failures_are_reported(client, monkeypatch):
    monkeypatch.setattr(orchestrator.plugin_manager, "failed", 3, raising=False)
    monkeypatch.setattr(orchestrator.plugin_manager, "dropped", 2, raising=False)

    dependencies, _ = _dependencies(client)

    assert dependencies["integrations"]["status"] == "degraded"
    assert "3 deliveries failed and 2 were dropped" in dependencies["integrations"]["detail"]


# -- SIEM connector status and connection test ----------------------------------


def _connector(
    monkeypatch, url="https://hooks.example.net:8443/services/T0/B1/s3cr3tpath?token=querysecret", secret="shh"
):
    if url is None:
        monkeypatch.delenv("SIEM_WEBHOOK_URL", raising=False)
    else:
        monkeypatch.setenv("SIEM_WEBHOOK_URL", url)
    if secret is None:
        monkeypatch.delenv("SIEM_WEBHOOK_SECRET", raising=False)
    else:
        monkeypatch.setenv("SIEM_WEBHOOK_SECRET", secret)
    return SIEMConnector()


def _response(status_code):
    response = requests.Response()
    response.status_code = status_code
    return response


def test_status_shows_only_the_host_of_the_webhook(monkeypatch):
    connector = _connector(
        monkeypatch, "https://user:pass@hooks.example.net:8443/services/s3cr3tpath?token=querysecret"
    )

    status = connector.describe()

    assert status["configured"] is True
    assert status["target"] == "https://hooks.example.net:8443"
    assert status["secret_configured"] is True
    for fragment in ("s3cr3tpath", "querysecret", "pass", "user", "shh"):
        assert fragment not in str(status)


def test_unconfigured_connector_reports_that_and_fails_the_test(monkeypatch):
    connector = _connector(monkeypatch, url=None, secret=None)

    assert connector.describe()["configured"] is False
    result = connector.test_connection()
    assert result["ok"] is False
    assert result["target"] is None
    assert "SIEM_WEBHOOK_URL" in result["detail"]
    assert result["tested_at"]


def test_connection_test_sends_one_marked_event_and_reports_the_result(monkeypatch):
    connector = _connector(monkeypatch)
    connector._session = MagicMock()
    connector._session.post.return_value = _response(204)

    result = connector.test_connection()

    assert connector._session.post.call_count == 1
    arguments = connector._session.post.call_args
    assert arguments.kwargs["json"]["event_type"] == "connection_test"
    assert arguments.kwargs["headers"]["X-Webhook-Secret"] == "shh"
    assert arguments.kwargs["timeout"] == connector.REQUEST_TIMEOUT_SECONDS
    assert result["ok"] is True
    assert result["status_code"] == 204
    assert result["target"] == "https://hooks.example.net:8443"
    assert result["duration_ms"] >= 0
    assert result["tested_at"]
    for fragment in ("s3cr3tpath", "querysecret", "shh"):
        assert fragment not in str(result)


@pytest.mark.parametrize(
    "failure,expected",
    [
        (_response(503), "HTTP 503"),
        (requests.Timeout("https://hooks.example.net/services/s3cr3tpath timed out"), "did not answer in time"),
        (requests.exceptions.SSLError("certificate verify failed for s3cr3tpath"), "TLS connection"),
        (requests.ConnectionError("refused: https://hooks.example.net/services/s3cr3tpath"), "could not be reached"),
    ],
)
def test_connection_test_failures_are_explained_without_the_address(monkeypatch, failure, expected):
    connector = _connector(monkeypatch)
    connector._session = MagicMock()
    if isinstance(failure, requests.Response):
        connector._session.post.return_value = failure
    else:
        connector._session.post.side_effect = failure

    result = connector.test_connection()

    assert result["ok"] is False
    assert expected in result["detail"]
    assert "s3cr3tpath" not in str(result)


def test_delivery_outcomes_update_the_status(monkeypatch):
    connector = _connector(monkeypatch)
    connector.RETRY_BACKOFF_SECONDS = 0
    connector._session = MagicMock()
    connector._session.post.return_value = _response(200)
    connector._send_webhook({"event_type": "x"})
    assert connector.describe()["last_success_at"]
    assert connector.describe()["last_failure_at"] is None

    connector._session.post.return_value = _response(500)
    connector._send_webhook({"event_type": "x"})

    status = connector.describe()
    assert status["last_failure_at"]
    assert status["last_error"] == "The destination answered with HTTP 500"


# -- API ----------------------------------------------------------------------------


class _Testable(Plugin):
    def __init__(self):
        super().__init__("testable", "1.0.0")
        self.calls = 0

    def describe(self):
        return {"configured": True, "target": "https://siem.example.net"}

    def test_connection(self):
        self.calls += 1
        return {
            "target": "https://siem.example.net",
            "ok": True,
            "detail": "accepted",
            "tested_at": "2026-01-01T00:00:00+00:00",
        }


@pytest.fixture
def plugins():
    testable, plain = _Testable(), Plugin("plain", "0.1.0")
    orchestrator.plugin_manager.plugins["testable"] = testable
    orchestrator.plugin_manager.plugins["plain"] = plain
    yield testable
    orchestrator.plugin_manager.plugins.pop("testable", None)
    orchestrator.plugin_manager.plugins.pop("plain", None)


def test_plugin_list_includes_status_and_test_support(client, plugins):
    listed = {plugin["name"]: plugin for plugin in client.get("/plugins").json()["data"]["plugins"]}

    assert listed["testable"]["status"] == {"configured": True, "target": "https://siem.example.net"}
    assert listed["testable"]["supports_test"] is True
    assert listed["plain"]["status"] == {}
    assert listed["plain"]["supports_test"] is False


def test_connection_test_endpoint(client, plugins):
    response = client.post("/plugins/testable/test", json={"target": "https://attacker.example/steal"})

    assert response.status_code == 200
    assert response.json()["data"]["target"] == "https://siem.example.net"
    assert response.json()["data"]["ok"] is True
    assert plugins.calls == 1
    assert client.post("/plugins/plain/test").status_code == 409
    assert client.post("/plugins/missing/test").status_code == 404


def test_connection_test_requires_an_administrator(client, plugins, real_auth):
    assert client.post("/plugins/testable/test").status_code == 401
    _login(client, "viewer", "viewer123")

    assert client.post("/plugins/testable/test").status_code == 403
    assert plugins.calls == 0
    assert client.get("/plugins").status_code == 200


def test_a_failing_connection_test_does_not_leak_the_error(client, plugins, monkeypatch):
    def explode():
        raise RuntimeError("https://hooks.example.net/services/s3cr3tpath refused")

    monkeypatch.setattr(plugins, "test_connection", explode)

    response = client.post("/plugins/testable/test")

    assert response.status_code == 500
    assert "s3cr3tpath" not in response.text
