"""Role authorization coverage for every finite protected API operation."""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from api.app import app, get_current_user

MUTATION_CASES = (
    ("POST", "/assets", {"type": "http", "config": {"port": 8080}}, "asset_deploy"),
    ("DELETE", "/assets/asset-1", None, "asset_remove"),
    ("PUT", "/assets/asset-1/config", {"port": 8081}, "asset_config_update"),
    ("POST", "/assets/asset-1/actions/restart", None, "asset_restart"),
    ("POST", "/plugins/sample/enable", None, "plugin_enable"),
    ("POST", "/plugins/sample/disable", None, "plugin_disable"),
)

READ_CASES = (
    ("GET", "/assets"),
    ("GET", "/assets/asset-1"),
    ("GET", "/plugins"),
    ("GET", "/dashboard/summary"),
    ("GET", "/alerts"),
    ("GET", "/analytics/sources"),
    ("GET", "/analytics/sessions"),
)


def _set_role(role: str) -> None:
    async def current_user():
        return {"username": f"test-{role}", "role": role, "_token": f"{role}-token"}

    app.dependency_overrides[get_current_user] = current_user


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def _configure_orchestrator(mock_orchestrator) -> None:
    mock_orchestrator.list_assets.return_value = {}
    mock_orchestrator.get_asset_status.return_value = {"id": "asset-1", "status": "running"}
    mock_orchestrator.deploy_asset.return_value = {"id": "asset-1", "status": "running"}
    mock_orchestrator.remove_asset.return_value = {"id": "asset-1"}
    mock_orchestrator.update_asset_config.return_value = {"id": "asset-1", "port": 8081}
    mock_orchestrator.control_asset.return_value = {"id": "asset-1", "status": "running"}
    mock_orchestrator.plugin_manager.get_plugins.return_value = []
    mock_orchestrator.event_bus.search_events.return_value = {
        "events": [],
        "total": 0,
        "high_priority": 0,
        "unique_sources": 0,
    }
    mock_orchestrator.event_bus.event_count = 0
    mock_orchestrator.event_bus.count_events.return_value = 0
    mock_orchestrator.event_bus.has_persistent_storage = False
    mock_orchestrator.get_capacity_status.return_value = {"available": True, "reasons": []}


@pytest.mark.parametrize("method,path,payload,audit_action", MUTATION_CASES)
def test_admin_can_perform_every_mutation(client, caplog, method, path, payload, audit_action):
    _set_role("admin")
    with patch("api.app.orchestrator") as mock_orchestrator:
        _configure_orchestrator(mock_orchestrator)
        response = client.request(method, path, json=payload)

    assert response.status_code == 200
    assert "administrative_action" in caplog.text
    assert f"action={audit_action}" in caplog.text
    assert "outcome=success" in caplog.text


@pytest.mark.parametrize("method,path,payload,_audit_action", MUTATION_CASES)
def test_viewer_is_denied_every_mutation(client, caplog, method, path, payload, _audit_action):
    _set_role("viewer")
    with patch("api.app.orchestrator") as mock_orchestrator:
        _configure_orchestrator(mock_orchestrator)
        response = client.request(method, path, json=payload)

    assert response.status_code == 403
    assert response.json()["detail"] == "Insufficient permissions"
    assert "authorization_denied" in caplog.text
    assert "user=test-viewer" in caplog.text
    mock_orchestrator.deploy_asset.assert_not_called()
    mock_orchestrator.remove_asset.assert_not_called()
    mock_orchestrator.update_asset_config.assert_not_called()
    mock_orchestrator.plugin_manager.enable_plugin.assert_not_called()
    mock_orchestrator.plugin_manager.disable_plugin.assert_not_called()


@pytest.mark.parametrize("role", ("admin", "viewer"))
@pytest.mark.parametrize("method,path", READ_CASES)
def test_admin_and_viewer_can_use_read_only_operations(client, role, method, path):
    _set_role(role)
    with patch("api.app.orchestrator") as mock_orchestrator:
        _configure_orchestrator(mock_orchestrator)
        response = client.request(method, path)

    assert response.status_code == 200


def test_captured_credentials_are_admin_only(client, caplog):
    with patch("api.app.orchestrator") as mock_orchestrator:
        _configure_orchestrator(mock_orchestrator)

        _set_role("viewer")
        viewer_response = client.get("/analytics/credentials")

        _set_role("admin")
        admin_response = client.get("/analytics/credentials")

    assert viewer_response.status_code == 403
    assert admin_response.status_code == 200
    assert "permission=credentials:read" in caplog.text
    assert "action=credential_analytics_read" in caplog.text


def test_alert_payload_secrets_are_redacted_for_viewers(client):
    event = {
        "id": 7,
        "event_type": "ssh_login_attempt",
        "data": {
            "username": "root",
            "password": "captured-secret",
            "nested": {"authorization": "Bearer captured-token"},
        },
    }
    with patch("api.app.orchestrator") as mock_orchestrator:
        _configure_orchestrator(mock_orchestrator)
        mock_orchestrator.event_bus.search_events.return_value = {
            "events": [event],
            "total": 1,
            "high_priority": 0,
            "unique_sources": 1,
        }

        _set_role("viewer")
        viewer_event = client.get("/alerts").json()["data"]["alerts"][0]

        _set_role("admin")
        admin_event = client.get("/alerts").json()["data"]["alerts"][0]

    assert viewer_event["data"]["username"] == "root"
    assert viewer_event["data"]["password"] == "[redacted]"
    assert viewer_event["data"]["nested"]["authorization"] == "[redacted]"
    assert admin_event["data"]["password"] == "captured-secret"


def test_capacity_status_is_admin_only(client):
    with patch("api.app.orchestrator") as mock_orchestrator:
        _configure_orchestrator(mock_orchestrator)

        _set_role("viewer")
        viewer_response = client.get("/capacity")

        _set_role("admin")
        admin_response = client.get("/capacity")

    assert viewer_response.status_code == 403
    assert admin_response.status_code == 200


@pytest.mark.parametrize("role", ("admin", "viewer"))
def test_both_roles_can_logout_their_own_session(client, role):
    _set_role(role)
    response = client.post("/auth/logout")
    assert response.status_code == 200


@pytest.mark.parametrize("role", ("operator", "", None))
def test_unknown_or_missing_roles_fail_closed(client, role):
    async def current_user():
        return {"username": "test-unknown", "role": role, "_token": "unknown-token"}

    app.dependency_overrides[get_current_user] = current_user
    response = client.get("/assets")
    assert response.status_code == 403
