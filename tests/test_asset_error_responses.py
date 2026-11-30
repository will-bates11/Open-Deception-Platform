"""Asset routes must report missing assets and missing runtimes as client errors."""

import pytest
from fastapi.testclient import TestClient

from api.app import app, orchestrator
from core.orchestrator import AssetNotFoundError, AssetRuntimeUnavailableError, OrchestratorError

MISSING = "missing-asset-id"


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def asset_without_runtime():
    # An unsupported type cannot be rebuilt, so the asset stays without a runtime.
    asset_id = "persisted-without-runtime"
    orchestrator.asset_manager.add_asset({"id": asset_id, "type": "unsupported", "status": "running", "config": {}})
    try:
        yield asset_id
    finally:
        orchestrator.asset_manager.remove_asset(asset_id)


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("get", f"/assets/{MISSING}", None),
        ("delete", f"/assets/{MISSING}", None),
        ("put", f"/assets/{MISSING}/config", {"port": 18998}),
        ("post", f"/assets/{MISSING}/actions/start", None),
        ("post", f"/assets/{MISSING}/actions/stop", None),
        ("post", f"/assets/{MISSING}/actions/restart", None),
    ],
)
def test_unknown_asset_returns_structured_404(client, method, path, body):
    response = client.request(method, path, json=body)

    assert response.status_code == 404
    assert response.json()["detail"] == {
        "code": "asset_not_found",
        "message": f"Asset {MISSING} was not found",
    }


@pytest.mark.parametrize("action", ["start", "stop", "restart"])
def test_lifecycle_action_without_runtime_returns_409(client, asset_without_runtime, action):
    response = client.post(f"/assets/{asset_without_runtime}/actions/{action}")

    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "asset_runtime_unavailable"


def test_config_update_without_runtime_returns_409(client, asset_without_runtime):
    response = client.put(f"/assets/{asset_without_runtime}/config", json={"port": 18997})

    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "asset_runtime_unavailable"


def test_unsupported_action_is_rejected_before_lookup(client):
    response = client.post(f"/assets/{MISSING}/actions/explode")

    assert response.status_code == 422


def test_orchestrator_raises_typed_errors(asset_without_runtime):
    with pytest.raises(AssetNotFoundError) as missing:
        orchestrator.get_asset_status(MISSING)
    assert isinstance(missing.value, OrchestratorError)
    assert missing.value.asset_id == MISSING

    with pytest.raises(AssetRuntimeUnavailableError):
        orchestrator.control_asset(asset_without_runtime, "stop")
