"""Single event lookup and per-asset activity counts."""

import uuid

import pytest
from fastapi.testclient import TestClient

from api.app import app, get_current_user, orchestrator
from core.event_bus import EventBus

EVENTS = [
    # (second, asset, source)
    (1, "asset-ssh", "192.0.2.1"),
    (2, "asset-http", "192.0.2.2"),
    (3, "asset-ssh", "192.0.2.1"),
    (4, "asset-ssh", "198.51.100.7"),
    (5, "", "198.51.100.7"),
]


@pytest.fixture(params=["sqlite", "memory"])
def bus(request, tmp_path):
    instance = EventBus(db_path=str(tmp_path / "events.db")) if request.param == "sqlite" else EventBus()
    for second, asset, source in EVENTS:
        instance.publish(
            {
                "timestamp": f"2026-05-01T10:00:0{second}+00:00",
                "honeypot_id": asset,
                "honeypot_type": "ssh" if "ssh" in asset else "http",
                "event_type": "connection_started",
                "source_ip": source,
            }
        )
    yield instance
    instance.close()


def test_event_is_found_by_identifier(bus):
    listed = bus.search_events(limit=10)["events"]
    target = listed[2]

    found = bus.get_event(target["id"])

    assert found is not None
    assert found["id"] == target["id"]
    assert found["timestamp"] == target["timestamp"]
    assert found["honeypot_id"] == target["honeypot_id"]


def test_unknown_identifier_returns_none(bus):
    assert bus.get_event(987654321) is None


def test_asset_activity_counts_every_event_per_asset(bus):
    activity = bus.query_asset_activity()

    assert activity["total"] == 4
    assert [(entry["honeypot_id"], entry["event_count"]) for entry in activity["assets"]] == [
        ("asset-ssh", 3),
        ("asset-http", 1),
    ]
    assert activity["assets"][0]["last_seen"].startswith("2026-05-01T10:00:04")


def test_asset_activity_respects_the_time_range(bus):
    activity = bus.query_asset_activity(time_from="2026-05-01T10:00:03+00:00")

    assert activity["total"] == 2
    assert [(entry["honeypot_id"], entry["event_count"]) for entry in activity["assets"]] == [("asset-ssh", 2)]


def test_asset_activity_with_an_invalid_range_is_empty(bus):
    assert bus.query_asset_activity(time_from="not a time") == {"assets": [], "total": 0}


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def real_auth():
    """Use the real session check instead of the suite-wide administrator override."""
    override = app.dependency_overrides.pop(get_current_user, None)
    yield
    if override is not None:
        app.dependency_overrides[get_current_user] = override


def _login(client, username="admin", password="admin123"):
    response = client.post("/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200


def test_alert_endpoint_returns_one_event_and_404_for_unknown(client):
    _login(client)
    marker = f"lookup-{uuid.uuid4().hex[:8]}"
    orchestrator.event_bus.publish(
        {"honeypot_id": marker, "honeypot_type": "ssh", "event_type": "ssh_auth_attempt", "source_ip": "192.0.2.9"}
    )
    listed = client.get("/alerts", params={"honeypot_id": marker}).json()["data"]["alerts"]
    assert len(listed) == 1

    found = client.get(f"/alerts/{listed[0]['id']}")
    missing = client.get("/alerts/987654321")

    assert found.status_code == 200
    assert found.json()["data"]["alert"]["honeypot_id"] == marker
    assert missing.status_code == 404
    assert client.get("/alerts/0").status_code == 422
    assert client.get("/alerts/not-a-number").status_code == 422


def test_alert_endpoint_redacts_credentials_for_viewers(client, real_auth):
    marker = f"redact-{uuid.uuid4().hex[:8]}"
    orchestrator.event_bus.publish(
        {
            "honeypot_id": marker,
            "honeypot_type": "ssh",
            "event_type": "ssh_auth_attempt",
            "source_ip": "192.0.2.9",
            "data": {"username": "root", "password": "hunter2"},
        }
    )
    _login(client)
    event_id = client.get("/alerts", params={"honeypot_id": marker}).json()["data"]["alerts"][0]["id"]
    as_admin = client.get(f"/alerts/{event_id}").json()["data"]["alert"]
    client.post("/auth/logout")
    _login(client, "viewer", "viewer123")
    as_viewer = client.get(f"/alerts/{event_id}").json()["data"]["alert"]

    assert as_admin["data"]["password"] == "hunter2"
    assert "hunter2" not in str(as_viewer)


def test_alert_and_asset_analytics_endpoints_require_a_session(client, real_auth):
    assert client.get("/alerts/1").status_code == 401
    assert client.get("/analytics/assets").status_code == 401


def test_asset_analytics_endpoint_reports_counts(client):
    _login(client)
    marker = f"activity-{uuid.uuid4().hex[:8]}"
    for _ in range(3):
        orchestrator.event_bus.publish({"honeypot_id": marker, "honeypot_type": "http", "event_type": "http_request"})

    response = client.get("/analytics/assets")
    rejected = client.get("/analytics/assets", params={"time_from": "yesterday"})

    assert response.status_code == 200
    data = response.json()["data"]
    entry = next(item for item in data["assets"] if item["honeypot_id"] == marker)
    assert entry["event_count"] == 3
    assert entry["last_seen"]
    assert data["total"] >= 3
    assert rejected.status_code == 422
