"""Invalid alert and analytics filters must be rejected, not answered with empty results."""

import pytest
from fastapi.testclient import TestClient

from api.app import app, orchestrator

MARKER = "query-validation"


@pytest.fixture(scope="module", autouse=True)
def _events():
    orchestrator.start()
    for offset in (10, 20, 30):
        orchestrator.event_bus.publish(
            {
                "timestamp": f"2026-04-01T12:00:{offset}+00:00",
                "honeypot_id": MARKER,
                "honeypot_type": "ssh",
                "event_type": "ssh_auth_attempt",
                "severity": "medium",
                "source_ip": "192.0.2.44",
                "session_id": "query-validation-session",
                "data": {"username": "query-validation-user", "password": "pw"},
            }
        )


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


INVALID_ALERT_QUERIES = [
    ({"time_from": "garbage"}, "time_from"),
    ({"time_to": "31/12/2026"}, "time_to"),
    ({"severity": "bogus"}, "severity"),
    ({"severity": "HIGH"}, "severity"),
    ({"source_ip": "not-an-ip"}, "source_ip"),
    ({"source_ip": "999.1.1.1"}, "source_ip"),
    ({"protocol": "gopher"}, "protocol"),
    ({"honeypot_type": "redis"}, "honeypot_type"),
    ({"event_type": "bad type!"}, "event_type"),
    ({"event_type": "x" * 65}, "event_type"),
    ({"session_id": "s" * 101}, "session_id"),
    ({"source_port": "0"}, "source_port"),
    ({"source_port": "70000"}, "source_port"),
    ({"limit": "0"}, "limit"),
    ({"limit": "501"}, "limit"),
    ({"offset": "-1"}, "offset"),
    ({"time_from": "2026-04-02T00:00:00Z", "time_to": "2026-04-01T00:00:00Z"}, "time_from"),
]


@pytest.mark.parametrize("params,parameter", INVALID_ALERT_QUERIES)
def test_invalid_alert_filters_are_rejected_naming_the_parameter(client, params, parameter):
    response = client.get("/alerts", params=params)

    assert response.status_code == 422, response.text
    assert any(parameter in error["loc"] for error in response.json()["detail"])


@pytest.mark.parametrize("path", ["/analytics/credentials", "/analytics/sources", "/analytics/sessions"])
@pytest.mark.parametrize(
    "params",
    [
        {"time_from": "garbage"},
        {"time_to": "garbage"},
        {"time_from": "2026-04-02T00:00:00Z", "time_to": "2026-04-01T00:00:00Z"},
        {"limit": "0"},
    ],
)
def test_invalid_analytics_filters_are_rejected(client, path, params):
    assert client.get(path, params=params).status_code == 422


# One instant written with a Z suffix, a numeric offset, and no offset (UTC).
EQUIVALENT = ["2026-04-01T12:00:20Z", "2026-04-01T14:00:20+02:00", "2026-04-01T12:00:20"]


@pytest.mark.parametrize("bound", EQUIVALENT)
def test_equivalent_time_formats_select_the_same_events_on_every_endpoint(client, bound):
    alerts = client.get("/alerts", params={"honeypot_id": MARKER, "time_from": bound}).json()["data"]
    assert alerts["total"] == 2
    assert [event["timestamp"] for event in alerts["alerts"]] == [
        "2026-04-01T12:00:30+00:00",
        "2026-04-01T12:00:20+00:00",
    ]

    window = {"time_from": bound, "time_to": "2026-04-01T12:00:59Z", "limit": 100}
    credentials = client.get("/analytics/credentials", params=window).json()["data"]["credentials"]
    assert [c["count"] for c in credentials if c["username"] == "query-validation-user"] == [2]
    sources = client.get("/analytics/sources", params=window).json()["data"]["sources"]
    assert [s["event_count"] for s in sources if s["ip"] == "192.0.2.44"] == [2]
    sessions = client.get("/analytics/sessions", params=window).json()["data"]["sessions"]
    assert [s["event_count"] for s in sessions if s["session_id"] == "query-validation-session"] == [2]


def test_valid_filters_still_work_together(client):
    response = client.get(
        "/alerts",
        params={
            "honeypot_id": MARKER,
            "severity": "medium",
            "protocol": "SSH",
            "honeypot_type": "ssh",
            "event_type": "ssh_auth_attempt",
            "source_ip": "192.0.2.44",
            "time_from": "2026-04-01T12:00:10Z",
            "time_to": "2026-04-01T12:00:10Z",
        },
    )

    assert response.status_code == 200
    assert response.json()["data"]["total"] == 1


def test_equal_bounds_are_allowed_and_ipv6_is_accepted(client):
    same = "2026-04-01T12:00:10Z"
    assert client.get("/alerts", params={"time_from": same, "time_to": same}).status_code == 200
    assert client.get("/alerts", params={"source_ip": "2001:db8::1"}).status_code == 200


def test_openapi_documents_the_constraints(client):
    parameters = {
        parameter["name"]: parameter["schema"]
        for parameter in client.get("/openapi.json").json()["paths"]["/alerts"]["get"]["parameters"]
    }

    assert "date-time" in str(parameters["time_from"])
    assert set(parameters["severity"]["anyOf"][0]["enum"]) == {"low", "medium", "high", "critical"}
