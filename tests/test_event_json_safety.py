"""Events must stay JSON-serializable regardless of what a honeypot publishes."""

import json
import sqlite3
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from twisted.mail import smtp

from api.app import app, orchestrator
from api.redaction import event_for_role
from core.event_bus import EventBus
from core.event_schema import json_safe, normalize_event


class Opaque:
    def __str__(self):
        return "opaque-value"


def test_json_safe_converts_unsupported_values():
    value = {
        1: Opaque(),
        "bytes": b"\xffabc",
        "set": {"a"},
        "tuple": (1, 2),
        "when": datetime(2026, 1, 2, tzinfo=timezone.utc),
        "nan": float("nan"),
        "nested": {"deep": [Opaque()]},
    }

    safe = json_safe(value)

    assert json.loads(json.dumps(safe)) == safe
    assert safe["1"] == "opaque-value"
    assert safe["set"] == ["a"]
    assert safe["tuple"] == [1, 2]
    assert safe["when"] == "2026-01-02T00:00:00+00:00"
    assert safe["nan"] == "nan"
    assert safe["nested"]["deep"] == ["opaque-value"]


def test_json_safe_bounds_recursion():
    value = current = {}
    for _ in range(100):
        current["next"] = {}
        current = current["next"]

    json.dumps(json_safe(value))


def test_normalized_event_is_detached_from_source_payload():
    payload = {"ip": "192.0.2.1", "items": ["a"]}

    event = normalize_event({"event_type": "x", "data": payload})
    payload["items"].append("b")
    payload["later"] = Opaque()

    assert event["data"] == {"ip": "192.0.2.1", "items": ["a"]}


def test_event_bus_persists_and_serves_non_serializable_payloads(tmp_path):
    db_path = tmp_path / "events.db"
    bus = EventBus(db_path=str(db_path))
    try:
        published = bus.publish(
            {
                "honeypot_id": "hp",
                "honeypot_type": "smtp",
                "event_type": "smtp_connection_lost",
                "data": {"ip": "192.0.2.5", "sender": smtp.Address(b"a@b.c"), "extra": Opaque()},
            }
        )
        json.dumps(published)
        json.dumps(bus.get_events())
        json.dumps(bus.get_events(source_ip="192.0.2.5"))
    finally:
        bus.close()

    stored = sqlite3.connect(db_path).execute("SELECT data FROM events").fetchall()
    assert len(stored) == 1
    assert json.loads(stored[0][0])["sender"] == "a@b.c"


def test_alerts_endpoint_serves_events_with_arbitrary_payload_objects():
    with TestClient(app) as client:
        orchestrator.event_bus.publish(
            {
                "honeypot_id": "json-safety",
                "honeypot_type": "smtp",
                "event_type": "smtp_connection_lost",
                "data": {"ip": "192.0.2.77", "sender": smtp.Address(b"a@b.c"), "extra": Opaque()},
            }
        )
        response = client.get("/alerts", params={"limit": 500})
        filtered = client.get("/alerts", params={"honeypot_id": "json-safety"})

    assert response.status_code == 200
    assert filtered.status_code == 200
    assert filtered.json()["data"]["alerts"][0]["data"]["sender"] == "a@b.c"


def test_stream_payload_is_serializable_for_every_role():
    event = orchestrator.event_bus.publish(
        {"honeypot_type": "smtp", "event_type": "smtp_connection", "data": {"password": Opaque(), "x": Opaque()}}
    )

    for role in ("admin", "viewer"):
        json.dumps(event_for_role(event, role))


def test_unicode_event_data_round_trips_through_storage_and_the_api():
    username = "pässwörd-密码-🔑-мир"
    payload = {"username": username, "password": "naïve=+@-", "ip": "192.0.2.90"}

    with TestClient(app) as client:
        orchestrator.event_bus.publish(
            {"honeypot_id": "unicode-check", "honeypot_type": "ssh", "event_type": "ssh_auth_attempt", "data": payload}
        )
        alerts = client.get("/alerts", params={"honeypot_id": "unicode-check"})
        credentials = client.get("/analytics/credentials", params={"limit": 100})

    assert alerts.headers["content-type"].startswith("application/json")
    assert alerts.json()["data"]["alerts"][0]["data"]["username"] == username
    assert alerts.json()["data"]["alerts"][0]["data"]["password"] == "naïve=+@-"
    assert username in {entry["username"] for entry in credentials.json()["data"]["credentials"]}
