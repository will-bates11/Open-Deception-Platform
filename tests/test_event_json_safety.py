"""Events must stay JSON-serializable regardless of what a honeypot publishes."""

import json
import sqlite3
from datetime import datetime, timezone
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from twisted.mail import smtp

from api.app import _event_for_role, app, orchestrator
from core.event_bus import EventBus
from core.event_schema import json_safe, normalize_event
from honeypots.smtp_honeypot.app import CustomSMTP, CustomSMTPMessage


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
    orchestrator.event_bus.publish(
        {
            "honeypot_id": "json-safety",
            "honeypot_type": "smtp",
            "event_type": "smtp_connection_lost",
            "data": {"ip": "192.0.2.77", "sender": smtp.Address(b"a@b.c"), "extra": Opaque()},
        }
    )

    with TestClient(app) as client:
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
        json.dumps(_event_for_role(event, role))


def _smtp_protocol(events):
    honeypot = MagicMock()
    honeypot._get_current_timestamp.return_value = datetime(2026, 7, 15, tzinfo=timezone.utc)
    honeypot.log_event.side_effect = lambda event_type, data: events.append((event_type, data))
    protocol = CustomSMTP(honeypot)
    protocol.transport = MagicMock()
    protocol.transport.getPeer.return_value = MagicMock(host="192.0.2.10", port=54321)
    protocol.sendCode = MagicMock()
    protocol.connectionMade()
    return honeypot, protocol


def test_smtp_sender_and_recipients_are_recorded_as_strings():
    events = []
    honeypot, protocol = _smtp_protocol(events)

    origin = smtp.Address(b"attacker@example.org")
    protocol.validateFrom(None, origin)
    user = smtp.User(b"victim@example.net", None, protocol, origin)
    protocol.validateTo(user)
    protocol.connectionLost(None)

    event_type, data = events[-1]
    assert event_type == "smtp_connection_lost"
    assert data["sender"] == "attacker@example.org"
    assert data["recipients"] == ["victim@example.net"]
    json.dumps(data)
    assert data is not protocol.client_info


def test_smtp_message_event_keeps_envelope_and_does_not_mutate_client_info():
    events = []
    honeypot, protocol = _smtp_protocol(events)
    protocol.client_info["sender"] = "a@b.c"
    protocol.client_info["recipients"] = ["v@x.y"]
    message = CustomSMTPMessage(honeypot, protocol.client_info)

    message.lineReceived(b"Subject: hi")
    message.lineReceived(b"\xff body")
    message.eomReceived()

    event_type, data = events[-1]
    assert event_type == "smtp_message_received"
    assert data["sender"] == "a@b.c"
    assert data["recipients"] == ["v@x.y"]
    assert data["data"].startswith("Subject: hi\n")
    assert "data" not in protocol.client_info
