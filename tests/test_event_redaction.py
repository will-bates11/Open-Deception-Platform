"""Roles without credentials:read must never receive captured secrets."""

import json

import pytest
from fastapi.testclient import TestClient

from api.app import app, get_current_user, orchestrator
from api.redaction import REDACTED, event_for_role
from honeypots.ftp_honeypot.app import FTPHoneypot

SECRET = "S3cr3t-Hunter2-Value"

# Event shapes as emitted by each honeypot, with a secret placed in every
# attacker-controlled field.
EVENTS = [
    ("http", "http_post_data", {"ip": "192.0.2.9", "body": f"username=bob&password={SECRET}", "path": "/login"}),
    (
        "http",
        "http_request",
        {
            "ip": "192.0.2.9",
            "path": f"/api?token={SECRET}",
            "headers": {"Authorization": f"Basic {SECRET}", "Cookie": f"sid={SECRET}", "Host": "example"},
        },
    ),
    ("http", "attack_detected", {"ip": "192.0.2.9", "path": f"/x?p={SECRET}", "matched_pattern": SECRET}),
    ("ftp", "ftp_auth_attempt", {"ip": "192.0.2.9", "username": "root", "password": SECRET}),
    ("ftp", "ftp_command", {"ip": "192.0.2.9", "command": "SITE", "args": f"login {SECRET}"}),
    (
        "telnet",
        "telnet_command",
        {"ip": "192.0.2.9", "command_text": f"mysql -u root -p{SECRET}", "response_given": f"echo {SECRET}"},
    ),
    ("telnet", "telnet_suspicious_command", {"ip": "192.0.2.9", "command_text": f"curl -u a:{SECRET} http://x"}),
    ("mysql", "mysql_query", {"ip": "192.0.2.9", "query_text": f"SET PASSWORD = '{SECRET}'"}),
    ("mysql", "mysql_auth_attempt", {"ip": "192.0.2.9", "username": "root", "auth_data": SECRET}),
    ("smtp", "smtp_auth_attempt", {"ip": "192.0.2.9", "username": "admin", "password": SECRET}),
    ("smtp", "smtp_message_received", {"ip": "192.0.2.9", "sender": "a@b.c", "data": f"password is {SECRET}"}),
    ("ssh", "ssh_auth_attempt", {"ip": "192.0.2.9", "username": "root", "password": SECRET, "auth_type": "password"}),
]


def _set_role(role):
    async def current_user():
        return {"username": f"test-{role}", "role": role}

    app.dependency_overrides[get_current_user] = current_user


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def published():
    marker = "redaction-suite"
    orchestrator.start()
    for honeypot_type, event_type, data in EVENTS:
        orchestrator.event_bus.publish(
            {
                "honeypot_id": marker,
                "honeypot_type": honeypot_type,
                "event_type": event_type,
                "severity": "high",
                "data": data,
            }
        )
    return marker


@pytest.mark.parametrize("honeypot_type,event_type,data", EVENTS)
@pytest.mark.parametrize("role", ["viewer", None, "", "unknown-role", 7])
def test_no_secret_survives_redaction_for_unprivileged_roles(role, honeypot_type, event_type, data):
    event = {"honeypot_type": honeypot_type, "event_type": event_type, "data": data}

    assert SECRET not in json.dumps(event_for_role(event, role))


@pytest.mark.parametrize("honeypot_type,event_type,data", EVENTS)
def test_admin_receives_full_evidence(honeypot_type, event_type, data):
    event = {"honeypot_type": honeypot_type, "event_type": event_type, "data": data}

    assert event_for_role(event, "admin") is event


def test_redaction_keeps_triage_context():
    event = {
        "event_type": "http_request",
        "source_ip": "192.0.2.9",
        "data": {"path": f"/admin/login.php?pw={SECRET}", "method": "POST", "username": "root"},
    }

    redacted = event_for_role(event, "viewer")

    assert redacted["source_ip"] == "192.0.2.9"
    assert redacted["data"]["method"] == "POST"
    assert redacted["data"]["username"] == "root"
    assert redacted["data"]["path"] == f"/admin/login.php?{REDACTED}"
    assert event["data"]["path"].endswith(SECRET), "redaction must not modify the stored event"


def test_viewer_alert_listing_contains_no_secret(client, published):
    _set_role("viewer")

    response = client.get("/alerts", params={"honeypot_id": published, "limit": 100})

    assert response.status_code == 200
    assert len(response.json()["data"]["alerts"]) >= len(EVENTS)
    assert SECRET not in response.text


def test_viewer_dashboard_activity_contains_no_secret(client, published):
    _set_role("viewer")

    response = client.get("/dashboard/activity", params={"range": "1h"})

    assert response.status_code == 200
    assert response.json()["data"]["recent_high"]
    assert SECRET not in response.text


def test_admin_alert_listing_keeps_secret(client, published):
    _set_role("admin")

    response = client.get("/alerts", params={"honeypot_id": published, "limit": 100})

    assert SECRET in response.text


def test_ftp_command_event_does_not_repeat_the_password():
    events = []
    honeypot = FTPHoneypot({"id": "ftp-redact", "type": "ftp", "port": 1}, event_callback=events.append)

    class Socket:
        def __init__(self):
            self.inbound = [b"USER root\r\n", f"PASS {SECRET}\r\n".encode(), b"QUIT\r\n", b""]
            self.sent = b""

        def settimeout(self, _):
            pass

        def recv(self, _):
            return self.inbound.pop(0)

        def send(self, data):
            self.sent += data
            return len(data)

        sendall = send

    honeypot._handle_ftp_session(Socket(), {"ip": "192.0.2.9", "port": 1})

    commands = [event for event in events if event["event_type"] == "ftp_command"]
    assert [event["data"]["command"] for event in commands] == ["USER", "PASS", "QUIT"]
    assert SECRET not in json.dumps(commands)
    attempts = [event for event in events if event["event_type"] == "ftp_auth_attempt"]
    assert attempts[0]["data"]["password"] == SECRET
