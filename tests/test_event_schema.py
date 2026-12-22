"""Canonical event schema coverage across protocols and storage generations."""

import json
import sqlite3

import pytest

from core.event_bus import EventBus
from core.event_schema import CANONICAL_EVENT_FIELDS, normalize_event
from honeypots.base import BaseHoneypot

PROTOCOL_EVENTS = {
    "dns": {
        "connection_started",
        "connection_closed",
        "config_updated",
        "dns_query",
        "dns_tunnel_suspected",
        "honeypot_started",
        "honeypot_stopped",
    },
    "ftp": {
        "connection_started",
        "connection_closed",
        "config_updated",
        "ftp_auth_attempt",
        "ftp_command",
        "ftp_directory_access",
        "ftp_directory_listing",
        "ftp_file_download",
        "ftp_file_upload",
        "honeypot_started",
        "honeypot_stopped",
    },
    "http": {
        "connection_started",
        "connection_closed",
        "config_updated",
        "attack_detected",
        "honeypot_started",
        "honeypot_stopped",
        "http_post_data",
        "http_request",
        "scanner_detected",
    },
    "mysql": {
        "connection_started",
        "connection_closed",
        "config_updated",
        "mysql_attack_detected",
        "honeypot_started",
        "honeypot_stopped",
        "mysql_auth_success",
        "mysql_login_attempt",
        "mysql_query",
    },
    "smtp": {
        "connection_started",
        "connection_closed",
        "config_updated",
        "honeypot_started",
        "honeypot_stopped",
        "smtp_auth_attempt",
        "smtp_message_received",
    },
    "ssh": {
        "connection_started",
        "connection_closed",
        "config_updated",
        "honeypot_started",
        "honeypot_stopped",
        "ssh_auth_attempt",
    },
    "telnet": {
        "connection_started",
        "connection_closed",
        "config_updated",
        "honeypot_started",
        "honeypot_stopped",
        "telnet_auth_success",
        "telnet_command",
        "telnet_login_attempt",
        "telnet_suspicious_command",
    },
}


class SchemaHoneypot(BaseHoneypot):
    def start(self):
        pass

    def stop(self):
        pass

    def handle_connection(self, client_info):
        pass


@pytest.mark.parametrize(
    ("protocol", "event_type"),
    [(protocol, event_type) for protocol, event_types in PROTOCOL_EVENTS.items() for event_type in event_types],
)
def test_every_protocol_event_type_has_canonical_fields(protocol, event_type):
    events = []
    honeypot = SchemaHoneypot({"id": "schema-test", "type": protocol, "port": 1}, events.append)
    honeypot.log_event(event_type, {"ip": "198.51.100.20", "port": 4242, "session_id": "session-1"})

    event = events[0]
    assert all(field in event for field in CANONICAL_EVENT_FIELDS)
    assert event["protocol"] == protocol
    assert event["honeypot_type"] == protocol
    assert event["event_type"] == event_type
    assert event["source_ip"] == "198.51.100.20"
    assert event["source_port"] == 4242
    assert event["session_id"] == "session-1"


@pytest.mark.parametrize(
    ("payload", "expected_ip", "expected_port"),
    [
        ({"source_ip": "192.0.2.10", "source_port": 1234}, "192.0.2.10", 1234),
        ({"ip": "2001:0db8::1", "port": "443"}, "2001:db8::1", 443),
        ({"ip": "::ffff:192.0.2.11", "port": 8080}, "192.0.2.11", 8080),
        ({"client_info": {"ip": "198.51.100.4", "port": 2222}}, "198.51.100.4", 2222),
        ({"client_address": ["203.0.113.8", 5353]}, "203.0.113.8", 5353),
        ({"ip": "not-an-address", "port": 99999}, "", None),
        ({}, "", None),
    ],
)
def test_protocol_payload_address_shapes(payload, expected_ip, expected_port):
    event = normalize_event({"honeypot_type": "http", "event_type": "http_request", "data": payload})
    assert event["source_ip"] == expected_ip
    assert event["source_port"] == expected_port


def test_trusted_proxy_chain_selects_nearest_untrusted_client():
    bus = EventBus(trusted_proxy_cidrs=["10.0.0.0/8"])
    event = bus.publish(
        {
            "honeypot_type": "http",
            "event_type": "http_request",
            "data": {
                "ip": "10.0.0.2",
                "port": 51000,
                "headers": {"X-Forwarded-For": "198.51.100.9, 10.0.0.3"},
            },
        }
    )
    assert event["source_ip"] == "198.51.100.9"
    assert event["source_port"] is None


def test_rfc_forwarded_ipv6_address_and_port_are_normalized():
    bus = EventBus(trusted_proxy_cidrs=["2001:db8:ffff::/48"])
    event = bus.publish(
        {
            "honeypot_type": "http",
            "event_type": "http_request",
            "data": {
                "ip": "2001:db8:ffff::1",
                "port": 51000,
                "headers": {"Forwarded": 'for="[2001:db8::5]:8443";proto=https'},
            },
        }
    )
    assert event["source_ip"] == "2001:db8::5"
    assert event["source_port"] == 8443


def test_untrusted_peer_cannot_spoof_forwarded_address():
    bus = EventBus(trusted_proxy_cidrs=["10.0.0.0/8"])
    event = bus.publish(
        {
            "honeypot_type": "http",
            "event_type": "http_request",
            "data": {
                "ip": "203.0.113.10",
                "port": 51000,
                "headers": {"X-Forwarded-For": "198.51.100.9"},
            },
        }
    )
    assert event["source_ip"] == "203.0.113.10"
    assert event["source_port"] == 51000


def test_ipv6_filters_use_canonical_address_form():
    bus = EventBus()
    bus.publish(
        {
            "honeypot_type": "ssh",
            "event_type": "ssh_auth_attempt",
            "source_ip": "2001:0db8:0000:0000:0000:0000:0000:0009",
        }
    )
    events = bus.get_events(source_ip="2001:db8::9")
    assert len(events) == 1
    assert events[0]["source_ip"] == "2001:db8::9"
    assert bus.count_events(source_ip="2001:0db8::9") == 1
    assert bus.get_events(source_ip="invalid") == []
    assert bus.count_events(source_ip="invalid") == 0


def test_protocol_and_source_port_filters_use_canonical_fields():
    bus = EventBus()
    bus.publish(
        {
            "honeypot_type": "http",
            "event_type": "http_request",
            "data": {"ip": "192.0.2.4", "port": 54321},
        }
    )
    bus.publish(
        {
            "honeypot_type": "ssh",
            "event_type": "ssh_auth_attempt",
            "data": {"ip": "192.0.2.5", "port": 54322},
        }
    )
    events = bus.get_events(protocol="http", source_port=54321)
    assert len(events) == 1
    assert events[0]["protocol"] == "http"
    assert events[0]["source_port"] == 54321
    assert bus.count_events(protocol="ssh", source_port=54322) == 1


def test_legacy_database_rows_are_migrated_and_filterable(tmp_path):
    db_path = tmp_path / "legacy-events.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            honeypot_id TEXT,
            honeypot_type TEXT,
            event_type TEXT,
            severity TEXT,
            source_ip TEXT,
            session_id TEXT,
            data TEXT
        )"""
    )
    conn.execute(
        """INSERT INTO events
           (timestamp, honeypot_id, honeypot_type, event_type, severity, source_ip, session_id, data)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            "2026-01-02T03:04:05Z",
            "legacy-http",
            "http",
            "http_request",
            "low",
            "",
            "",
            json.dumps({"ip": "192.0.2.55", "port": 4567, "session_id": "legacy-session"}),
        ),
    )
    conn.commit()
    conn.close()

    bus = EventBus(db_path=str(db_path))
    events = bus.get_events(source_ip="192.0.2.55")
    assert len(events) == 1
    assert events[0]["protocol"] == "http"
    assert events[0]["source_ip"] == "192.0.2.55"
    assert events[0]["source_port"] == 4567
    assert events[0]["session_id"] == "legacy-session"

    conn = sqlite3.connect(db_path)
    columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
    row = conn.execute("SELECT protocol, source_ip, source_port, session_id FROM events").fetchone()
    conn.close()
    bus.close()
    assert {"protocol", "source_port"}.issubset(columns)
    assert row == ("http", "192.0.2.55", 4567, "legacy-session")


def test_malformed_legacy_timestamp_does_not_disable_storage(tmp_path):
    db_path = tmp_path / "malformed-events.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            honeypot_id TEXT,
            honeypot_type TEXT,
            event_type TEXT,
            severity TEXT,
            source_ip TEXT,
            session_id TEXT,
            data TEXT
        )"""
    )
    conn.execute(
        """INSERT INTO events
           (timestamp, honeypot_type, event_type, severity, source_ip, session_id, data)
           VALUES ('not-a-time', 'smtp', 'smtp_connection', 'low', '', '', '{broken')"""
    )
    conn.commit()
    conn.close()

    bus = EventBus(db_path=str(db_path))
    assert bus.has_persistent_storage
    event = bus.get_events(time_from="1969-01-01T00:00:00+00:00")[0]
    assert event["timestamp"] == "1970-01-01T00:00:00+00:00"
    assert event["source_ip"] == ""
    assert event["source_port"] is None
    bus.close()
