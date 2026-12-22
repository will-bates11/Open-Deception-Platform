"""ANY queries, query types the honeypot does not know, and tunnel alert grouping."""

import socket
import struct
import time

import pytest

from honeypots.base import HoneypotStartError
from honeypots.dns_honeypot.app import DNSHoneypot, _detect_tunneling

ANY = 255
UNASSIGNED_TYPE = 65280


def _free_port():
    """Return a port number that is free for both UDP and TCP."""
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            port = udp.getsockname()[1]
            with socket.socket() as tcp:
                try:
                    tcp.bind(("127.0.0.1", port))
                except OSError:
                    continue
                return port
    raise RuntimeError("no port free for both transports")


def _query(name, query_type):
    packet = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        packet += bytes([len(label)]) + label.encode()
    return packet + b"\x00" + struct.pack(">HH", query_type, 1)


def _udp_exchange(port, packet):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.sendto(packet, ("127.0.0.1", port))
        return client.recvfrom(4096)[0]


def _tcp_exchange(port, packet):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.sendall(struct.pack(">H", len(packet)) + packet)
        length = struct.unpack(">H", client.recv(2))[0]
        data = b""
        while len(data) < length:
            data += client.recv(length - len(data))
        return data


def _wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def _response_code(response):
    return struct.unpack(">H", response[2:4])[0] & 0xF


def _answer_count(response):
    return struct.unpack(">H", response[6:8])[0]


def _of_type(events, event_type):
    return [event for event in events if event["event_type"] == event_type]


@pytest.fixture
def honeypot():
    events = []
    # A port can be taken between the probe and the listener binding it, so a
    # failed start is retried on another port.
    for attempt in range(5):
        port = _free_port()
        instance = DNSHoneypot(
            {"id": "dns-types", "type": "dns", "port": port, "tcp": True}, event_callback=events.append
        )
        try:
            instance.start()
            break
        except HoneypotStartError:
            instance.stop()
            if attempt == 4:
                raise
    time.sleep(0.2)
    events.clear()
    yield port, events
    instance.stop()


@pytest.mark.parametrize("exchange", [_udp_exchange, _tcp_exchange], ids=["udp", "tcp"])
def test_any_query_is_answered_and_recorded(honeypot, exchange):
    port, events = honeypot

    response = exchange(port, _query("corp.example", ANY))

    assert response[:2] == b"\x12\x34"
    assert _response_code(response) == 0
    assert _answer_count(response) == 3
    assert _wait_for(lambda: _of_type(events, "dns_query"))
    recorded = _of_type(events, "dns_query")
    assert len(recorded) == 1
    assert recorded[0]["data"]["query_type"] == "ANY"
    assert recorded[0]["data"]["query_type_id"] == ANY
    assert recorded[0]["data"]["domain"] == "corp.example"


@pytest.mark.parametrize("exchange", [_udp_exchange, _tcp_exchange], ids=["udp", "tcp"])
def test_unknown_query_type_is_recorded_and_gets_no_records(honeypot, exchange):
    port, events = honeypot

    response = exchange(port, _query("corp.example", UNASSIGNED_TYPE))

    assert _response_code(response) == 0
    assert _answer_count(response) == 0
    assert _wait_for(lambda: _of_type(events, "dns_query"))
    recorded = _of_type(events, "dns_query")
    assert len(recorded) == 1
    assert recorded[0]["data"]["query_type"] == f"UNKNOWN({UNASSIGNED_TYPE})"
    assert recorded[0]["data"]["query_type_id"] == UNASSIGNED_TYPE


def test_one_query_raises_one_tunnel_alert_listing_every_indicator(honeypot):
    port, events = honeypot
    label = "q7x2kd9fmz4wp8hv3tn6bj1ycr5gls0aeu"

    _udp_exchange(port, _query(f"{label}.corp.example", 1))

    assert _wait_for(lambda: _of_type(events, "dns_tunnel_suspected"))
    time.sleep(0.1)
    alerts = _of_type(events, "dns_tunnel_suspected")
    assert len(alerts) == 1
    data = alerts[0]["data"]
    assert len(data["indicators"]) == 2
    assert any("30 characters" in reason for reason in data["indicators"])
    assert any("entropy" in reason for reason in data["indicators"])
    assert data["reason"] == "; ".join(data["indicators"])
    assert data["entropy_score"] > 3.5


def test_service_labels_do_not_count_toward_depth():
    assert _detect_tunneling("_ldap._tcp.dc._msdcs.corp.example") == []
    assert _detect_tunneling("_kerberos._tcp.dc._msdcs.corp.example") == []


def test_deep_names_without_service_labels_are_still_flagged():
    detections = _detect_tunneling("a.b.c.d.corp.example")
    assert [detection["reason"] for detection in detections] == ["Domain depth exceeds 5 levels: 6 labels"]
