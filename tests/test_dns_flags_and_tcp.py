"""Recursion-desired flag handling and the optional TCP listener of the DNS honeypot."""

import socket
import struct
import time
from unittest.mock import patch

import pytest

from core.orchestrator import DeploymentError, Orchestrator
from honeypots.dns_honeypot import app as dns_app
from honeypots.dns_honeypot.app import DNSHoneypot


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


def _query(flags=0x0100, name="example.com", query_type=1, identifier=0x1234):
    packet = struct.pack(">HHHHHH", identifier, flags, 1, 0, 0, 0)
    for label in name.split("."):
        packet += bytes([len(label)]) + label.encode()
    return packet + b"\x00" + struct.pack(">HH", query_type, 1)


def _flags(response):
    return struct.unpack(">H", response[2:4])[0]


def _wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


@pytest.fixture
def honeypot():
    started = []

    def start(**config):
        events = []
        port = _free_port()
        instance = DNSHoneypot({"id": "dns-flags", "type": "dns", "port": port, **config}, event_callback=events.append)
        instance.start()
        started.append(instance)
        time.sleep(0.2)
        return instance, port, events

    yield start
    for instance in started:
        instance.stop()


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


@pytest.mark.parametrize("query_flags,expected_rd", [(0x0100, 1), (0x0000, 0)])
def test_response_echoes_the_recursion_desired_flag(honeypot, query_flags, expected_rd):
    _, port, _ = honeypot()

    response = _udp_exchange(port, _query(flags=query_flags))
    flags = _flags(response)

    assert flags >> 15 == 1, "response bit"
    assert (flags >> 8) & 1 == expected_rd
    assert flags & 0xF == 0, "no error"
    assert response[:2] == b"\x12\x34"
    assert struct.unpack(">H", response[6:8])[0] >= 1, "has an answer"


def test_tcp_is_off_unless_the_asset_enables_it(honeypot):
    _, port, _ = honeypot()

    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
    assert _flags(_udp_exchange(port, _query())) >> 15 == 1


def test_tcp_listener_answers_on_the_same_port_and_records_the_client(honeypot):
    _, port, events = honeypot(tcp=True)

    over_tcp = _tcp_exchange(port, _query(name="tcp.example.org", identifier=0x4242))
    over_udp = _udp_exchange(port, _query(name="udp.example.org"))

    assert over_tcp[:2] == b"\x42\x42"
    assert (_flags(over_tcp) >> 8) & 1 == 1
    assert _flags(over_udp) >> 15 == 1
    assert _wait_for(lambda: sum(event["event_type"] == "dns_query" for event in events) == 2)
    queries = {event["data"]["domain"]: event for event in events if event["event_type"] == "dns_query"}
    assert queries["tcp.example.org"]["source_ip"] == "127.0.0.1"
    assert queries["tcp.example.org"]["source_port"] > 0
    assert queries["udp.example.org"]["source_ip"] == "127.0.0.1"


def test_stopping_releases_both_listeners(honeypot):
    instance, port, _ = honeypot(tcp=True)
    assert _tcp_exchange(port, _query())

    instance.stop()

    def released():
        try:
            with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                tcp.bind(("127.0.0.1", port))
                udp.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False

    assert _wait_for(released)


def test_silent_tcp_connections_are_closed_after_their_lifetime(honeypot):
    with patch.object(dns_app, "TCP_CONNECTION_SECONDS", 0.3):
        _, port, _ = honeypot(tcp=True)
        with socket.create_connection(("127.0.0.1", port), timeout=3) as idle:
            idle.settimeout(3)
            started = time.monotonic()
            assert idle.recv(16) == b"", "the server closes the connection"
            assert time.monotonic() - started < 2.5


def test_tcp_connections_beyond_the_limit_are_closed(honeypot):
    instance, port, _ = honeypot(tcp=True, max_connections=2)
    held = [socket.create_connection(("127.0.0.1", port), timeout=3) for _ in range(2)]
    try:
        assert _wait_for(lambda: len(instance.factory.connections) == 2)
        with socket.create_connection(("127.0.0.1", port), timeout=3) as extra:
            extra.settimeout(3)
            assert extra.recv(16) == b""
        # The held connections still work.
        packet = _query()
        held[0].sendall(struct.pack(">H", len(packet)) + packet)
        assert len(held[0].recv(2)) == 2
    finally:
        for connection in held:
            connection.close()


@pytest.mark.parametrize("value", ["yes", 1, "true", None])
def test_only_an_explicit_true_enables_tcp(value):
    assert DNSHoneypot({"id": "d", "type": "dns", "port": 5353, "tcp": value}).tcp_enabled is False
    assert DNSHoneypot({"id": "d", "type": "dns", "port": 5353, "tcp": True}).tcp_enabled is True


def test_tcp_listener_is_subject_to_published_range_and_conflict_checks():
    with patch.dict("os.environ", {"HONEYPOT_TCP_PORT_RANGE": "12000-12009", "HONEYPOT_UDP_PORT_RANGE": "12000-12009"}):
        orchestrator = Orchestrator()
        try:
            orchestrator._validate_additional_ports("dns", {"port": 12004}, "new")
            orchestrator._validate_additional_ports("dns", {"port": 12004, "tcp": True}, "new")
            with pytest.raises(DeploymentError, match="TCP port 5353 is not published"):
                orchestrator._validate_additional_ports("dns", {"port": 5353, "tcp": True}, "new")
            orchestrator.asset_manager.assets["http-1"] = {"type": "http", "config": {"port": 12004}}
            orchestrator.asset_manager.assets["dns-1"] = {"type": "dns", "config": {"port": 12006, "tcp": True}}
            with pytest.raises(DeploymentError, match="TCP port 12004 is already in use by asset http-1"):
                orchestrator._validate_additional_ports("dns", {"port": 12004, "tcp": True}, "new")
            with pytest.raises(DeploymentError, match="TCP port 12006 is already in use by asset dns-1"):
                orchestrator._check_port_conflict(12006, "new", "tcp")
            # Without TCP the DNS asset leaves the TCP port free for another asset.
            orchestrator.asset_manager.assets["dns-1"]["config"]["tcp"] = False
            orchestrator._check_port_conflict(12006, "new", "tcp")
        finally:
            orchestrator.asset_manager.assets.pop("http-1", None)
            orchestrator.asset_manager.assets.pop("dns-1", None)
            orchestrator.shutdown()
