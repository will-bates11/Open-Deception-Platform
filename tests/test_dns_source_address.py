"""DNS events must carry the address of the client that sent the query."""

import socket
import struct
import time
from unittest.mock import MagicMock

from twisted.names import server

from honeypots.dns_honeypot.app import CustomDNSServerFactory, DNSHoneypot


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _query_packet(name: str, query_type: int = 1) -> bytes:
    packet = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        packet += bytes([len(label)]) + label.encode()
    return packet + b"\x00" + struct.pack(">HH", query_type, 1)


def _wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_udp_query_records_client_address_and_port():
    events = []
    port = _free_udp_port()
    honeypot = DNSHoneypot({"id": "dns-source", "type": "dns", "port": port}, event_callback=events.append)
    honeypot.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            client.bind(("127.0.0.1", 0))
            client_port = client.getsockname()[1]
            long_label = "a" * 60
            client.sendto(_query_packet(f"{long_label}.tunnel.example"), ("127.0.0.1", port))
            assert client.recvfrom(4096)[0][:2] == b"\x12\x34"

        assert _wait_for(lambda: any(event["event_type"] == "dns_tunnel_suspected" for event in events))
    finally:
        honeypot.stop()

    by_type = {event["event_type"]: event for event in events}
    assert "connection_started" not in by_type
    assert honeypot.connections == []
    for event_type in ("dns_query", "dns_tunnel_suspected"):
        assert by_type[event_type]["source_ip"] == "127.0.0.1", event_type
        assert by_type[event_type]["source_port"] == client_port, event_type
    assert by_type["dns_query"]["data"]["source_ip"] == "127.0.0.1"


def test_stream_query_uses_connection_peer_and_resets_afterwards(monkeypatch):
    factory = CustomDNSServerFactory(MagicMock())
    seen = []
    monkeypatch.setattr(
        server.DNSServerFactory,
        "handleQuery",
        lambda self, message, protocol, address: seen.append(self.honeypot_resolver.current_peer),
    )
    protocol = MagicMock()
    protocol.transport.getPeer.return_value = MagicMock(host="198.51.100.7", port=4444)

    factory.handleQuery(MagicMock(), protocol, None)

    assert seen == [("198.51.100.7", 4444)]
    assert factory.honeypot_resolver.current_peer == ("", 0)
