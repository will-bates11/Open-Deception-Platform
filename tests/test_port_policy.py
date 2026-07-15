import socket
from unittest.mock import patch

import pytest

from core.orchestrator import ConfigurationError, DeploymentError, Orchestrator


@pytest.fixture
def bounded_orchestrator():
    with patch.dict(
        "os.environ",
        {
            "HONEYPOT_TCP_PORT_RANGE": "12000-12009",
            "HONEYPOT_UDP_PORT_RANGE": "13000-13009",
        },
    ):
        orchestrator = Orchestrator()
        try:
            yield orchestrator
        finally:
            orchestrator.shutdown()


def test_invalid_published_range_fails_startup():
    with patch.dict("os.environ", {"HONEYPOT_TCP_PORT_RANGE": "12009-12000"}):
        with pytest.raises(ConfigurationError, match="START <= END"):
            Orchestrator()


def test_default_and_configured_ports_are_allowed(bounded_orchestrator):
    bounded_orchestrator._validate_published_port(8080, "tcp")
    bounded_orchestrator._validate_published_port(5353, "udp")
    bounded_orchestrator._validate_published_port(12005, "tcp")
    bounded_orchestrator._validate_published_port(13005, "udp")


@pytest.mark.parametrize(
    ("port", "protocol"),
    [
        (13005, "tcp"),
        (12005, "udp"),
        (9999, "tcp"),
        (9999, "udp"),
    ],
)
def test_unpublished_ports_are_rejected(bounded_orchestrator, port, protocol):
    with pytest.raises(DeploymentError, match="not published"):
        bounded_orchestrator._validate_published_port(port, protocol)


def test_asset_collision_is_protocol_aware(bounded_orchestrator):
    bounded_orchestrator.asset_manager.assets["tcp-asset"] = {
        "id": "tcp-asset",
        "type": "http",
        "config": {"port": 12000},
    }

    with pytest.raises(DeploymentError, match="TCP port 12000"):
        bounded_orchestrator._check_port_conflict(12000, "new-tcp", "tcp")

    bounded_orchestrator._check_port_conflict(12000, "new-udp", "udp")


def test_host_socket_collision_is_rejected():
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    port = blocker.getsockname()[1]
    try:
        with pytest.raises(DeploymentError, match=f"TCP port {port} is unavailable"):
            Orchestrator._check_socket_available("127.0.0.1", port, "tcp")
    finally:
        blocker.close()


def test_tcp_preflight_matches_listener_reuse_policy():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.listen()

    client = socket.create_connection(("127.0.0.1", port))
    accepted, _ = listener.accept()
    listener.close()
    client.close()
    accepted.close()

    Orchestrator._check_socket_available("127.0.0.1", port, "tcp")
