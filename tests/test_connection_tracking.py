"""Connection tracking must reflect live connections for every honeypot type."""

import socket
import threading
import time

import pytest

from honeypots.base import BaseHoneypot
from honeypots.ftp_honeypot.app import FTPHoneypot
from honeypots.mysql_honeypot import MySQLHoneypot
from honeypots.smtp_honeypot import SMTPHoneypot
from honeypots.ssh_honeypot.app import SSHHoneypot
from honeypots.telnet_honeypot import TelnetHoneypot


class _Honeypot(BaseHoneypot):
    def start(self):
        self.status = "running"

    def stop(self):
        self.status = "stopped"

    def handle_connection(self, client_info):
        return self.add_connection(client_info)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def _read_banner(port: int) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.settimeout(3)
        return client.recv(200)


def test_connection_ids_stay_unique_after_removals():
    honeypot = _Honeypot({"id": "t", "type": "test", "port": 1})

    first = honeypot.add_connection({})
    second = honeypot.add_connection({})
    honeypot.remove_connection(first)
    third = honeypot.add_connection({})

    assert len({first, second, third}) == 3
    assert [connection["id"] for connection in honeypot.connections] == [second, third]


def test_close_connection_releases_by_session_and_emits_closed_event():
    events = []
    honeypot = _Honeypot({"id": "t", "type": "test", "port": 1}, event_callback=events.append)
    kept, released = {}, {}
    honeypot.add_connection(kept)
    honeypot.add_connection(released)

    honeypot.close_connection(released)
    honeypot.close_connection(released)
    honeypot.close_connection({})
    honeypot.close_connection(None)

    assert [connection["session_id"] for connection in honeypot.connections] == [kept["session_id"]]
    closed = [event for event in events if event["event_type"] == "connection_closed"]
    assert len(closed) == 1
    assert closed[0]["session_id"] == released["session_id"]


def test_concurrent_registration_is_consistent():
    honeypot = _Honeypot({"id": "t", "type": "test", "port": 1})

    def worker():
        for _ in range(200):
            honeypot.remove_connection(honeypot.add_connection({}))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert honeypot.connections == []
    assert honeypot._connection_sequence == 1600


def test_ftp_keeps_serving_after_more_sequential_clients_than_the_limit():
    port = _free_port()
    honeypot = FTPHoneypot({"id": "ftp-seq", "type": "ftp", "port": port, "host": "127.0.0.1", "max_connections": 5})
    honeypot.start()
    try:
        for _ in range(40):
            assert _read_banner(port).startswith(b"220"), "sequential client was refused"
        assert _wait_for(lambda: honeypot.connections == [])
    finally:
        honeypot.stop()


def test_ftp_rejects_only_clients_above_the_concurrent_limit():
    port = _free_port()
    honeypot = FTPHoneypot({"id": "ftp-con", "type": "ftp", "port": port, "host": "127.0.0.1", "max_connections": 2})
    honeypot.start()
    held = []
    try:
        for _ in range(2):
            client = socket.create_connection(("127.0.0.1", port), timeout=3)
            client.settimeout(3)
            assert client.recv(200).startswith(b"220")
            held.append(client)

        assert _read_banner(port).startswith(b"421")

        held.pop().close()
        assert _wait_for(lambda: len(honeypot.connections) == 1)
        assert _read_banner(port).startswith(b"220")
    finally:
        for client in held:
            client.close()
        honeypot.stop()


def test_ssh_releases_connections_when_clients_disconnect():
    port = _free_port()
    honeypot = SSHHoneypot({"id": "ssh-seq", "type": "ssh", "port": port, "host": "127.0.0.1", "max_connections": 3})
    honeypot.start()
    try:
        for _ in range(8):
            assert _read_banner(port).startswith(b"SSH-2.0-"), "sequential client was refused"
            assert _wait_for(lambda: honeypot.connections == [])
    finally:
        honeypot.stop()


@pytest.mark.parametrize(
    "honeypot_class,asset_type",
    [(TelnetHoneypot, "telnet"), (MySQLHoneypot, "mysql"), (SMTPHoneypot, "smtp")],
)
def test_reactor_honeypots_release_connections(honeypot_class, asset_type):
    events = []
    port = _free_port()
    honeypot = honeypot_class(
        {"id": f"{asset_type}-rel", "type": asset_type, "port": port}, event_callback=events.append
    )
    honeypot.start()
    try:
        assert _wait_for(lambda: _can_connect(port))
        for _ in range(5):
            with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
                client.settimeout(3)
                client.recv(64)
        assert _wait_for(lambda: honeypot.connections == [] and _count(events, "connection_closed") >= 5)
    finally:
        honeypot.stop()

    # Exactly one start and one end event per connection, sharing a session.
    # The readiness probe above adds connections of its own to the five clients.
    started = [event["session_id"] for event in events if event["event_type"] == "connection_started"]
    closed = [event["session_id"] for event in events if event["event_type"] == "connection_closed"]
    assert len(started) >= 5
    assert len(set(started)) == len(started)
    assert sorted(closed) == sorted(started)
    assert _count(events, f"{asset_type}_connection") == 0
    assert _count(events, f"{asset_type}_connection_lost") == 0
    for event in events:
        if event["event_type"] in ("connection_started", "connection_closed"):
            assert event["protocol"] == asset_type


def _can_connect(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def _count(events, event_type):
    return sum(1 for event in events if event["event_type"] == event_type)
