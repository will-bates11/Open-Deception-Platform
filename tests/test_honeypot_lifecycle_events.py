"""Start and stop events for every registered honeypot type."""

import socket
import time

import pytest

from honeypots.factory import HoneypotFactory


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


def _wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def _of_type(events, event_type):
    return [event for event in events if event["event_type"] == event_type]


@pytest.mark.parametrize("honeypot_type", sorted(HoneypotFactory._honeypot_classes))
def test_every_honeypot_type_records_its_start_and_stop(honeypot_type, tmp_path):
    events = []
    port = _free_port()
    config = {
        "id": f"lifecycle-{honeypot_type}",
        "type": honeypot_type,
        "port": port,
        "host": "127.0.0.1",
        "state_dir": str(tmp_path),
    }
    honeypot = HoneypotFactory().create_honeypot(config, event_callback=events.append)
    assert honeypot is not None

    honeypot.start()
    try:
        assert _wait_for(lambda: _of_type(events, "honeypot_started"))
    finally:
        honeypot.stop()
    assert _wait_for(lambda: _of_type(events, "honeypot_stopped"))

    started = _of_type(events, "honeypot_started")
    stopped = _of_type(events, "honeypot_stopped")
    assert len(started) == 1
    assert len(stopped) == 1
    assert started[0]["data"]["port"] == port
    assert started[0]["data"]["host"]
    assert started[0]["honeypot_id"] == config["id"]

    # Stopping a listener that is already stopped is not a second stop.
    honeypot.stop()
    assert len(_of_type(events, "honeypot_stopped")) == 1
