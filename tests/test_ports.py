"""The shared port picker survives large blocks of ports it cannot bind."""

import socket

from tests import ports


def test_the_returned_port_binds_for_both_transports():
    port = ports.free_port_for_both_transports()

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
        udp.bind(("127.0.0.1", port))
        tcp.bind(("127.0.0.1", port))


def test_a_reserved_block_of_ports_is_skipped(monkeypatch):
    # Windows reserves contiguous blocks of TCP ports. Half of the candidate
    # range is far more than it reserves in practice.
    start, end = ports._CANDIDATE_RANGE
    reserved = range(start, (start + end) // 2)
    really_bindable = ports._bindable
    monkeypatch.setattr(ports, "_bindable", lambda port: port not in reserved and really_bindable(port))

    for _ in range(20):
        assert ports.free_port_for_both_transports() not in reserved


def test_a_port_held_by_a_listener_is_not_returned(monkeypatch):
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        taken = held.getsockname()[1]
        free = ports.free_port_for_both_transports()
        candidates = iter([taken, taken, free])
        monkeypatch.setattr(ports.random.SystemRandom, "randint", lambda self, low, high: next(candidates))

        assert ports.free_port_for_both_transports() == free
