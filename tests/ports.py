"""Port selection shared by tests that bind real sockets."""

import random
import socket

# Above the ports that services usually listen on, so a pick rarely meets a
# real listener. A pick that does is rejected by the bind check.
_CANDIDATE_RANGE = (20000, 60999)
_ATTEMPTS = 200


def _bindable(port: int) -> bool:
    """Return whether the port can be bound for TCP and UDP on the loopback interface."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
            udp.bind(("127.0.0.1", port))
            tcp.bind(("127.0.0.1", port))
    except OSError:
        return False
    return True


def free_port_for_both_transports() -> int:
    """Return a port number that is free for both UDP and TCP.

    Candidates are drawn at random. Asking the operating system for a UDP port
    and then trying the same number for TCP is not reliable on Windows: it
    hands out UDP ports in sequence and reserves TCP ports in contiguous blocks
    of hundreds (for Hyper-V and WSL), so every try of a short loop can land
    in one reserved block.
    """
    picker = random.SystemRandom()
    for _ in range(_ATTEMPTS):
        port = picker.randint(*_CANDIDATE_RANGE)
        if _bindable(port):
            return port
    raise RuntimeError("no port free for both transports")
