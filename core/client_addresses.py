"""Detect a deployment that records its own gateway in place of client addresses.

A honeypot event is only as useful as its source address. Some container
platforms deliver every published-port connection from the gateway of the
container network, so each event would name the same private address. The
platform cannot see the original address in that case, but it can notice the
pattern and tell the operator.
"""

import socket
import struct
from pathlib import Path
from typing import Any, Mapping, Sequence, Tuple

ROUTE_TABLE = Path("/proc/net/route")
# Fewer connections than this say too little to call a pattern.
MINIMUM_CONNECTIONS = 10
WINDOW_HOURS = 24


def default_gateway(route_table: Path = ROUTE_TABLE) -> str | None:
    """Return the IPv4 default gateway of this host or container, if it has one.

    Reads the kernel routing table, which exists on Linux only. Any other
    platform, or a table without a default route, yields ``None``.
    """
    try:
        lines = route_table.read_text(encoding="ascii").splitlines()[1:]
    except (OSError, UnicodeError):
        return None
    for line in lines:
        fields = line.split()
        if len(fields) < 4 or fields[1] != "00000000":
            continue
        try:
            flags = int(fields[3], 16)
            gateway = socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
        except (ValueError, struct.error):
            continue
        # RTF_UP and RTF_GATEWAY.
        if flags & 0x3 == 0x3:
            return gateway
    return None


def assess(sources: Sequence[Mapping[str, Any]], gateway: str | None) -> Tuple[str, str]:
    """Return the state and detail of the client address check.

    ``sources`` lists the source addresses of the window with their event
    counts, most active first. It needs at most the two most active.
    """
    total = sum(int(source.get("event_count", 0)) for source in sources)
    if total == 0:
        return "healthy", f"No connections in the past {WINDOW_HOURS} hours to assess"
    only_gateway = gateway is not None and len(sources) == 1 and sources[0].get("ip") == gateway
    if only_gateway and total >= MINIMUM_CONNECTIONS:
        return (
            "degraded",
            f"Every connection in the past {WINDOW_HOURS} hours was recorded from the container gateway "
            f"{gateway}, so the host is probably replacing client addresses",
        )
    return "healthy", "Connections are recorded from more than the container gateway"
