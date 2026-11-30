"""Canonical event schema and protocol payload normalization."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence

CANONICAL_EVENT_FIELDS = (
    "timestamp",
    "protocol",
    "event_type",
    "severity",
    "source_ip",
    "source_port",
    "session_id",
)
SEVERITIES = frozenset({"low", "medium", "high", "critical"})
_MAX_JSON_DEPTH = 32


def json_safe(value: Any, _depth: int = 0) -> Any:
    """Return a detached copy of ``value`` built only from JSON-native types.

    Honeypot payloads originate from protocol libraries and may carry arbitrary
    objects. Events are persisted, streamed, and returned by the API as JSON, so
    anything that is not JSON-native is replaced by its string form here rather
    than failing later in a shared code path. The copy also detaches the event
    from dictionaries the honeypot keeps mutating after publication.
    """
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else str(value)
    if _depth >= _MAX_JSON_DEPTH:
        return str(value)
    if isinstance(value, Mapping):
        return {str(key): json_safe(item, _depth + 1) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [json_safe(item, _depth + 1) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def normalize_ip(value: Any) -> str:
    """Return a canonical IP address string or an empty string."""
    return _address(value)[0]


def parse_trusted_proxies(values: Iterable[str]) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse explicit trusted proxy addresses or networks."""
    networks = []
    for raw_value in values:
        value = raw_value.strip()
        if value:
            networks.append(ipaddress.ip_network(value, strict=False))
    return tuple(networks)


def _normalize_timestamp(value: Any) -> str:
    if value in (None, ""):
        parsed = datetime.now(timezone.utc)
    elif isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    else:
        raise ValueError("event timestamp must be an ISO8601 string or datetime")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _normalize_port(value: Any) -> int | None:
    if isinstance(value, bool) or value in (None, ""):
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _address(value: Any) -> tuple[str, int | None]:
    if isinstance(value, Mapping):
        address, embedded_port = _address(value.get("host") or value.get("ip") or value.get("address"))
        return address, _normalize_port(value.get("port")) or embedded_port
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        if not value:
            return "", None
        address, embedded_port = _address(value[0])
        return address, _normalize_port(value[1]) if len(value) > 1 else embedded_port
    if not isinstance(value, str):
        return "", None

    text = value.strip().strip('"').strip("'")
    if text.lower().startswith("for="):
        text = text[4:].strip().strip('"').strip("'")
    if not text or text.lower() == "unknown" or text.startswith("_"):
        return "", None

    port = None
    if text.startswith("[") and "]" in text:
        address_text, _, suffix = text[1:].partition("]")
        if suffix.startswith(":"):
            port = _normalize_port(suffix[1:])
        text = address_text
    elif text.count(":") == 1:
        possible_address, possible_port = text.rsplit(":", 1)
        if _normalize_port(possible_port) is not None:
            text = possible_address
            port = int(possible_port)

    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return "", None
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
        return str(parsed.ipv4_mapped), port
    return str(parsed), port


def _source_from_payload(event: Mapping[str, Any], data: Mapping[str, Any]) -> tuple[str, int | None]:
    candidates: list[tuple[Any, Any]] = [
        (event.get("source_ip"), event.get("source_port")),
        (data.get("source_ip"), data.get("source_port")),
        (data.get("client_ip"), data.get("client_port")),
        (data.get("remote_ip"), data.get("remote_port")),
        (data.get("ip"), data.get("port")),
        (data.get("client_address"), None),
        (data.get("remote_address"), None),
    ]
    nested = data.get("client_info")
    if isinstance(nested, Mapping):
        candidates.extend(
            [
                (nested.get("source_ip"), nested.get("source_port")),
                (nested.get("ip"), nested.get("port")),
                (nested.get("host"), nested.get("port")),
            ]
        )

    for raw_address, raw_port in candidates:
        address, embedded_port = _address(raw_address)
        if address:
            return address, _normalize_port(raw_port) or embedded_port
    return "", None


def _forwarded_addresses(data: Mapping[str, Any]) -> list[tuple[str, int | None]]:
    headers = data.get("headers")
    if not isinstance(headers, Mapping):
        return []
    normalized_headers = {str(key).lower(): value for key, value in headers.items()}
    values: list[str] = []
    forwarded = normalized_headers.get("forwarded")
    if isinstance(forwarded, str):
        for entry in forwarded.split(","):
            match = re.search(r"(?:^|;)\s*for=([^;]+)", entry, flags=re.IGNORECASE)
            if match:
                values.append(match.group(1))
    x_forwarded_for = normalized_headers.get("x-forwarded-for")
    if isinstance(x_forwarded_for, str):
        values.extend(part.strip() for part in x_forwarded_for.split(","))
    return [address for value in values if (address := _address(value))[0]]


def _is_trusted(address: str, trusted_proxies: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    if not address:
        return False
    parsed = ipaddress.ip_address(address)
    return any(parsed.version == network.version and parsed in network for network in trusted_proxies)


def _proxy_aware_source(
    peer: tuple[str, int | None],
    data: Mapping[str, Any],
    trusted_proxies: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> tuple[str, int | None]:
    if not trusted_proxies or not _is_trusted(peer[0], trusted_proxies):
        return peer
    forwarded = _forwarded_addresses(data)
    for address in reversed(forwarded):
        if not _is_trusted(address[0], trusted_proxies):
            return address
    return forwarded[0] if forwarded else peer


def normalize_event(
    event: Mapping[str, Any],
    *,
    trusted_proxies: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network] = (),
) -> dict[str, Any]:
    """Return an event with canonical, validated top-level fields."""
    raw_data = event.get("data")
    data = json_safe(raw_data) if isinstance(raw_data, Mapping) else {}
    source_ip, source_port = _proxy_aware_source(_source_from_payload(event, data), data, trusted_proxies)
    protocol = str(event.get("protocol") or event.get("honeypot_type") or data.get("protocol") or "").strip().lower()
    severity = str(event.get("severity") or "low").strip().lower()
    if severity not in SEVERITIES:
        severity = "low"

    normalized = {str(key): json_safe(item) for key, item in event.items()}
    normalized.update(
        {
            "timestamp": _normalize_timestamp(event.get("timestamp")),
            "protocol": protocol,
            "honeypot_type": protocol,
            "event_type": str(event.get("event_type") or "").strip().lower(),
            "severity": severity,
            "source_ip": source_ip,
            "source_port": source_port,
            "session_id": str(event.get("session_id") or data.get("session_id") or ""),
            "data": data,
        }
    )
    return normalized
