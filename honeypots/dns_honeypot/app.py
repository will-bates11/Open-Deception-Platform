import ipaddress
import math
from collections import Counter
from datetime import UTC
from typing import Any, Dict

from twisted.internet import defer, reactor
from twisted.names import common, dns, server

from core.reactor_manager import ensure_reactor_running
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

# Mapping from DNS query type integer to human-readable string
QUERY_TYPE_MAP: Dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}


def _calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per character) for the given text."""
    if not text:
        return 0.0
    counter = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counter.values())


def _decode_domain(name_bytes) -> str:
    """Decode a domain name from bytes, handling both bytes and str inputs."""
    if isinstance(name_bytes, bytes):
        return name_bytes.decode("utf-8", errors="replace")
    return str(name_bytes)


def _detect_tunneling(domain: str) -> list:
    """Detect DNS tunneling indicators in a domain name.

    Returns a list of detection dicts, each containing 'reason' and optionally
    'entropy_score'.
    """
    detections = []
    labels = domain.rstrip(".").split(".")

    # Check for long subdomain labels (> 30 characters)
    for label in labels:
        if len(label) > 30:
            detections.append(
                {
                    "reason": f"Subdomain label exceeds 30 characters: '{label}' ({len(label)} chars)",
                }
            )
            break  # One detection per category is sufficient

    # Underscore labels name a service or protocol (RFC 2782, for example
    # _ldap._tcp.dc._msdcs.corp.example). They are fixed, well-known tokens that
    # carry no encoded data, so the depth and entropy rules leave them out.
    data_labels = [label for label in labels if not label.startswith("_")]

    # Check domain depth > 5 levels
    depth = len(data_labels)
    if depth > 5:
        detections.append(
            {
                "reason": f"Domain depth exceeds 5 levels: {depth} labels",
            }
        )

    # Check high entropy in subdomain portion (everything except the last two labels)
    if len(data_labels) > 2:
        subdomain = ".".join(data_labels[:-2])
        entropy = _calculate_entropy(subdomain)
        if entropy > 3.5:
            detections.append(
                {
                    "reason": f"High entropy in subdomain ({entropy:.2f} bits/char, threshold 3.5)",
                    "entropy_score": round(entropy, 4),
                }
            )

    return detections


# Longest time a DNS over TCP connection is kept open.
TCP_CONNECTION_SECONDS = 15

DEFAULT_ANSWER_ADDRESS = "10.20.30.40"
DEFAULT_ANSWER_ADDRESS_V6 = "fd00:10:20:30::40"
DEFAULT_VERSION_STRING = "9.18.18-0ubuntu0.22.04.2-Ubuntu"


def _zone(query_name: bytes) -> bytes:
    """Return the last two labels of a query name, used as the answering zone."""
    labels = [label for label in query_name.rstrip(b".").split(b".") if label]
    return b".".join(labels[-2:]) if labels else b"localdomain"


def _build_response(
    query_name,
    query_type_id,
    answer_address: str = DEFAULT_ANSWER_ADDRESS,
    answer_address_v6: str = DEFAULT_ANSWER_ADDRESS_V6,
    version_string: str = DEFAULT_VERSION_STRING,
):
    """Build a DNS response based on the query type.

    Returns the RRHeaders that answer the given query type. Names in MX and NS
    answers are derived from the queried zone, so answers look like they come
    from that zone's own servers. An ANY query gets the address, name server,
    and mail records together. A type the honeypot does not know gets no
    records, which a client reads as the name existing without data of that type.
    """
    if query_type_id == dns.ALL_RECORDS:
        return [
            header
            for record_type in (dns.A, dns.NS, dns.MX)
            for header in _build_response(query_name, record_type, answer_address, answer_address_v6, version_string)
        ]
    if query_type_id not in QUERY_TYPE_MAP:
        return []
    zone = _zone(query_name)
    if query_type_id == dns.AAAA:
        payload: Any = dns.Record_AAAA(address=answer_address_v6)
        record_type = dns.AAAA
    elif query_type_id == dns.MX:
        payload = dns.Record_MX(preference=10, name=b"mail." + zone)
        record_type = dns.MX
    elif query_type_id == dns.TXT:
        if query_name.rstrip(b".").lower() == b"version.bind":
            payload = dns.Record_TXT(version_string.encode("ascii", errors="replace"))
        else:
            payload = dns.Record_TXT(b"v=spf1 mx -all")
        record_type = dns.TXT
    elif query_type_id == dns.NS:
        payload = dns.Record_NS(name=b"ns1." + zone)
        record_type = dns.NS
    else:
        # Default: A record (covers A, CNAME, SOA, PTR, and SRV)
        payload = dns.Record_A(address=answer_address)
        record_type = dns.A
    return [dns.RRHeader(name=query_name, type=record_type, cls=dns.IN, ttl=60, payload=payload)]


class CustomDNSResolver(common.ResolverBase):
    """Server-side DNS resolver for the honeypot.

    Inherits from common.ResolverBase (the correct server-side interface) rather
    than client.Resolver (which is for making outbound queries and sets up an
    unwanted UDP client socket on initialisation).
    """

    def __init__(self, honeypot: "DNSHoneypot"):
        super().__init__()
        self.honeypot = honeypot
        # Peer of the query being resolved. A resolver has no transport, so the
        # server factory records the peer here before it dispatches the query.
        self.current_peer = ("", 0)

    def query(self, query, timeout=None):
        """Handle DNS query with enriched logging and tunneling detection.

        Returns a Deferred that resolves to (answers, authority, additional)
        as required by the server.DNSServerFactory resolver interface.
        """
        # Extract domain name (query.name.name is bytes in Twisted)
        domain = _decode_domain(query.name.name)

        # Map query type integer to string
        query_type_id = query.type
        query_type = QUERY_TYPE_MAP.get(query_type_id, f"UNKNOWN({query_type_id})")

        source_ip, source_port = self.current_peer

        # Build enriched event data
        event_data = {
            "domain": domain,
            "query_type": query_type,
            "query_type_id": query_type_id,
            "source_ip": source_ip,
            "source_port": source_port,
            "timestamp": self.honeypot._get_current_timestamp().isoformat(),
        }

        # Log the connection and dns_query event
        self.honeypot.handle_connection(event_data)

        # One alert per query, however many indicators it matched, so a single
        # query is not counted several times among the high severity events.
        tunneling_indicators = _detect_tunneling(domain)
        if tunneling_indicators:
            reasons = [indicator["reason"] for indicator in tunneling_indicators]
            tunnel_data = {
                "domain": domain,
                "reason": "; ".join(reasons),
                "indicators": reasons,
                "source_ip": source_ip,
                "source_port": source_port,
            }
            for indicator in tunneling_indicators:
                if "entropy_score" in indicator:
                    tunnel_data["entropy_score"] = indicator["entropy_score"]
            self.honeypot.log_event("dns_tunnel_suspected", tunnel_data)

        # Return a type-appropriate fake response wrapped in a Deferred
        answers = _build_response(
            query.name.name,
            query_type_id,
            getattr(self.honeypot, "answer_address", DEFAULT_ANSWER_ADDRESS),
            getattr(self.honeypot, "answer_address_v6", DEFAULT_ANSWER_ADDRESS_V6),
            getattr(self.honeypot, "version_string", DEFAULT_VERSION_STRING),
        )
        return defer.succeed((answers, [], []))


class CustomDNSServerFactory(server.DNSServerFactory):
    """Custom DNS server factory for the honeypot."""

    def __init__(self, honeypot: "DNSHoneypot"):
        self.honeypot_resolver = CustomDNSResolver(honeypot)
        super().__init__(clients=[self.honeypot_resolver])
        # The resolver chain the base class builds dispatches by record type and
        # fails for ANY and for types it has no lookup method for, before the
        # honeypot sees the query. Every query goes to the honeypot directly.
        self.resolver = self.honeypot_resolver
        self.honeypot = honeypot

    def handleQuery(self, message, protocol, address):
        """Record the client address for the resolver, then answer the query.

        ``address`` is the UDP peer. It is ``None`` for stream transports, where
        the peer comes from the connection instead. Resolution is synchronous on
        the reactor thread, so the recorded peer cannot be observed by another
        query.
        """
        peer = ("", 0)
        if address:
            peer = (str(address[0]), int(address[1]))
        else:
            try:
                transport_peer = protocol.transport.getPeer()
                peer = (str(transport_peer.host), int(transport_peer.port))
            except Exception:
                self.honeypot.logger.debug("DNS query without a resolvable peer address")
        self.honeypot_resolver.current_peer = peer
        try:
            return super().handleQuery(message, protocol, address)
        finally:
            self.honeypot_resolver.current_peer = ("", 0)

    def _responseFromMessage(self, message, *args, **kwargs):
        """Build the response and copy the query's recursion-desired flag.

        A DNS server returns RD as it was sent. A response that always clears
        it is a fingerprint that resolver identification tools check.
        """
        response = super()._responseFromMessage(message, *args, **kwargs)
        response.recDes = message.recDes
        return response

    def connectionMade(self, protocol):
        """Bound the number and the lifetime of stream connections."""
        super().connectionMade(protocol)
        if len(self.connections) > self.honeypot.max_tcp_connections:
            protocol.transport.loseConnection()
            return
        # A stream client that stays silent would otherwise hold its slot.
        protocol._lifetime = reactor.callLater(TCP_CONNECTION_SECONDS, protocol.transport.loseConnection)

    def connectionLost(self, protocol):
        timer = getattr(protocol, "_lifetime", None)
        if timer is not None and timer.active():
            timer.cancel()
        super().connectionLost(protocol)


class DNSHoneypot(BaseHoneypot):
    """DNS honeypot implementation."""

    def __init__(self, config: Dict[str, Any], **kwargs):
        super().__init__(config, **kwargs)
        self.port = config.get("port", 5353)
        self.answer_address = self._address(config.get("answer_address"), 4, DEFAULT_ANSWER_ADDRESS)
        self.answer_address_v6 = self._address(config.get("answer_address_v6"), 6, DEFAULT_ANSWER_ADDRESS_V6)
        self.version_string = str(config.get("version_string") or DEFAULT_VERSION_STRING)[:100]
        self.factory = None
        self._udp_port = None
        # DNS over TCP on the same port number, as real servers offer for
        # large answers and zone transfers. Off unless the asset enables it.
        self.tcp_enabled = config.get("tcp") is True
        try:
            self.max_tcp_connections = max(1, min(int(config.get("max_connections", 50)), 500))
        except (TypeError, ValueError):
            self.max_tcp_connections = 50
        self._tcp_port = None

    @staticmethod
    def _address(value: Any, version: int, default: str) -> str:
        """Return a configured answer address when it is a valid IP of the given version."""
        try:
            parsed = ipaddress.ip_address(str(value))
        except ValueError:
            return default
        return str(parsed) if parsed.version == version else default

    def start(self) -> None:
        """Start the DNS honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")

            # Create factory and wrap in UDP datagram protocol
            self.factory = CustomDNSServerFactory(self)
            udp_protocol = dns.DNSDatagramProtocol(controller=self.factory)
            self._udp_port = reactor.listenUDP(self.port, udp_protocol)
            if self.tcp_enabled:
                self._tcp_port = reactor.listenTCP(self.port, self.factory)

            ensure_reactor_running()

            self.status = "running"
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"DNS honeypot started on port {self.port}")
            self.log_event("honeypot_started", {"host": "0.0.0.0", "port": self.port, "tcp": self.tcp_enabled})

        except Exception as e:
            self.logger.error(f"Failed to start DNS honeypot: {e}")
            raise HoneypotStartError(f"Failed to start DNS honeypot: {e}")

    def stop(self) -> None:
        """Stop the DNS honeypot."""
        try:
            was_running = self.status == "running"
            if self._udp_port is not None:
                try:
                    reactor.callFromThread(self._udp_port.stopListening)
                except Exception:
                    pass
                self._udp_port = None
            if self._tcp_port is not None:
                try:
                    reactor.callFromThread(self._tcp_port.stopListening)
                except Exception:
                    pass
                self._tcp_port = None
            self.status = "stopped"
            self.logger.info("DNS honeypot stopped")
            if was_running:
                self.log_event("honeypot_stopped", {})

        except Exception as e:
            self.logger.error(f"Failed to stop DNS honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop DNS honeypot: {e}")

    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Record a DNS query.

        A datagram query is a single exchange, not a connection, so nothing is
        added to the live connection list. Each query still gets a session ID.
        """
        client_info["session_id"] = self._generate_session_id()
        self.log_event("dns_query", client_info)

    def _get_current_timestamp(self):
        """Get current timestamp."""
        from datetime import datetime

        return datetime.now(UTC)

    def validate_config(self) -> bool:
        """Validate the honeypot configuration."""
        if not super().validate_config():
            return False

        if not isinstance(self.port, int) or not (0 < self.port < 65536):
            self.logger.error("Invalid port number")
            return False

        return True
