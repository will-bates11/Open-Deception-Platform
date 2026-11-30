import math
from collections import Counter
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

    # Check domain depth > 5 levels (more than 5 dots)
    if len(labels) > 5:
        detections.append(
            {
                "reason": f"Domain depth exceeds 5 levels: {len(labels)} labels",
            }
        )

    # Check high entropy in subdomain portion (everything except the last two labels)
    if len(labels) > 2:
        subdomain = ".".join(labels[:-2])
        entropy = _calculate_entropy(subdomain)
        if entropy > 3.5:
            detections.append(
                {
                    "reason": f"High entropy in subdomain ({entropy:.2f} bits/char, threshold 3.5)",
                    "entropy_score": round(entropy, 4),
                }
            )

    return detections


def _build_response(query_name, query_type_id):
    """Build a DNS response based on the query type.

    Returns a list containing one RRHeader for the given query type.
    """
    if query_type_id == dns.AAAA:
        return [
            dns.RRHeader(
                name=query_name,
                type=dns.AAAA,
                cls=dns.IN,
                ttl=60,
                payload=dns.Record_AAAA(address="::1"),
            )
        ]
    elif query_type_id == dns.MX:
        return [
            dns.RRHeader(
                name=query_name,
                type=dns.MX,
                cls=dns.IN,
                ttl=60,
                payload=dns.Record_MX(preference=10, name=b"mail.honeypot.local"),
            )
        ]
    elif query_type_id == dns.TXT:
        return [
            dns.RRHeader(
                name=query_name,
                type=dns.TXT,
                cls=dns.IN,
                ttl=60,
                payload=dns.Record_TXT(b"v=spf1 include:_spf.honeypot.local ~all"),
            )
        ]
    elif query_type_id == dns.NS:
        return [
            dns.RRHeader(
                name=query_name,
                type=dns.NS,
                cls=dns.IN,
                ttl=60,
                payload=dns.Record_NS(name=b"ns1.honeypot.local"),
            )
        ]
    else:
        # Default: A record (covers A, CNAME, SOA, PTR, SRV, ANY, and unknown)
        return [
            dns.RRHeader(
                name=query_name,
                type=dns.A,
                cls=dns.IN,
                ttl=60,
                payload=dns.Record_A(address="127.0.0.1"),
            )
        ]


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

        # Check for DNS tunneling indicators
        tunneling_indicators = _detect_tunneling(domain)
        for indicator in tunneling_indicators:
            tunnel_data = {
                "domain": domain,
                "reason": indicator["reason"],
                "source_ip": source_ip,
                "source_port": source_port,
            }
            if "entropy_score" in indicator:
                tunnel_data["entropy_score"] = indicator["entropy_score"]
            self.honeypot.log_event("dns_tunnel_suspected", tunnel_data)

        # Return a type-appropriate fake response wrapped in a Deferred
        answers = _build_response(query.name.name, query_type_id)
        return defer.succeed((answers, [], []))


class CustomDNSServerFactory(server.DNSServerFactory):
    """Custom DNS server factory for the honeypot."""

    def __init__(self, honeypot: "DNSHoneypot"):
        self.honeypot_resolver = CustomDNSResolver(honeypot)
        super().__init__(clients=[self.honeypot_resolver])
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


class DNSHoneypot(BaseHoneypot):
    """DNS honeypot implementation."""

    def __init__(self, config: Dict[str, Any], **kwargs):
        super().__init__(config, **kwargs)
        self.port = config.get("port", 5353)
        self.factory = None
        self._udp_port = None

    def start(self) -> None:
        """Start the DNS honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")

            # Create factory and wrap in UDP datagram protocol
            self.factory = CustomDNSServerFactory(self)
            udp_protocol = dns.DNSDatagramProtocol(controller=self.factory)
            self._udp_port = reactor.listenUDP(self.port, udp_protocol)

            ensure_reactor_running()

            self.status = "running"
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"DNS honeypot started on port {self.port}")

        except Exception as e:
            self.logger.error(f"Failed to start DNS honeypot: {e}")
            raise HoneypotStartError(f"Failed to start DNS honeypot: {e}")

    def stop(self) -> None:
        """Stop the DNS honeypot."""
        try:
            if self._udp_port is not None:
                try:
                    reactor.callFromThread(self._udp_port.stopListening)
                except Exception:
                    pass
                self._udp_port = None
            self.status = "stopped"
            self.logger.info("DNS honeypot stopped")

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
        from datetime import datetime, timezone

        return datetime.now(timezone.utc)

    def validate_config(self) -> bool:
        """Validate the honeypot configuration."""
        if not super().validate_config():
            return False

        if not isinstance(self.port, int) or not (0 < self.port < 65536):
            self.logger.error("Invalid port number")
            return False

        return True
