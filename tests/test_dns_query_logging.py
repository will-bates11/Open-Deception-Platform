"""Tests for Task 6: DNS Query Type & Domain Logging.

Covers:
- Domain name extraction (_decode_domain)
- Query type integer-to-string mapping (QUERY_TYPE_MAP)
- DNS tunneling detection (long labels, high entropy, deep domains)
- Normal domains not flagged as tunneling
- Shannon entropy calculation (_calculate_entropy)
- Multi-type DNS response building (_build_response)
- Severity mappings for dns_query and dns_tunnel_suspected
- Enriched dns_query event logging via handle_connection
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from honeypots.base import SEVERITY_MAP  # noqa: I001
from honeypots.dns_honeypot import (
    QUERY_TYPE_MAP,
    CustomDNSResolver,
    DNSHoneypot,
    _build_response,
    _calculate_entropy,
    _decode_domain,
    _detect_tunneling,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_honeypot(**overrides):
    """Create a DNSHoneypot with sensible test defaults."""
    config = {"id": "dns-test", "type": "dns", "port": 15353}
    config.update(overrides)
    return DNSHoneypot(config)


def _collect_events(honeypot):
    """Attach a callback and return the list that accumulates events."""
    events: list = []
    honeypot.event_callback = lambda e: events.append(e)
    return events


def _find_events(events, event_type):
    """Filter events by event_type."""
    return [e for e in events if e["event_type"] == event_type]


# ---------------------------------------------------------------------------
# Domain extraction
# ---------------------------------------------------------------------------


class TestDomainExtraction:
    """Verify _decode_domain handles bytes and str correctly."""

    def test_decode_bytes_domain(self):
        assert _decode_domain(b"example.com") == "example.com"

    def test_decode_str_domain(self):
        assert _decode_domain("example.com") == "example.com"

    def test_decode_bytes_with_subdomain(self):
        assert _decode_domain(b"sub.domain.example.com") == "sub.domain.example.com"

    def test_decode_empty_bytes(self):
        assert _decode_domain(b"") == ""

    def test_decode_unicode_domain(self):
        result = _decode_domain("xn--bcher-kva.example.com")
        assert result == "xn--bcher-kva.example.com"

    def test_decode_invalid_bytes_uses_replace(self):
        """Invalid UTF-8 bytes should be replaced rather than raising."""
        result = _decode_domain(b"\xff\xfe.example.com")
        assert "example.com" in result


# ---------------------------------------------------------------------------
# Query type mapping
# ---------------------------------------------------------------------------


class TestQueryTypeMapping:
    """Verify QUERY_TYPE_MAP covers common DNS record types."""

    @pytest.mark.parametrize(
        "type_id,expected",
        [
            (1, "A"),
            (2, "NS"),
            (5, "CNAME"),
            (6, "SOA"),
            (12, "PTR"),
            (15, "MX"),
            (16, "TXT"),
            (28, "AAAA"),
            (33, "SRV"),
            (255, "ANY"),
        ],
    )
    def test_known_type(self, type_id, expected):
        assert QUERY_TYPE_MAP[type_id] == expected

    def test_unknown_type_not_in_map(self):
        """An unknown type ID should not be present in the map."""
        assert 999 not in QUERY_TYPE_MAP


# ---------------------------------------------------------------------------
# Shannon entropy calculation
# ---------------------------------------------------------------------------


class TestEntropyCalculation:
    """Verify _calculate_entropy produces correct values."""

    def test_empty_string(self):
        assert _calculate_entropy("") == 0.0

    def test_single_char(self):
        """A string of identical characters has zero entropy."""
        assert _calculate_entropy("aaaa") == 0.0

    def test_two_equal_chars(self):
        """'ab' has exactly 1 bit per character."""
        assert abs(_calculate_entropy("ab") - 1.0) < 1e-9

    def test_known_value(self):
        """'abcd', 4 equally likely symbols => 2.0 bits per char."""
        assert abs(_calculate_entropy("abcd") - 2.0) < 1e-9

    def test_high_entropy_random_string(self):
        """A string with many unique characters should have high entropy."""
        text = "a1b2c3d4e5f6g7h8"
        entropy = _calculate_entropy(text)
        assert entropy > 3.5

    def test_low_entropy_repeated(self):
        """A mostly-repeated string should have low entropy."""
        text = "aaaaaaaaab"
        entropy = _calculate_entropy(text)
        assert entropy < 1.0

    def test_entropy_is_non_negative(self):
        assert _calculate_entropy("xyz") >= 0.0


# ---------------------------------------------------------------------------
# DNS tunneling detection
# ---------------------------------------------------------------------------


class TestTunnelingDetection:
    """Verify _detect_tunneling flags suspicious domains and passes normal ones."""

    def test_long_label_detected(self):
        """A subdomain label > 30 chars should be flagged."""
        long_label = "a" * 31
        domain = f"{long_label}.example.com"
        detections = _detect_tunneling(domain)
        reasons = [d["reason"] for d in detections]
        assert any("30 characters" in r for r in reasons)

    def test_label_exactly_30_not_flagged(self):
        """A 30-char label should NOT be flagged (threshold is >30)."""
        label = "a" * 30
        domain = f"{label}.example.com"
        detections = _detect_tunneling(domain)
        reasons = [d["reason"] for d in detections]
        assert not any("30 characters" in r for r in reasons)

    def test_deep_domain_detected(self):
        """A domain with > 5 labels should be flagged."""
        # 7 labels: a.b.c.d.e.f.com
        domain = "a.b.c.d.e.f.com"
        detections = _detect_tunneling(domain)
        reasons = [d["reason"] for d in detections]
        assert any("depth" in r.lower() for r in reasons)

    def test_exactly_five_labels_not_flagged(self):
        """5 labels should NOT be flagged (threshold is > 5)."""
        domain = "a.b.c.d.com"
        detections = _detect_tunneling(domain)
        reasons = [d["reason"] for d in detections]
        assert not any("depth" in r.lower() for r in reasons)

    def test_high_entropy_subdomain_detected(self):
        """A subdomain with high entropy (>3.5) should be flagged."""
        # Random-looking hex string as subdomain
        domain = "a1b2c3d4e5f6g7h8i9j0.sub.example.com"
        detections = _detect_tunneling(domain)
        reasons = [d["reason"] for d in detections]
        assert any("entropy" in r.lower() for r in reasons)
        # Check that entropy_score is present
        entropy_detections = [d for d in detections if "entropy_score" in d]
        assert len(entropy_detections) >= 1
        assert entropy_detections[0]["entropy_score"] > 3.5

    def test_normal_domain_not_flagged(self):
        """Normal domains like google.com should produce no detections."""
        assert _detect_tunneling("www.google.com") == []

    def test_normal_subdomain_not_flagged(self):
        """A normal multi-level subdomain should not be flagged."""
        assert _detect_tunneling("mail.server.example.com") == []

    def test_trailing_dot_handled(self):
        """Trailing dot (FQDN notation) should not cause false positives."""
        assert _detect_tunneling("www.example.com.") == []

    def test_combined_indicators(self):
        """A domain with multiple tunneling indicators produces multiple detections."""
        # Long label + deep domain
        long_label = "x" * 31
        domain = f"{long_label}.a.b.c.d.e.example.com"
        detections = _detect_tunneling(domain)
        reasons = [d["reason"] for d in detections]
        assert any("30 characters" in r for r in reasons)
        assert any("depth" in r.lower() for r in reasons)

    def test_short_domain_no_entropy_check(self):
        """Domains with <= 2 labels should not trigger entropy check."""
        # 2 labels => no subdomain to check entropy on
        detections = _detect_tunneling("example.com")
        reasons = [d["reason"] for d in detections]
        assert not any("entropy" in r.lower() for r in reasons)


# ---------------------------------------------------------------------------
# DNS response building
# ---------------------------------------------------------------------------


class TestBuildResponse:
    """Verify _build_response returns appropriate record types."""

    def test_a_record(self):
        from twisted.names import dns as tdns

        answers = _build_response(b"example.com", tdns.A)
        assert len(answers) == 1
        assert answers[0].type == tdns.A

    def test_aaaa_record(self):
        from twisted.names import dns as tdns

        answers = _build_response(b"example.com", tdns.AAAA)
        assert len(answers) == 1
        assert answers[0].type == tdns.AAAA

    def test_mx_record(self):
        from twisted.names import dns as tdns

        answers = _build_response(b"example.com", tdns.MX)
        assert len(answers) == 1
        assert answers[0].type == tdns.MX

    def test_txt_record(self):
        from twisted.names import dns as tdns

        answers = _build_response(b"example.com", tdns.TXT)
        assert len(answers) == 1
        assert answers[0].type == tdns.TXT

    def test_ns_record(self):
        from twisted.names import dns as tdns

        answers = _build_response(b"example.com", tdns.NS)
        assert len(answers) == 1
        assert answers[0].type == tdns.NS

    def test_unknown_type_returns_a_record(self):
        """An unrecognized query type should fall back to an A record."""
        from twisted.names import dns as tdns

        answers = _build_response(b"example.com", 999)
        assert len(answers) == 1
        assert answers[0].type == tdns.A

    def test_cname_falls_back_to_a(self):
        """CNAME queries should fall back to A record."""
        from twisted.names import dns as tdns

        answers = _build_response(b"example.com", tdns.CNAME)
        assert len(answers) == 1
        assert answers[0].type == tdns.A


# ---------------------------------------------------------------------------
# Severity mappings
# ---------------------------------------------------------------------------


class TestSeverityMappings:
    """Verify severity levels for DNS-related event types."""

    def test_dns_query_severity_is_low(self):
        assert SEVERITY_MAP["dns_query"] == "low"

    def test_dns_tunnel_suspected_severity_is_high(self):
        assert SEVERITY_MAP["dns_tunnel_suspected"] == "high"


# ---------------------------------------------------------------------------
# Enriched DNS event logging via handle_connection
# ---------------------------------------------------------------------------


class TestDNSEventLogging:
    """Verify that handle_connection produces enriched dns_query events."""

    def test_dns_query_event_contains_domain(self):
        honeypot = _make_honeypot()
        events = _collect_events(honeypot)

        client_info = {
            "domain": "test.example.com",
            "query_type": "A",
            "query_type_id": 1,
            "source_ip": "10.0.0.1",
            "source_port": 12345,
        }
        honeypot.handle_connection(client_info)

        dns_events = _find_events(events, "dns_query")
        assert len(dns_events) >= 1
        data = dns_events[0]["data"]
        assert data["domain"] == "test.example.com"
        assert data["query_type"] == "A"
        assert data["query_type_id"] == 1

    def test_dns_query_event_severity(self):
        honeypot = _make_honeypot()
        events = _collect_events(honeypot)

        client_info = {
            "domain": "example.com",
            "query_type": "AAAA",
            "query_type_id": 28,
            "source_ip": "10.0.0.2",
            "source_port": 54321,
        }
        honeypot.handle_connection(client_info)

        dns_events = _find_events(events, "dns_query")
        assert len(dns_events) >= 1
        assert dns_events[0]["severity"] == "low"

    def test_tunnel_event_logged_for_suspicious_domain(self):
        """Calling log_event('dns_tunnel_suspected', ...) should emit a high-severity event."""
        honeypot = _make_honeypot()
        events = _collect_events(honeypot)

        tunnel_data = {
            "domain": "a1b2c3d4e5f6g7h8i9j0.sub.example.com",
            "reason": "High entropy in subdomain",
            "source_ip": "10.0.0.3",
            "source_port": 9999,
            "entropy_score": 3.8,
        }
        honeypot.log_event("dns_tunnel_suspected", tunnel_data)

        tunnel_events = _find_events(events, "dns_tunnel_suspected")
        assert len(tunnel_events) == 1
        assert tunnel_events[0]["severity"] == "high"
        assert tunnel_events[0]["data"]["domain"] == "a1b2c3d4e5f6g7h8i9j0.sub.example.com"


# ---------------------------------------------------------------------------
# CustomDNSResolver.query integration (mocked transport)
# ---------------------------------------------------------------------------


class TestCustomDNSResolverQuery:
    """Verify CustomDNSResolver.query extracts domain, type, and triggers tunneling."""

    def _make_resolver(self):
        honeypot = _make_honeypot()
        events = _collect_events(honeypot)
        resolver = CustomDNSResolver(honeypot)
        # Mock transport so getPeer() works
        mock_transport = MagicMock()
        mock_transport.getPeer.return_value = MagicMock(host="192.168.1.100", port=5353)
        resolver.transport = mock_transport
        return resolver, honeypot, events

    def test_query_extracts_domain_and_type(self):
        resolver, honeypot, events = self._make_resolver()

        mock_query = MagicMock()
        mock_query.name.name = b"example.com"
        mock_query.type = 1  # A record

        resolver.query(mock_query)

        dns_events = _find_events(events, "dns_query")
        assert len(dns_events) >= 1
        data = dns_events[0]["data"]
        assert data["domain"] == "example.com"
        assert data["query_type"] == "A"
        assert data["query_type_id"] == 1

    def test_query_returns_aaaa_for_aaaa_type(self):
        from twisted.names import dns as tdns

        resolver, _, _ = self._make_resolver()

        mock_query = MagicMock()
        mock_query.name.name = b"example.com"
        mock_query.type = tdns.AAAA

        # query() now returns a Deferred; .result holds the already-resolved value
        answers, authority, additional = resolver.query(mock_query).result
        assert len(answers) == 1
        assert answers[0].type == tdns.AAAA

    def test_query_detects_tunneling(self):
        resolver, honeypot, events = self._make_resolver()

        long_label = "a" * 31
        mock_query = MagicMock()
        mock_query.name.name = f"{long_label}.example.com".encode()
        mock_query.type = 1

        resolver.query(mock_query)

        tunnel_events = _find_events(events, "dns_tunnel_suspected")
        assert len(tunnel_events) >= 1
        assert "30 characters" in tunnel_events[0]["data"]["reason"]

    def test_query_no_tunneling_for_normal_domain(self):
        resolver, honeypot, events = self._make_resolver()

        mock_query = MagicMock()
        mock_query.name.name = b"www.google.com"
        mock_query.type = 1

        resolver.query(mock_query)

        tunnel_events = _find_events(events, "dns_tunnel_suspected")
        assert len(tunnel_events) == 0

    def test_query_handles_missing_transport(self):
        """If transport is unavailable, source_ip should default to empty string."""
        honeypot = _make_honeypot()
        events = _collect_events(honeypot)
        resolver = CustomDNSResolver(honeypot)
        # Do not set resolver.transport, it will raise on getPeer()
        resolver.transport = MagicMock()
        resolver.transport.getPeer.side_effect = AttributeError("no transport")

        mock_query = MagicMock()
        mock_query.name.name = b"example.com"
        mock_query.type = 1

        resolver.query(mock_query)

        dns_events = _find_events(events, "dns_query")
        assert len(dns_events) >= 1
        assert dns_events[0]["data"]["source_ip"] == ""

    def test_query_mx_returns_mx_record(self):
        from twisted.names import dns as tdns

        resolver, _, _ = self._make_resolver()

        mock_query = MagicMock()
        mock_query.name.name = b"example.com"
        mock_query.type = tdns.MX

        # query() now returns a Deferred; .result holds the already-resolved value
        answers, _, _ = resolver.query(mock_query).result
        assert len(answers) == 1
        assert answers[0].type == tdns.MX
