"""Tests for MySQL query logging (Task 3).

Covers:
- OK packet sending (login and query responses)
- Query extraction from COM_QUERY packets
- Attack pattern detection (UNION SELECT, information_schema, etc.)
- max_queries limit enforcement
- COM_QUIT handling
- Severity mappings in base.py
"""

import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

# Add project root so honeypots package is importable
sys.path.append(str(Path(__file__).parent.parent))

from honeypots.base import SEVERITY_MAP  # noqa: I001
from honeypots.mysql_honeypot import (
    COM_QUERY,
    COM_QUIT,
    MYSQL_OK_PACKET,
    MySQLHoneypot,
    MySQLProtocol,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_honeypot(**overrides):
    """Create a MySQLHoneypot with sensible defaults."""
    config = {
        "id": "test-mysql",
        "type": "mysql",
        "port": 13306,
        "host": "127.0.0.1",
    }
    config.update(overrides)
    return MySQLHoneypot(config)


def _make_protocol(honeypot=None, ip="10.0.0.1", port=54321):
    """Create a MySQLProtocol with a mock transport, already 'connected'."""
    if honeypot is None:
        honeypot = _make_honeypot()
    proto = MySQLProtocol(honeypot)
    proto.transport = MagicMock()

    # Simulate getPeer() returning a mock with host/port
    peer = MagicMock()
    peer.host = ip
    peer.port = port
    proto.transport.getPeer.return_value = peer

    return proto


def _collect_events(honeypot):
    """Attach an event callback and return the list of captured events."""
    events = []
    honeypot.event_callback = lambda event: events.append(event)
    return events


def _find_events(events, event_type):
    """Return all events matching the given event_type."""
    return [e for e in events if e["event_type"] == event_type]


def _build_com_query_packet(sql: str, sequence: int = 0) -> bytes:
    """Build a MySQL COM_QUERY packet from an SQL string.

    Format: [3-byte length LE][1-byte sequence][0x03][SQL bytes]
    """
    payload = bytes([COM_QUERY]) + sql.encode("utf-8")
    length = struct.pack("<I", len(payload))[:3]  # 3 bytes LE
    return length + bytes([sequence]) + payload


def _build_com_quit_packet(sequence: int = 0) -> bytes:
    """Build a MySQL COM_QUIT packet.

    Format: [3-byte length LE][1-byte sequence][0x01]
    """
    payload = bytes([COM_QUIT])
    length = struct.pack("<I", len(payload))[:3]
    return length + bytes([sequence]) + payload


def _build_login_packet(username: str = "admin", password: str = "secret") -> bytes:
    """Build a minimal fake login packet.

    The MySQLProtocol expects bytes[36:] to contain:
      username\\x00 + <1-byte auth-response length> + <auth-response bytes>

    We send the password as a length-encoded clear-text value (as a
    mysql_clear_password client would), so the length byte precedes the
    password bytes with no trailing null.
    """
    prefix = b"\x00" * 36
    pw_bytes = password.encode()
    return prefix + username.encode() + b"\x00" + bytes([len(pw_bytes)]) + pw_bytes


# ---------------------------------------------------------------------------
# OK Packet tests
# ---------------------------------------------------------------------------


class TestOKPacket(unittest.TestCase):
    """Verify the OK packet constant and that it is sent correctly."""

    def test_ok_packet_format(self):
        """OK packet must be exactly 11 bytes with correct structure."""
        self.assertEqual(len(MYSQL_OK_PACKET), 11)
        # Payload length: 7 (little-endian 3 bytes)
        self.assertEqual(MYSQL_OK_PACKET[0:3], b"\x07\x00\x00")
        # Sequence number: 2
        self.assertEqual(MYSQL_OK_PACKET[3], 2)
        # OK indicator: 0x00
        self.assertEqual(MYSQL_OK_PACKET[4], 0)
        # Affected rows: 0, insert id: 0
        self.assertEqual(MYSQL_OK_PACKET[5], 0)
        self.assertEqual(MYSQL_OK_PACKET[6], 0)
        # Status flags: SERVER_STATUS_AUTOCOMMIT (0x0002 LE)
        self.assertEqual(MYSQL_OK_PACKET[7:9], b"\x02\x00")
        # Warnings: 0
        self.assertEqual(MYSQL_OK_PACKET[9:11], b"\x00\x00")

    def test_login_sends_ok_packet(self):
        """After receiving a login packet, the protocol should write OK."""
        proto = _make_protocol()
        proto.connectionMade()
        proto.transport.reset_mock()

        login_data = _build_login_packet("root", "pass123")
        proto.dataReceived(login_data)

        # The OK packet should have been written (among other writes)
        written_data = b"".join(call.args[0] for call in proto.transport.write.call_args_list)
        self.assertIn(MYSQL_OK_PACKET, written_data)

    def test_login_does_not_close_connection(self):
        """After a successful login, the connection should remain open."""
        proto = _make_protocol()
        proto.connectionMade()
        login_data = _build_login_packet("root", "pass123")
        proto.dataReceived(login_data)

        proto.transport.loseConnection.assert_not_called()

    def test_query_sends_ok_response(self):
        """After a COM_QUERY, the protocol should respond with OK."""
        proto = _make_protocol()
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())
        proto.transport.reset_mock()

        proto.dataReceived(_build_com_query_packet("SELECT 1"))

        written_data = b"".join(call.args[0] for call in proto.transport.write.call_args_list)
        self.assertIn(MYSQL_OK_PACKET, written_data)


# ---------------------------------------------------------------------------
# Query extraction tests
# ---------------------------------------------------------------------------


class TestQueryExtraction(unittest.TestCase):
    """Verify that SQL text is correctly extracted from COM_QUERY packets."""

    def setUp(self):
        self.honeypot = _make_honeypot()
        self.events = _collect_events(self.honeypot)
        self.proto = _make_protocol(self.honeypot)
        self.proto.connectionMade()
        self.proto.dataReceived(_build_login_packet())

    def test_simple_select_query(self):
        """A simple SELECT query should be logged with correct text."""
        self.proto.dataReceived(_build_com_query_packet("SELECT * FROM users"))

        query_events = _find_events(self.events, "mysql_query")
        self.assertTrue(len(query_events) >= 1)
        self.assertEqual(query_events[0]["data"]["query_text"], "SELECT * FROM users")
        self.assertEqual(query_events[0]["data"]["query_type"], "SELECT")

    def test_insert_query_type(self):
        """An INSERT query should have query_type = INSERT."""
        self.proto.dataReceived(_build_com_query_packet("INSERT INTO t VALUES (1, 'a')"))

        query_events = _find_events(self.events, "mysql_query")
        self.assertTrue(len(query_events) >= 1)
        self.assertEqual(query_events[0]["data"]["query_type"], "INSERT")

    def test_drop_query_type(self):
        """A DROP query should have query_type = DROP."""
        self.proto.dataReceived(_build_com_query_packet("DROP TABLE users"))

        query_events = _find_events(self.events, "mysql_query")
        self.assertTrue(len(query_events) >= 1)
        self.assertEqual(query_events[0]["data"]["query_type"], "DROP")

    def test_query_text_truncated_to_2000(self):
        """Query text longer than 2000 chars should be truncated."""
        long_query = "SELECT " + "A" * 3000
        self.proto.dataReceived(_build_com_query_packet(long_query))

        query_events = _find_events(self.events, "mysql_query")
        self.assertTrue(len(query_events) >= 1)
        self.assertLessEqual(len(query_events[0]["data"]["query_text"]), 2000)

    def test_empty_query_type_is_unknown(self):
        """An empty query should have query_type UNKNOWN."""
        # Send COM_QUERY with empty SQL (just the command byte, no text)
        payload = bytes([COM_QUERY])
        length = struct.pack("<I", len(payload))[:3]
        packet = length + b"\x00" + payload
        self.proto.dataReceived(packet)

        query_events = _find_events(self.events, "mysql_query")
        self.assertTrue(len(query_events) >= 1)
        self.assertEqual(query_events[0]["data"]["query_type"], "UNKNOWN")

    def test_source_ip_logged(self):
        """The source IP should be included in query events."""
        self.proto.dataReceived(_build_com_query_packet("SELECT 1"))

        query_events = _find_events(self.events, "mysql_query")
        self.assertTrue(len(query_events) >= 1)
        self.assertEqual(query_events[0]["data"]["source_ip"], "10.0.0.1")

    def test_query_number_increments(self):
        """Each query should have an incrementing query_number."""
        self.proto.dataReceived(_build_com_query_packet("SELECT 1"))
        self.proto.dataReceived(_build_com_query_packet("SELECT 2"))

        query_events = _find_events(self.events, "mysql_query")
        self.assertEqual(len(query_events), 2)
        self.assertEqual(query_events[0]["data"]["query_number"], 1)
        self.assertEqual(query_events[1]["data"]["query_number"], 2)


# ---------------------------------------------------------------------------
# Attack pattern detection tests
# ---------------------------------------------------------------------------


class TestMySQLAttackDetection(unittest.TestCase):
    """Verify that known SQL attack patterns are detected."""

    def setUp(self):
        self.honeypot = _make_honeypot()

    def test_union_select(self):
        attacks = self.honeypot.detect_attacks("1 UNION SELECT * FROM users")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("union_select", types)

    def test_union_all_select(self):
        attacks = self.honeypot.detect_attacks("1 UNION ALL SELECT password FROM users")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("union_select", types)

    def test_union_select_case_insensitive(self):
        attacks = self.honeypot.detect_attacks("1 union select * from users")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("union_select", types)

    def test_information_schema(self):
        attacks = self.honeypot.detect_attacks("SELECT * FROM information_schema.tables")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("information_schema", types)

    def test_load_file(self):
        attacks = self.honeypot.detect_attacks("SELECT LOAD_FILE('/etc/passwd')")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("file_operations", types)

    def test_into_outfile(self):
        attacks = self.honeypot.detect_attacks("SELECT '<?php system($_GET[0]);?>' INTO OUTFILE '/var/www/shell.php'")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("file_operations", types)

    def test_into_dumpfile(self):
        attacks = self.honeypot.detect_attacks("SELECT 0xDEADBEEF INTO DUMPFILE '/tmp/payload'")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("file_operations", types)

    def test_drop_table(self):
        attacks = self.honeypot.detect_attacks("DROP TABLE users")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("drop_statement", types)

    def test_drop_database(self):
        attacks = self.honeypot.detect_attacks("DROP DATABASE production")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("drop_statement", types)

    def test_sleep(self):
        attacks = self.honeypot.detect_attacks("SELECT SLEEP(5)")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("timing_attack", types)

    def test_benchmark(self):
        attacks = self.honeypot.detect_attacks("SELECT BENCHMARK(1000000, SHA1('test'))")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("timing_attack", types)

    def test_version_variable(self):
        attacks = self.honeypot.detect_attacks("SELECT @@version")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("version_probe", types)

    def test_version_function(self):
        attacks = self.honeypot.detect_attacks("SELECT VERSION()")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("version_probe", types)

    def test_benign_query_no_attack(self):
        attacks = self.honeypot.detect_attacks("SELECT id, name FROM products WHERE price > 10")
        self.assertEqual(len(attacks), 0)

    def test_multiple_attacks_detected(self):
        """A query with multiple attack patterns should report all of them."""
        attacks = self.honeypot.detect_attacks("1 UNION SELECT @@version FROM information_schema.tables")
        types = {a["attack_type"] for a in attacks}
        self.assertIn("union_select", types)
        self.assertIn("information_schema", types)
        self.assertIn("version_probe", types)

    def test_attack_event_emitted_via_protocol(self):
        """When an attack query is sent through the protocol, mysql_attack_detected events are emitted."""
        honeypot = _make_honeypot()
        events = _collect_events(honeypot)
        proto = _make_protocol(honeypot)
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())

        proto.dataReceived(_build_com_query_packet("SELECT * FROM information_schema.tables"))

        attack_events = _find_events(events, "mysql_attack_detected")
        self.assertTrue(len(attack_events) >= 1)
        self.assertEqual(attack_events[0]["data"]["attack_type"], "information_schema")

    def test_attack_event_severity_is_high(self):
        """mysql_attack_detected events should have severity 'high'."""
        honeypot = _make_honeypot()
        events = _collect_events(honeypot)
        proto = _make_protocol(honeypot)
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())

        proto.dataReceived(_build_com_query_packet("DROP TABLE users"))

        attack_events = _find_events(events, "mysql_attack_detected")
        self.assertTrue(len(attack_events) >= 1)
        for ev in attack_events:
            self.assertEqual(ev["severity"], "high")


# ---------------------------------------------------------------------------
# max_queries limit tests
# ---------------------------------------------------------------------------


class TestMaxQueriesLimit(unittest.TestCase):
    """Verify that the connection is closed after max_queries is reached."""

    def test_default_max_queries_is_50(self):
        """With default config, connection should close after 50 queries."""
        honeypot = _make_honeypot()
        proto = _make_protocol(honeypot)
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())

        for i in range(49):
            proto.transport.reset_mock()
            proto.dataReceived(_build_com_query_packet(f"SELECT {i}"))
            proto.transport.loseConnection.assert_not_called()

        # 50th query should trigger disconnect
        proto.transport.reset_mock()
        proto.dataReceived(_build_com_query_packet("SELECT final"))
        proto.transport.loseConnection.assert_called_once()

    def test_custom_max_queries(self):
        """A custom max_queries value should be respected."""
        honeypot = _make_honeypot(max_queries=3)
        proto = _make_protocol(honeypot)
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())

        # Queries 1 and 2: no disconnect
        for i in range(2):
            proto.transport.reset_mock()
            proto.dataReceived(_build_com_query_packet(f"SELECT {i}"))
            proto.transport.loseConnection.assert_not_called()

        # Query 3: disconnect
        proto.transport.reset_mock()
        proto.dataReceived(_build_com_query_packet("SELECT last"))
        proto.transport.loseConnection.assert_called_once()

    def test_max_queries_1(self):
        """max_queries=1 should disconnect after the very first query."""
        honeypot = _make_honeypot(max_queries=1)
        proto = _make_protocol(honeypot)
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())
        proto.transport.reset_mock()

        proto.dataReceived(_build_com_query_packet("SELECT 1"))
        proto.transport.loseConnection.assert_called_once()


# ---------------------------------------------------------------------------
# COM_QUIT handling tests
# ---------------------------------------------------------------------------


class TestCOMQuitHandling(unittest.TestCase):
    """Verify that COM_QUIT closes the connection cleanly."""

    def test_com_quit_closes_connection(self):
        """Receiving COM_QUIT should trigger loseConnection."""
        proto = _make_protocol()
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())
        proto.transport.reset_mock()

        proto.dataReceived(_build_com_quit_packet())
        proto.transport.loseConnection.assert_called_once()

    def test_com_quit_before_any_query(self):
        """COM_QUIT immediately after login should still close cleanly."""
        proto = _make_protocol()
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())
        proto.transport.reset_mock()

        proto.dataReceived(_build_com_quit_packet())
        proto.transport.loseConnection.assert_called_once()

    def test_com_quit_does_not_log_query(self):
        """COM_QUIT should not produce a mysql_query event."""
        honeypot = _make_honeypot()
        events = _collect_events(honeypot)
        proto = _make_protocol(honeypot)
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())

        proto.dataReceived(_build_com_quit_packet())

        query_events = _find_events(events, "mysql_query")
        self.assertEqual(len(query_events), 0)


# ---------------------------------------------------------------------------
# Auth success event tests
# ---------------------------------------------------------------------------


class TestAuthSuccessEvent(unittest.TestCase):
    """Verify that mysql_auth_success event is logged on successful login."""

    def test_auth_success_event_emitted(self):
        honeypot = _make_honeypot()
        events = _collect_events(honeypot)
        proto = _make_protocol(honeypot)
        proto.connectionMade()
        proto.dataReceived(_build_login_packet("root", "toor"))

        auth_events = _find_events(events, "mysql_auth_success")
        self.assertTrue(len(auth_events) >= 1)
        self.assertEqual(auth_events[0]["data"]["username"], "root")
        self.assertEqual(auth_events[0]["data"]["password"], "toor")

    def test_auth_success_contains_ip(self):
        honeypot = _make_honeypot()
        events = _collect_events(honeypot)
        proto = _make_protocol(honeypot, ip="192.168.1.100")
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())

        auth_events = _find_events(events, "mysql_auth_success")
        self.assertTrue(len(auth_events) >= 1)
        self.assertEqual(auth_events[0]["data"]["ip"], "192.168.1.100")

    def test_auth_success_contains_port(self):
        honeypot = _make_honeypot()
        events = _collect_events(honeypot)
        proto = _make_protocol(honeypot, port=9999)
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())

        auth_events = _find_events(events, "mysql_auth_success")
        self.assertTrue(len(auth_events) >= 1)
        self.assertEqual(auth_events[0]["data"]["port"], 9999)

    def test_authenticated_flag_set(self):
        """After login, the protocol should be in authenticated state."""
        proto = _make_protocol()
        self.assertFalse(proto.authenticated)
        proto.connectionMade()
        proto.dataReceived(_build_login_packet())
        self.assertTrue(proto.authenticated)


# ---------------------------------------------------------------------------
# Severity mapping tests
# ---------------------------------------------------------------------------


class TestSeverityMappings(unittest.TestCase):
    """Verify that mysql-specific severity mappings exist in SEVERITY_MAP."""

    def test_mysql_auth_success_severity(self):
        self.assertEqual(SEVERITY_MAP["mysql_auth_success"], "medium")

    def test_mysql_query_severity(self):
        self.assertEqual(SEVERITY_MAP["mysql_query"], "medium")

    def test_mysql_attack_detected_severity(self):
        self.assertEqual(SEVERITY_MAP["mysql_attack_detected"], "high")


# ---------------------------------------------------------------------------
# Query type extraction helper tests
# ---------------------------------------------------------------------------


class TestExtractQueryType(unittest.TestCase):
    """Unit tests for _extract_query_type static method."""

    def test_select(self):
        self.assertEqual(MySQLProtocol._extract_query_type("SELECT * FROM t"), "SELECT")

    def test_insert(self):
        self.assertEqual(MySQLProtocol._extract_query_type("insert into t values(1)"), "INSERT")

    def test_update(self):
        self.assertEqual(MySQLProtocol._extract_query_type("UPDATE t SET x=1"), "UPDATE")

    def test_delete(self):
        self.assertEqual(MySQLProtocol._extract_query_type("delete from t"), "DELETE")

    def test_drop(self):
        self.assertEqual(MySQLProtocol._extract_query_type("DROP TABLE t"), "DROP")

    def test_show(self):
        self.assertEqual(MySQLProtocol._extract_query_type("SHOW DATABASES"), "SHOW")

    def test_empty_string(self):
        self.assertEqual(MySQLProtocol._extract_query_type(""), "UNKNOWN")

    def test_whitespace_only(self):
        self.assertEqual(MySQLProtocol._extract_query_type("   "), "UNKNOWN")

    def test_leading_whitespace(self):
        self.assertEqual(MySQLProtocol._extract_query_type("  select 1"), "SELECT")


if __name__ == "__main__":
    unittest.main()
