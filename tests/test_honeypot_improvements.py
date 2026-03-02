"""Tests for Slice 4: Honeypot Improvements.

Covers:
- HTTP attack pattern detection (SQLi, XSS, path traversal, command injection)
- Port availability check raising HoneypotStartError
- Max connections enforcement
- SSH improved credential logging
- FTP directory access / listing logging
"""

import socket
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

# Add project root so honeypots package is importable
sys.path.append(str(Path(__file__).parent.parent))

from honeypots.base import HoneypotStartError  # noqa: I001
from honeypots.ftp_honeypot.app import FTPHoneypot
from honeypots.http_honeypot.app import HTTPHoneypot
from honeypots.ssh_honeypot.app import SSHHoneypot


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _collect_events(honeypot):
    """Attach a mock event_callback and return the list of captured events."""
    events = []

    def _cb(event):
        events.append(event)

    honeypot.event_callback = _cb
    return events


def _find_events(events, event_type):
    """Return all events matching the given event_type."""
    return [e for e in events if e["event_type"] == event_type]


# ---------------------------------------------------------------------------
# HTTP attack pattern detection
# ---------------------------------------------------------------------------

class TestHTTPAttackPatternDetection(unittest.TestCase):
    """Verify that the HTTP honeypot detects various attack patterns."""

    def setUp(self):
        self.config = {
            "id": "http-attack-test",
            "type": "http",
            "port": 28080,
            "host": "127.0.0.1",
        }
        self.honeypot = HTTPHoneypot(self.config)

    # -- SQL injection --

    def test_detect_sql_injection_or(self):
        attacks = self.honeypot._detect_attacks("/search?q=' OR '1'='1", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("sql_injection", types)

    def test_detect_sql_injection_union_select(self):
        attacks = self.honeypot._detect_attacks("/items?id=1 UNION SELECT * FROM users", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("sql_injection", types)

    def test_detect_sql_injection_1_equals_1(self):
        attacks = self.honeypot._detect_attacks("/login?user=admin' AND 1=1--", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("sql_injection", types)

    def test_detect_sql_injection_drop_table(self):
        attacks = self.honeypot._detect_attacks("/", {}, "DROP TABLE users")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("sql_injection", types)

    def test_detect_sql_injection_comment(self):
        attacks = self.honeypot._detect_attacks("/login?user=admin'; --", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("sql_injection", types)

    # -- XSS --

    def test_detect_xss_script_tag(self):
        attacks = self.honeypot._detect_attacks("/search?q=<script>alert(1)</script>", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("xss", types)

    def test_detect_xss_javascript_uri(self):
        attacks = self.honeypot._detect_attacks("/redir?url=javascript:alert(1)", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("xss", types)

    def test_detect_xss_onerror(self):
        attacks = self.honeypot._detect_attacks("/", {"X-Custom": 'onerror=alert(1)'}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("xss", types)

    def test_detect_xss_onload(self):
        attacks = self.honeypot._detect_attacks("/", {}, "<img onload=alert(1)>")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("xss", types)

    def test_detect_xss_alert(self):
        attacks = self.honeypot._detect_attacks("/test?x=alert(document.cookie)", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("xss", types)

    # -- Path traversal --

    def test_detect_path_traversal_dotdot_slash(self):
        attacks = self.honeypot._detect_attacks("/../../etc/passwd", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("path_traversal", types)

    def test_detect_path_traversal_etc_passwd(self):
        attacks = self.honeypot._detect_attacks("/etc/passwd", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("path_traversal", types)

    def test_detect_path_traversal_etc_shadow(self):
        attacks = self.honeypot._detect_attacks("/etc/shadow", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("path_traversal", types)

    def test_detect_path_traversal_encoded(self):
        attacks = self.honeypot._detect_attacks("/%2e%2e/%2e%2e/etc/passwd", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("path_traversal", types)

    def test_detect_path_traversal_backslash(self):
        attacks = self.honeypot._detect_attacks("/..\\..\\windows\\system32", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("path_traversal", types)

    # -- Command injection --

    def test_detect_command_injection_semicolon_ls(self):
        attacks = self.honeypot._detect_attacks("/ping?host=127.0.0.1; ls", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("command_injection", types)

    def test_detect_command_injection_pipe_cat(self):
        attacks = self.honeypot._detect_attacks("/ping?host=127.0.0.1| cat /etc/passwd", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("command_injection", types)

    def test_detect_command_injection_and_cat(self):
        attacks = self.honeypot._detect_attacks("/", {}, "input&& cat /etc/passwd")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("command_injection", types)

    def test_detect_command_injection_backtick(self):
        attacks = self.honeypot._detect_attacks("/search?q=`id`", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("command_injection", types)

    # -- No false positives on benign requests --

    def test_no_attack_on_benign_request(self):
        attacks = self.honeypot._detect_attacks("/index.html", {"User-Agent": "Mozilla/5.0"}, "")
        self.assertEqual(len(attacks), 0)

    # -- Case insensitivity --

    def test_case_insensitive_union_select(self):
        attacks = self.honeypot._detect_attacks("/items?id=1 union select * from users", {}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("sql_injection", types)

    # -- Detection in headers --

    def test_detect_attack_in_header_value(self):
        attacks = self.honeypot._detect_attacks("/", {"Referer": "http://evil.com/<script>alert(1)</script>"}, "")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("xss", types)

    # -- Detection in body --

    def test_detect_attack_in_body(self):
        attacks = self.honeypot._detect_attacks("/api", {}, "username=admin' OR '1'='1")
        types = [a["attack_type"] for a in attacks]
        self.assertIn("sql_injection", types)


# ---------------------------------------------------------------------------
# Port availability check
# ---------------------------------------------------------------------------

class TestPortAvailabilityCheck(unittest.TestCase):
    """Verify that _check_port_available raises HoneypotStartError when port is busy."""

    def test_port_in_use_raises_error(self):
        """Occupy a port, then verify the check raises HoneypotStartError."""
        # Bind a socket to a port first
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 29999))
        blocker.listen(1)

        try:
            config = {
                "id": "port-check-test",
                "type": "http",
                "port": 29999,
                "host": "127.0.0.1",
            }
            honeypot = HTTPHoneypot(config)

            with self.assertRaises(HoneypotStartError) as ctx:
                honeypot._check_port_available()

            self.assertIn("29999", str(ctx.exception))
            self.assertIn("already in use", str(ctx.exception))
        finally:
            blocker.close()

    def test_port_available_no_error(self):
        """When the port is free, _check_port_available should not raise."""
        config = {
            "id": "port-free-test",
            "type": "http",
            "port": 29998,
            "host": "127.0.0.1",
        }
        honeypot = HTTPHoneypot(config)
        # Should not raise
        honeypot._check_port_available()

    def test_start_calls_port_check_http(self):
        """HTTP start() should fail early if port is occupied."""
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 29997))
        blocker.listen(1)

        try:
            config = {
                "id": "http-port-block",
                "type": "http",
                "port": 29997,
                "host": "127.0.0.1",
            }
            honeypot = HTTPHoneypot(config)
            with self.assertRaises(HoneypotStartError):
                honeypot.start()
        finally:
            blocker.close()

    def test_start_calls_port_check_ssh(self):
        """SSH start() should fail early if port is occupied."""
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 29996))
        blocker.listen(1)

        try:
            config = {
                "id": "ssh-port-block",
                "type": "ssh",
                "port": 29996,
                "host": "127.0.0.1",
            }
            honeypot = SSHHoneypot(config)
            with self.assertRaises(HoneypotStartError):
                honeypot.start()
        finally:
            blocker.close()

    def test_start_calls_port_check_ftp(self):
        """FTP start() should fail early if port is occupied."""
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 29995))
        blocker.listen(1)

        try:
            config = {
                "id": "ftp-port-block",
                "type": "ftp",
                "port": 29995,
                "host": "127.0.0.1",
            }
            honeypot = FTPHoneypot(config)
            with self.assertRaises(HoneypotStartError):
                honeypot.start()
        finally:
            blocker.close()


# ---------------------------------------------------------------------------
# Max connections enforcement
# ---------------------------------------------------------------------------

class TestMaxConnectionsEnforcement(unittest.TestCase):
    """Verify that honeypots reject connections when at max_connections."""

    def test_http_max_connections_rejects(self):
        """HTTP honeypot should reject when at max connections limit."""
        config = {
            "id": "http-max-conn",
            "type": "http",
            "port": 29090,
            "host": "127.0.0.1",
            "max_connections": 2,
        }
        honeypot = HTTPHoneypot(config)
        _collect_events(honeypot)

        # Simulate connections filling up via the base class connections list
        honeypot.connections = [{"id": 1, "status": "active"}, {"id": 2, "status": "active"}]

        self.assertFalse(honeypot._can_accept_connection())

        # Remove one connection to verify it accepts again
        honeypot.connections.pop()
        self.assertTrue(honeypot._can_accept_connection())

    def test_ssh_max_connections_rejects(self):
        """SSH honeypot should reject when at max connections limit."""
        config = {
            "id": "ssh-max-conn",
            "type": "ssh",
            "port": 29091,
            "host": "127.0.0.1",
            "max_connections": 1,
        }
        honeypot = SSHHoneypot(config)

        honeypot.connections = [{"id": 1, "status": "active"}]
        self.assertFalse(honeypot._can_accept_connection())

    def test_ftp_max_connections_rejects(self):
        """FTP honeypot should reject when at max connections limit."""
        config = {
            "id": "ftp-max-conn",
            "type": "ftp",
            "port": 29092,
            "host": "127.0.0.1",
            "max_connections": 3,
        }
        honeypot = FTPHoneypot(config)

        honeypot.connections = [{"id": i, "status": "active"} for i in range(3)]
        self.assertFalse(honeypot._can_accept_connection())

    def test_default_max_connections_is_100(self):
        """When max_connections is not configured, default to 100."""
        config = {
            "id": "default-max",
            "type": "http",
            "port": 29093,
            "host": "127.0.0.1",
        }
        honeypot = HTTPHoneypot(config)
        # With 0 connections it should accept
        self.assertTrue(honeypot._can_accept_connection())
        # With 100 connections it should not
        honeypot.connections = [{"id": i} for i in range(100)]
        self.assertFalse(honeypot._can_accept_connection())

    def test_http_handle_client_rejects_at_limit(self):
        """HTTP _handle_client should close socket when at limit."""
        config = {
            "id": "http-reject",
            "type": "http",
            "port": 29094,
            "host": "127.0.0.1",
            "max_connections": 0,  # reject all
        }
        honeypot = HTTPHoneypot(config)

        mock_socket = MagicMock()
        honeypot._handle_client(mock_socket, ("10.0.0.1", 12345))
        mock_socket.close.assert_called()

    def test_ssh_handle_client_rejects_at_limit(self):
        """SSH _handle_client should close socket when at limit."""
        config = {
            "id": "ssh-reject",
            "type": "ssh",
            "port": 29095,
            "host": "127.0.0.1",
            "max_connections": 0,
        }
        honeypot = SSHHoneypot(config)

        mock_socket = MagicMock()
        honeypot._handle_client(mock_socket, ("10.0.0.1", 12345))
        mock_socket.close.assert_called()

    def test_ftp_handle_client_rejects_at_limit(self):
        """FTP _handle_client should close socket when at limit."""
        config = {
            "id": "ftp-reject",
            "type": "ftp",
            "port": 29096,
            "host": "127.0.0.1",
            "max_connections": 0,
        }
        honeypot = FTPHoneypot(config)

        mock_socket = MagicMock()
        honeypot._handle_client(mock_socket, ("10.0.0.1", 12345))
        mock_socket.close.assert_called()


# ---------------------------------------------------------------------------
# SSH improved credential logging
# ---------------------------------------------------------------------------

class TestSSHImprovedCredentialLogging(unittest.TestCase):
    """Verify that the SSH honeypot always logs auth attempts and raw data."""

    def test_extract_credentials_returns_tuple(self):
        config = {
            "id": "ssh-cred-test",
            "type": "ssh",
            "port": 29100,
            "host": "127.0.0.1",
        }
        honeypot = SSHHoneypot(config)
        username, password = honeypot._extract_credentials("admin\nsecret\n")
        self.assertEqual(username, "admin")
        self.assertEqual(password, "secret")

    def test_extract_credentials_empty_data(self):
        config = {
            "id": "ssh-cred-empty",
            "type": "ssh",
            "port": 29101,
            "host": "127.0.0.1",
        }
        honeypot = SSHHoneypot(config)
        username, password = honeypot._extract_credentials("")
        self.assertEqual(username, "")
        self.assertEqual(password, "")


# ---------------------------------------------------------------------------
# FTP directory access / listing logging
# ---------------------------------------------------------------------------

class TestFTPDirectoryLogging(unittest.TestCase):
    """Verify that CWD and LIST/NLST commands produce the correct events."""

    def setUp(self):
        self.config = {
            "id": "ftp-dir-test",
            "type": "ftp",
            "port": 29110,
            "host": "127.0.0.1",
        }
        self.honeypot = FTPHoneypot(self.config)
        self.events = _collect_events(self.honeypot)

    def test_cwd_logs_ftp_directory_access(self):
        """CWD to a valid directory logs ftp_directory_access with success=True."""
        mock_socket = MagicMock()
        client_info = {"ip": "10.0.0.1", "port": 9999}

        # Simulate a minimal FTP session: USER, PASS, CWD, QUIT
        mock_socket.recv.side_effect = [
            b"USER admin\r\n",
            b"PASS secret\r\n",
            b"CWD /home\r\n",
            b"QUIT\r\n",
        ]

        self.honeypot._handle_ftp_session(mock_socket, client_info)

        dir_events = _find_events(self.events, "ftp_directory_access")
        self.assertTrue(len(dir_events) >= 1, "Expected at least one ftp_directory_access event")
        self.assertTrue(dir_events[0]["data"]["success"])
        self.assertEqual(dir_events[0]["data"]["directory"], "/home")

    def test_cwd_invalid_directory_logs_failure(self):
        """CWD to a nonexistent directory logs ftp_directory_access with success=False."""
        mock_socket = MagicMock()
        client_info = {"ip": "10.0.0.1", "port": 9999}

        mock_socket.recv.side_effect = [
            b"USER admin\r\n",
            b"PASS secret\r\n",
            b"CWD /nonexistent\r\n",
            b"QUIT\r\n",
        ]

        self.honeypot._handle_ftp_session(mock_socket, client_info)

        dir_events = _find_events(self.events, "ftp_directory_access")
        self.assertTrue(len(dir_events) >= 1)
        self.assertFalse(dir_events[0]["data"]["success"])

    def test_list_logs_ftp_directory_listing(self):
        """LIST command logs ftp_directory_listing event."""
        mock_socket = MagicMock()
        client_info = {"ip": "10.0.0.1", "port": 9999}

        mock_socket.recv.side_effect = [
            b"USER admin\r\n",
            b"PASS secret\r\n",
            b"LIST\r\n",
            b"QUIT\r\n",
        ]

        self.honeypot._handle_ftp_session(mock_socket, client_info)

        listing_events = _find_events(self.events, "ftp_directory_listing")
        self.assertTrue(len(listing_events) >= 1, "Expected at least one ftp_directory_listing event")
        self.assertEqual(listing_events[0]["data"]["command"], "LIST")

    def test_nlst_logs_ftp_directory_listing(self):
        """NLST command logs ftp_directory_listing event."""
        mock_socket = MagicMock()
        client_info = {"ip": "10.0.0.1", "port": 9999}

        mock_socket.recv.side_effect = [
            b"USER admin\r\n",
            b"PASS secret\r\n",
            b"NLST\r\n",
            b"QUIT\r\n",
        ]

        self.honeypot._handle_ftp_session(mock_socket, client_info)

        listing_events = _find_events(self.events, "ftp_directory_listing")
        self.assertTrue(len(listing_events) >= 1)
        self.assertEqual(listing_events[0]["data"]["command"], "NLST")


# ---------------------------------------------------------------------------
# HTTP attack detection integration (events emitted)
# ---------------------------------------------------------------------------

class TestHTTPAttackDetectionEvents(unittest.TestCase):
    """Verify that attack_detected events are emitted via log_event."""

    def test_attack_event_emitted_on_sqli(self):
        config = {
            "id": "http-event-test",
            "type": "http",
            "port": 29120,
            "host": "127.0.0.1",
            "max_connections": 100,
        }
        honeypot = HTTPHoneypot(config)
        events = _collect_events(honeypot)

        # Build a fake HTTP request with SQL injection in the body
        # (avoid spaces in path which break HTTP parsing)
        raw_request = "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nusername=admin' OR '1'='1"
        mock_socket = MagicMock()
        mock_socket.recv.return_value = raw_request.encode("utf-8")

        honeypot._handle_client(mock_socket, ("10.0.0.1", 54321))

        attack_events = _find_events(events, "attack_detected")
        self.assertTrue(len(attack_events) >= 1, "Expected at least one attack_detected event")

        attack_types = [e["data"]["attack_type"] for e in attack_events]
        self.assertIn("sql_injection", attack_types)

    def test_attack_event_severity_is_high(self):
        config = {
            "id": "http-severity-test",
            "type": "http",
            "port": 29121,
            "host": "127.0.0.1",
            "max_connections": 100,
        }
        honeypot = HTTPHoneypot(config)
        events = _collect_events(honeypot)

        raw_request = "GET /<script>alert(1)</script> HTTP/1.1\r\nHost: evil.com\r\n\r\n"
        mock_socket = MagicMock()
        mock_socket.recv.return_value = raw_request.encode("utf-8")

        honeypot._handle_client(mock_socket, ("10.0.0.1", 54322))

        attack_events = _find_events(events, "attack_detected")
        self.assertTrue(len(attack_events) >= 1)
        for ev in attack_events:
            self.assertEqual(ev["severity"], "high")


if __name__ == "__main__":
    unittest.main()
