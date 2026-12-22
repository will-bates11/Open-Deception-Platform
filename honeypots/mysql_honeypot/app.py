import os
import re
import struct
from datetime import UTC
from typing import Any, Dict, List, Tuple

from twisted.internet import reactor
from twisted.internet.protocol import Factory, Protocol

from core.reactor_manager import ensure_reactor_running
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

# MySQL command bytes
COM_QUIT = 0x01
COM_QUERY = 0x03

# Capability flags used in the server greeting
_CAP_LONG_PASSWORD = 0x00000001
_CAP_LONG_FLAG = 0x00000004
_CAP_CONNECT_WITH_DB = 0x00000008
_CAP_PROTOCOL_41 = 0x00000200
_CAP_TRANSACTIONS = 0x00002000
_CAP_SECURE_CONNECTION = 0x00008000
_CAP_PLUGIN_AUTH = 0x00080000

_SERVER_CAPS = (
    _CAP_LONG_PASSWORD
    | _CAP_LONG_FLAG
    | _CAP_CONNECT_WITH_DB
    | _CAP_PROTOCOL_41
    | _CAP_TRANSACTIONS
    | _CAP_SECURE_CONNECTION
    | _CAP_PLUGIN_AUTH
)


def _make_packet(payload: bytes, sequence: int) -> bytes:
    """Wrap payload in a MySQL wire-protocol packet header."""
    length = len(payload)
    header = struct.pack("<I", length)[:3] + bytes([sequence & 0xFF])
    return header + payload


DEFAULT_SERVER_VERSION = "5.7.42-0ubuntu0.18.04.1"
_VERSION_PATTERN = re.compile(r"^[A-Za-z0-9._+~-]{1,60}$")


def _build_handshake_v10(server_version: str = DEFAULT_SERVER_VERSION) -> bytes:
    """Build a MySQL Initial Handshake Packet (protocol version 10)."""
    auth_data = os.urandom(20)  # 20 bytes total, split 8 + 12
    part1 = auth_data[:8]
    part2 = auth_data[8:] + b"\x00"  # 12 bytes + null terminator = 13 bytes

    payload = (
        b"\x0a"  # protocol version 10
        + server_version.encode("ascii")
        + b"\x00"  # server version, null-terminated
        + struct.pack("<I", 1)  # connection id
        + part1  # auth-plugin-data part 1 (8 bytes)
        + b"\x00"  # filler
        + struct.pack("<H", _SERVER_CAPS & 0xFFFF)  # capability flags lower 2 bytes
        + b"\x2d"  # character set utf8mb4 (45)
        + struct.pack("<H", 0x0002)  # status flags SERVER_STATUS_AUTOCOMMIT
        + struct.pack("<H", (_SERVER_CAPS >> 16) & 0xFFFF)  # capability flags upper 2 bytes
        + bytes([len(auth_data) + 1])  # auth-plugin-data length (21)
        + b"\x00" * 10  # reserved
        + part2  # auth-plugin-data part 2 (13 bytes)
        + b"mysql_clear_password\x00"  # auth plugin name
    )
    return _make_packet(payload, sequence=0)


def _make_ok_packet(sequence: int) -> bytes:
    """Build a MySQL OK packet."""
    payload = (
        b"\x00"  # OK indicator
        + b"\x00"  # affected rows (length-encoded int 0)
        + b"\x00"  # last insert id (length-encoded int 0)
        + struct.pack("<H", 0x0002)  # status flags SERVER_STATUS_AUTOCOMMIT
        + struct.pack("<H", 0)  # warnings
    )
    return _make_packet(payload, sequence)


# Pre-built OK packet with sequence 2 (used for login acknowledgement)
MYSQL_OK_PACKET = _make_ok_packet(2)


class MySQLProtocol(Protocol):
    """Custom MySQL protocol for the honeypot."""

    def __init__(self, honeypot: "MySQLHoneypot"):
        super().__init__()
        self.honeypot = honeypot
        self.client_info = None
        self.username = None
        self.password = None
        self.database = None
        self.authenticated = False
        self.query_count = 0
        self.session_id = None

    def connectionMade(self):
        """Handle new connection - send properly framed Initial Handshake Packet."""
        self.client_info = {
            "ip": self.transport.getPeer().host,
            "port": self.transport.getPeer().port,
            "timestamp": self.honeypot._get_current_timestamp().isoformat(),
        }
        self.honeypot.handle_connection(self.client_info)
        self.session_id = self.client_info.get("session_id")

        # Send MySQL Initial Handshake Packet with proper wire-protocol framing
        self.transport.write(_build_handshake_v10(self.honeypot.server_version))

    def dataReceived(self, data):
        """Handle received data."""
        if not self.authenticated:
            self._handle_login(data)
        else:
            self._handle_command(data)

    def _handle_login(self, data):
        """Parse HandshakeResponse41, extract credentials, send OK packet.

        HandshakeResponse41 layout (after the 4-byte packet header):
          4 bytes  client capabilities
          4 bytes  max-packet-size
          1 byte   character set
         23 bytes  filler (zeros)
          n bytes  username, null-terminated
          1 byte   auth-response length
          n bytes  auth-response (20-byte scramble for mysql_native_password,
                   plaintext for mysql_clear_password)
          n bytes  database name, null-terminated (optional)

        We advertise mysql_clear_password so clients that support it will send
        the password as plaintext. If a client still sends the 20-byte
        mysql_native_password scramble we log it as hex since the plaintext is
        not recoverable from the hash.
        """
        try:
            # data includes the 4-byte MySQL packet header; payload starts at offset 4
            if len(data) < 36:
                self.transport.loseConnection()
                return

            offset = 4  # skip [length LE 3 bytes][sequence 1 byte]
            # client capabilities (4), max-packet (4), charset (1), filler (23)
            offset += 4 + 4 + 1 + 23  # = 36 total from start of data

            # Extract null-terminated username
            null_pos = data.index(b"\x00", offset)
            self.username = data[offset:null_pos].decode("utf-8", errors="replace")
            offset = null_pos + 1

            # auth-response is length-encoded: 1 byte length + N bytes of data
            if offset < len(data):
                auth_len = data[offset]
                offset += 1
                auth_bytes = data[offset : offset + auth_len]
                if auth_len == 20:
                    # 20-byte value is a mysql_native_password scrambled hash;
                    # plaintext is not recoverable, log as hex only.
                    self.password = ""
                    auth_data_hex = auth_bytes.hex()
                else:
                    # mysql_clear_password or empty: decode as plaintext
                    self.password = auth_bytes.decode("utf-8", errors="replace")
                    auth_data_hex = auth_bytes.hex()
            else:
                self.password = ""
                auth_data_hex = ""

        except Exception:
            self.username = ""
            self.password = ""
            auth_data_hex = ""

        client_info = {
            "ip": self.transport.getPeer().host,
            "port": self.transport.getPeer().port,
            "username": self.username,
            "auth_data": auth_data_hex,
            "timestamp": self.honeypot._get_current_timestamp().isoformat(),
            "session_id": self.session_id,
        }
        self.honeypot.log_event("mysql_login_attempt", client_info)

        self.transport.write(_make_ok_packet(2))
        self.authenticated = True

        self.honeypot.log_event(
            "mysql_auth_success",
            {
                "username": self.username,
                "password": self.password,
                "auth_data": auth_data_hex,
                "ip": self.transport.getPeer().host,
                "port": self.transport.getPeer().port,
                "session_id": self.session_id,
            },
        )

    def _handle_command(self, data):
        """Parse MySQL command packets and handle COM_QUERY / COM_QUIT."""
        if len(data) < 5:
            return

        # MySQL packet: [3-byte length LE][1-byte sequence][payload]
        command_byte = data[4]

        if command_byte == COM_QUIT:
            self.transport.loseConnection()
            return

        if command_byte == COM_QUERY:
            self._handle_query(data)
            return

        # Unknown command -- send OK to keep session alive
        self.transport.write(_make_ok_packet(2))

    def _handle_query(self, data):
        """Handle a COM_QUERY packet: log query, detect attacks, respond."""
        # Extract SQL text from bytes after the command byte
        query_bytes = data[5:]
        try:
            query_text = query_bytes.decode("utf-8", errors="replace")
        except Exception:
            query_text = query_bytes.decode("latin-1", errors="replace")

        # Truncate to 2000 chars
        query_text = query_text[:2000]

        # Determine query type (first SQL keyword)
        query_type = self._extract_query_type(query_text)

        self.query_count += 1

        source_ip = self.transport.getPeer().host

        # Log the query event
        self.honeypot.log_event(
            "mysql_query",
            {
                "query_text": query_text,
                "query_type": query_type,
                "source_ip": source_ip,
                "session_id": self.session_id,
                "username": self.username,
                "query_number": self.query_count,
            },
        )

        # Detect attack patterns
        attacks = self.honeypot.detect_attacks(query_text)
        for attack in attacks:
            self.honeypot.log_event(
                "mysql_attack_detected",
                {
                    "attack_type": attack["attack_type"],
                    "matched_pattern": attack["matched_pattern"],
                    "query_text": query_text,
                    "query_type": query_type,
                    "source_ip": source_ip,
                    "session_id": self.session_id,
                    "username": self.username,
                },
            )

        # Send fake OK response
        self.transport.write(_make_ok_packet(2))

        # Check max_queries limit
        max_queries = self.honeypot.config.get("max_queries", 50)
        if self.query_count >= max_queries:
            self.transport.loseConnection()

    @staticmethod
    def _extract_query_type(query_text: str) -> str:
        """Extract the first SQL keyword from the query text."""
        stripped = query_text.strip()
        if not stripped:
            return "UNKNOWN"
        # The first word is the query type
        first_word = stripped.split()[0].upper()
        return first_word

    def connectionLost(self, reason):
        """Handle connection loss."""
        self.honeypot.close_connection(self.client_info)


class MySQLFactory(Factory):
    """Custom MySQL factory for the honeypot."""

    def __init__(self, honeypot: "MySQLHoneypot"):
        self.honeypot = honeypot

    def buildProtocol(self, addr):
        """Build the protocol."""
        return MySQLProtocol(self.honeypot)


class MySQLHoneypot(BaseHoneypot):
    """MySQL honeypot implementation."""

    def __init__(self, config: Dict[str, Any], **kwargs):
        super().__init__(config, **kwargs)
        self.port = config.get("port", 3306)
        configured_version = str(config.get("server_version") or "")
        # Version string announced in the handshake.
        self.server_version = (
            configured_version if _VERSION_PATTERN.match(configured_version) else DEFAULT_SERVER_VERSION
        )
        self.factory = None
        self._listening_port = None

        # Compiled attack detection patterns for SQL queries (case-insensitive)
        self._attack_patterns: List[Tuple[str, re.Pattern]] = [
            ("union_select", re.compile(r"UNION\s+(ALL\s+)?SELECT", re.IGNORECASE)),
            ("information_schema", re.compile(r"information_schema", re.IGNORECASE)),
            ("file_operations", re.compile(r"(LOAD_FILE\s*\(|INTO\s+(OUTFILE|DUMPFILE))", re.IGNORECASE)),
            ("drop_statement", re.compile(r"DROP\s+(TABLE|DATABASE)", re.IGNORECASE)),
            ("timing_attack", re.compile(r"(SLEEP\s*\(|BENCHMARK\s*\()", re.IGNORECASE)),
            ("version_probe", re.compile(r"(@@version|VERSION\s*\(\s*\))", re.IGNORECASE)),
        ]

    def detect_attacks(self, query_text: str) -> List[Dict[str, str]]:
        """Detect attack patterns in a SQL query.

        Returns a list of dicts with 'attack_type' and 'matched_pattern' keys.
        """
        detected: List[Dict[str, str]] = []
        for attack_type, pattern in self._attack_patterns:
            match = pattern.search(query_text)
            if match:
                detected.append(
                    {
                        "attack_type": attack_type,
                        "matched_pattern": match.group(0),
                    }
                )
        return detected

    def start(self) -> None:
        """Start the MySQL honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")

            # Create factory and start listening
            self.factory = MySQLFactory(self)
            self._listening_port = reactor.listenTCP(self.port, self.factory)

            ensure_reactor_running()

            self.status = "running"
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"MySQL honeypot started on port {self.port}")
            self.log_event("honeypot_started", {"host": "0.0.0.0", "port": self.port})

        except Exception as e:
            self.logger.error(f"Failed to start MySQL honeypot: {e}")
            raise HoneypotStartError(f"Failed to start MySQL honeypot: {e}")

    def stop(self) -> None:
        """Stop the MySQL honeypot."""
        try:
            was_running = self.status == "running"
            if self._listening_port is not None:
                try:
                    reactor.callFromThread(self._listening_port.stopListening)
                except Exception:
                    pass
                self._listening_port = None
            self.status = "stopped"
            self.logger.info("MySQL honeypot stopped")
            if was_running:
                self.log_event("honeypot_stopped", {})

        except Exception as e:
            self.logger.error(f"Failed to stop MySQL honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop MySQL honeypot: {e}")

    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)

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
