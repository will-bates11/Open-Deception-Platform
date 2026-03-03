import re
from typing import Any, Dict, List, Tuple

from twisted.internet import endpoints, reactor

from core.reactor_manager import ensure_reactor_running
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

# MySQL OK packet: 7 bytes payload, sequence 2, OK indicator, affected rows 0,
# insert id 0, status SERVER_STATUS_AUTOCOMMIT, warnings 0.
MYSQL_OK_PACKET = b"\x07\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00"

# MySQL command bytes
COM_QUIT = 0x01
COM_QUERY = 0x03


class MySQLProtocol:
    """Custom MySQL protocol for the honeypot."""

    def __init__(self, honeypot: "MySQLHoneypot"):
        self.honeypot = honeypot
        self.client_info = None
        self.username = None
        self.password = None
        self.database = None
        self.authenticated = False
        self.query_count = 0
        self.session_id = None

    def connectionMade(self):
        """Handle new connection."""
        self.client_info = {
            "ip": self.transport.getPeer().host,
            "port": self.transport.getPeer().port,
            "timestamp": self.honeypot._get_current_timestamp(),
        }
        self.honeypot.handle_connection(self.client_info)
        self.session_id = self.client_info.get("session_id")

        # Send initial handshake
        self.transport.write(b"\x0a")  # Protocol version
        self.transport.write(b"5.7.0")  # Server version
        self.transport.write(b"\x00")  # Null terminator
        self.transport.write(b"\x01\x00\x00\x00")  # Thread ID
        self.transport.write(b"12345678")  # Salt
        self.transport.write(b"\x00")  # Null terminator
        self.transport.write(b"\x00")  # Server capabilities
        self.transport.write(b"\x00")  # Server language
        self.transport.write(b"\x00")  # Server status
        self.transport.write(b"\x00")  # Extended server capabilities
        self.transport.write(b"\x00")  # Authentication plugin length
        self.transport.write(b"\x00" * 10)  # Reserved
        self.transport.write(b"12345678")  # Salt part 2
        self.transport.write(b"\x00")  # Null terminator

    def dataReceived(self, data):
        """Handle received data."""
        if not self.authenticated:
            self._handle_login(data)
        else:
            self._handle_command(data)

    def _handle_login(self, data):
        """Parse login packet, extract credentials, send OK packet."""
        # Parse login request
        self.username = data[36:].split(b"\x00")[0].decode()
        self.password = data[36:].split(b"\x00")[1].decode()

        client_info = {
            "ip": self.transport.getPeer().host,
            "port": self.transport.getPeer().port,
            "username": self.username,
            "password": self.password,
            "timestamp": self.honeypot._get_current_timestamp(),
            "session_id": self.session_id,
        }
        self.honeypot.log_event("mysql_login_attempt", client_info)

        # Send OK packet to allow the client to proceed
        self.transport.write(MYSQL_OK_PACKET)
        self.authenticated = True

        # Log successful auth
        self.honeypot.log_event("mysql_auth_success", {
            "username": self.username,
            "password": self.password,
            "ip": self.transport.getPeer().host,
            "port": self.transport.getPeer().port,
            "session_id": self.session_id,
        })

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
        self.transport.write(MYSQL_OK_PACKET)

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
        self.honeypot.log_event("mysql_query", {
            "query_text": query_text,
            "query_type": query_type,
            "source_ip": source_ip,
            "session_id": self.session_id,
            "username": self.username,
            "query_number": self.query_count,
        })

        # Detect attack patterns
        attacks = self.honeypot.detect_attacks(query_text)
        for attack in attacks:
            self.honeypot.log_event("mysql_attack_detected", {
                "attack_type": attack["attack_type"],
                "matched_pattern": attack["matched_pattern"],
                "query_text": query_text,
                "query_type": query_type,
                "source_ip": source_ip,
                "session_id": self.session_id,
                "username": self.username,
            })

        # Send fake OK response
        self.transport.write(MYSQL_OK_PACKET)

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
        self.honeypot.log_event("mysql_connection_lost", self.client_info)


class MySQLFactory:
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
        self.factory = None

        # Compiled attack detection patterns for SQL queries (case-insensitive)
        self._attack_patterns: List[Tuple[str, re.Pattern]] = [
            ("union_select", re.compile(
                r"UNION\s+(ALL\s+)?SELECT", re.IGNORECASE
            )),
            ("information_schema", re.compile(
                r"information_schema", re.IGNORECASE
            )),
            ("file_operations", re.compile(
                r"(LOAD_FILE\s*\(|INTO\s+(OUTFILE|DUMPFILE))", re.IGNORECASE
            )),
            ("drop_statement", re.compile(
                r"DROP\s+(TABLE|DATABASE)", re.IGNORECASE
            )),
            ("timing_attack", re.compile(
                r"(SLEEP\s*\(|BENCHMARK\s*\()", re.IGNORECASE
            )),
            ("version_probe", re.compile(
                r"(@@version|VERSION\s*\(\s*\))", re.IGNORECASE
            )),
        ]

    def detect_attacks(self, query_text: str) -> List[Dict[str, str]]:
        """Detect attack patterns in a SQL query.

        Returns a list of dicts with 'attack_type' and 'matched_pattern' keys.
        """
        detected: List[Dict[str, str]] = []
        for attack_type, pattern in self._attack_patterns:
            match = pattern.search(query_text)
            if match:
                detected.append({
                    "attack_type": attack_type,
                    "matched_pattern": match.group(0),
                })
        return detected

    def start(self) -> None:
        """Start the MySQL honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")

            # Create factory
            self.factory = MySQLFactory(self)

            # Create endpoint
            endpoint = endpoints.TCP4ServerEndpoint(reactor, self.port)
            endpoint.listen(self.factory)

            ensure_reactor_running()

            self.status = "running"
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"MySQL honeypot started on port {self.port}")

        except Exception as e:
            self.logger.error(f"Failed to start MySQL honeypot: {e}")
            raise HoneypotStartError(f"Failed to start MySQL honeypot: {e}")

    def stop(self) -> None:
        """Stop the MySQL honeypot."""
        try:
            self.status = "stopped"
            self.logger.info("MySQL honeypot stopped")

        except Exception as e:
            self.logger.error(f"Failed to stop MySQL honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop MySQL honeypot: {e}")

    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)
        self.log_event("mysql_connection", client_info)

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
