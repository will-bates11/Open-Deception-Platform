import logging
import socket
import threading
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from core.event_schema import normalize_event

# Severity of every event type the bundled honeypots emit. Equivalent actions
# share a severity on every protocol. tests/test_event_severity.py fails when a
# honeypot emits an event type that is not listed here.
SEVERITY_MAP: Dict[str, str] = {
    # Lifecycle and connection bookkeeping
    "honeypot_started": "low",
    "honeypot_stopped": "low",
    "config_updated": "low",
    "connection_started": "low",
    "connection_closed": "low",
    # Routine protocol activity
    "dns_query": "low",
    "http_request": "low",
    "ftp_command": "low",
    "ftp_directory_listing": "low",
    # Authentication attempts and results
    "ftp_auth_attempt": "medium",
    "mysql_login_attempt": "medium",
    "mysql_auth_success": "medium",
    "smtp_auth_attempt": "medium",
    "ssh_auth_attempt": "medium",
    "telnet_login_attempt": "medium",
    "telnet_auth_success": "medium",
    # Interaction after access: commands, queries, transfers, submitted content
    "ftp_directory_access": "medium",
    "ftp_file_download": "medium",
    "ftp_file_upload": "medium",
    "http_post_data": "medium",
    "mysql_query": "medium",
    "smtp_message_received": "medium",
    "telnet_command": "medium",
    # Detections
    "attack_detected": "high",
    "brute_force_detected": "high",
    "dns_tunnel_suspected": "high",
    "mysql_attack_detected": "high",
    "scanner_detected": "high",
    "telnet_suspicious_command": "high",
    "telnet_download_attempt": "high",
}


class HoneypotError(Exception):
    """Base exception for honeypot errors."""

    pass


class HoneypotStartError(HoneypotError):
    """Raised when a honeypot fails to start."""

    pass


class HoneypotStopError(HoneypotError):
    """Raised when a honeypot fails to stop."""

    pass


class BaseHoneypot(ABC):
    """Base class for all honeypot implementations."""

    def __init__(self, config: Dict[str, Any], event_callback: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.logger = logging.getLogger(__name__)
        self.config = config
        self.id = config.get("id", "")
        self.type = config.get("type", "")
        self.status = "stopped"
        self.start_time: Optional[datetime] = None
        # Live connections only. Entries are removed when a connection ends, so
        # the length is the current concurrency, not a lifetime total.
        self.connections: List[Dict[str, Any]] = []
        self._connections_lock = threading.Lock()
        self._connection_sequence = 0
        self.event_callback = event_callback
        self._session_local = threading.local()
        self._setup_logging()

    def _setup_logging(self) -> None:
        """Setup logging for the honeypot."""
        log_level = self.config.get("log_level", "INFO")
        self.logger.setLevel(getattr(logging, log_level.upper()))

    def _generate_session_id(self) -> str:
        """Generate a unique session ID for a connection."""
        return str(uuid.uuid4())

    @property
    def _current_session_id(self) -> str:
        """Current session ID for this thread (empty string if unset)."""
        return getattr(self._session_local, "session_id", None) or ""

    @_current_session_id.setter
    def _current_session_id(self, value: str) -> None:
        self._session_local.session_id = value

    @abstractmethod
    def start(self) -> None:
        """Start the honeypot service."""
        pass

    @abstractmethod
    def stop(self) -> None:
        """Stop the honeypot service."""
        pass

    @abstractmethod
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        pass

    def get_status(self) -> Dict[str, Any]:
        """Get the current status of the honeypot."""
        return {
            "id": self.id,
            "type": self.type,
            "status": self.status,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "connections": len(self.connections),
            "config": self.config,
        }

    def log_event(self, event_type: str, data: Dict[str, Any]) -> None:
        """Log an event from the honeypot.

        Determines severity from event_type, logs the event, and forwards
        it to the event_callback (EventBus) if one is registered.

        The session_id is extracted from the data dict if present (preferred,
        thread-safe for concurrent connections). Falls back to
        ``_current_session_id`` on the instance for single-threaded /
        Twisted-based honeypots.
        """
        event = normalize_event(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "honeypot_id": self.id,
                "honeypot_type": self.type,
                "event_type": event_type,
                "severity": SEVERITY_MAP.get(event_type, "low"),
                "session_id": data.get("session_id", "") or getattr(self._session_local, "session_id", None) or "",
                "data": data,
            }
        )
        # Payloads hold captured credentials and attacker-controlled text. The
        # application log gets a summary; the payload is available at DEBUG.
        self.logger.info(
            "Event: type=%s severity=%s honeypot=%s source=%s session=%s",
            event["event_type"],
            event["severity"],
            self.id,
            event.get("source_ip") or "-",
            event.get("session_id") or "-",
        )
        self.logger.debug("Event payload: %s", event)

        if self.event_callback:
            try:
                self.event_callback(event)
            except Exception as e:
                self.logger.error(f"Error in event callback: {e}")

    def add_connection(self, client_info: Dict[str, Any]) -> int:
        """Add a new connection to the tracking list.

        Generates a unique session_id and injects it into *client_info* so
        that all subsequent ``log_event`` calls that spread ``**client_info``
        into their data dict will automatically carry the session_id.

        Every tracked connection must be released with ``remove_connection`` or
        ``close_connection`` when it ends.
        """
        session_id = self._generate_session_id()
        client_info["session_id"] = session_id
        self._session_local.session_id = session_id
        with self._connections_lock:
            # A sequence, not the list length: IDs must stay unique after removals.
            self._connection_sequence += 1
            connection_id = self._connection_sequence
            connection = {
                "id": connection_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "client_info": client_info,
                "session_id": session_id,
                "status": "active",
            }
            self.connections.append(connection)
        self.log_event("connection_started", connection)
        return connection_id

    def _release(self, connection: Dict[str, Any], details: Optional[Dict[str, Any]] = None) -> None:
        connection["status"] = "closed"
        connection["end_time"] = datetime.now(timezone.utc).isoformat()
        # One event marks the end of a connection. Anything a protocol learned
        # during the session travels with it instead of in a second event.
        self.log_event("connection_closed", {**(details or {}), **connection})

    def remove_connection(self, connection_id: int) -> None:
        """Remove a connection from the tracking list."""
        with self._connections_lock:
            for index, connection in enumerate(self.connections):
                if connection["id"] == connection_id:
                    self.connections.pop(index)
                    break
            else:
                return
        self._release(connection)

    def close_connection(self, client_info: Optional[Dict[str, Any]], details: Optional[Dict[str, Any]] = None) -> None:
        """Release the connection that ``add_connection`` registered for *client_info*.

        *details* are protocol-specific facts about the finished session, added
        to the ``connection_closed`` event.
        """
        session_id = (client_info or {}).get("session_id")
        if not session_id:
            return
        with self._connections_lock:
            for index, connection in enumerate(self.connections):
                if connection.get("session_id") == session_id:
                    self.connections.pop(index)
                    break
            else:
                return
        self._release(connection, details)

    def get_connections(self) -> List[Dict[str, Any]]:
        """Get all current connections."""
        return self.connections

    def update_config(self, new_config: Dict[str, Any]) -> None:
        """Update the honeypot configuration."""
        self.config.update(new_config)
        self.log_event("config_updated", {"new_config": new_config})

    def validate_config(self) -> bool:
        """Validate the honeypot configuration."""
        required_fields = ["id", "type", "port"]
        for field in required_fields:
            if field not in self.config:
                self.logger.error(f"Missing required configuration field: {field}")
                return False
        return True

    def _check_port_available(self) -> None:
        """Check if the configured port is available for binding.

        Raises HoneypotStartError if the port is already in use.
        """
        host = self.config.get("host", "0.0.0.0")
        port = self.config.get("port")
        if port is None:
            return
        probe_host = "127.0.0.1" if host == "0.0.0.0" else host
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_socket:
            probe_socket.settimeout(0.25)
            if probe_socket.connect_ex((probe_host, port)) == 0:
                raise HoneypotStartError(f"Port {port} is already in use")

        test_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            test_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            test_socket.bind((host, port))
        except OSError:
            raise HoneypotStartError(f"Port {port} is already in use")
        finally:
            test_socket.close()

    def _can_accept_connection(self) -> bool:
        """Check if the honeypot can accept another connection.

        Returns False if the number of concurrently open connections has
        reached the configured max_connections limit.
        """
        max_connections = getattr(self, "max_connections", None) or self.config.get("max_connections", 100)
        with self._connections_lock:
            return len(self.connections) < max_connections

    def cleanup(self) -> None:
        """Cleanup resources before shutdown."""
        # Close all active connections
        for conn in list(self.connections):
            self.remove_connection(conn["id"])

        # Reset state
        self.status = "stopped"
        self.start_time = None
        self.connections = []

    def __enter__(self):
        """Context manager entry."""
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.stop()
        self.cleanup()
