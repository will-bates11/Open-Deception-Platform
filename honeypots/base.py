import logging
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

# Severity mapping: event_type -> severity level
SEVERITY_MAP: Dict[str, str] = {
    "connection_started": "low",
    "connection_closed": "low",
    "config_updated": "low",
    "auth_attempt": "medium",
    "command_executed": "medium",
    "file_access": "medium",
    "attack_detected": "high",
    "brute_force_detected": "high",
    "exploit_attempt": "high",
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
        self.connections: List[Dict[str, Any]] = []
        self.event_callback = event_callback
        self._setup_logging()

    def _setup_logging(self) -> None:
        """Setup logging for the honeypot."""
        log_level = self.config.get("log_level", "INFO")
        self.logger.setLevel(getattr(logging, log_level.upper()))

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
        """
        severity = SEVERITY_MAP.get(event_type, "low")
        source_ip = data.get("source_ip", data.get("client_info", {}).get("ip", ""))

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "honeypot_id": self.id,
            "honeypot_type": self.type,
            "event_type": event_type,
            "severity": severity,
            "source_ip": source_ip,
            "data": data,
        }
        self.logger.info(f"Event: {event}")

        if self.event_callback:
            try:
                self.event_callback(event)
            except Exception as e:
                self.logger.error(f"Error in event callback: {e}")

    def add_connection(self, client_info: Dict[str, Any]) -> None:
        """Add a new connection to the tracking list."""
        connection = {
            "id": len(self.connections) + 1,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "client_info": client_info,
            "status": "active",
        }
        self.connections.append(connection)
        self.log_event("connection_started", connection)

    def remove_connection(self, connection_id: int) -> None:
        """Remove a connection from the tracking list."""
        for i, conn in enumerate(self.connections):
            if conn["id"] == connection_id:
                conn["status"] = "closed"
                conn["end_time"] = datetime.now(timezone.utc).isoformat()
                self.log_event("connection_closed", conn)
                self.connections.pop(i)
                break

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

    def cleanup(self) -> None:
        """Cleanup resources before shutdown."""
        # Close all active connections
        for conn in self.connections:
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
