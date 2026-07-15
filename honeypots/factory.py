import logging
from typing import Any, Callable, Dict, Optional, Type

from honeypots.base import BaseHoneypot
from honeypots.dns_honeypot import DNSHoneypot
from honeypots.ftp_honeypot.app import FTPHoneypot
from honeypots.http_honeypot.app import HTTPHoneypot
from honeypots.mysql_honeypot import MySQLHoneypot
from honeypots.smtp_honeypot import SMTPHoneypot
from honeypots.ssh_honeypot.app import SSHHoneypot
from honeypots.telnet_honeypot import TelnetHoneypot


class HoneypotFactory:
    """Factory class for creating honeypot instances."""

    _honeypot_classes: Dict[str, Type[BaseHoneypot]] = {
        "http": HTTPHoneypot,
        "ftp": FTPHoneypot,
        "ssh": SSHHoneypot,
        "dns": DNSHoneypot,
        "smtp": SMTPHoneypot,
        "mysql": MySQLHoneypot,
        "telnet": TelnetHoneypot,
    }

    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self._instances: Dict[str, BaseHoneypot] = {}

    def create_honeypot(
        self,
        config: Dict[str, Any],
        event_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Optional[BaseHoneypot]:
        """Create a new honeypot instance based on the configuration.

        Args:
            config: Honeypot configuration dict.
            event_callback: Optional callback for forwarding events to the EventBus.

        Returns:
            A BaseHoneypot instance, or None if creation failed.
        """
        honeypot_id = config.get("id", "")
        if honeypot_id in self._instances:
            self.logger.error(f"Honeypot with ID {honeypot_id} already exists")
            return None

        honeypot = self.build_honeypot(config, event_callback)
        if honeypot is not None:
            self._instances[honeypot_id] = honeypot
        return honeypot

    def build_honeypot(
        self,
        config: Dict[str, Any],
        event_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Optional[BaseHoneypot]:
        """Build an unregistered honeypot for atomic runtime replacement."""
        try:
            honeypot_type = config.get("type", "").lower()
            honeypot_id = config.get("id", "")

            if not honeypot_type or not honeypot_id:
                self.logger.error("Missing required configuration: type or id")
                return None

            if honeypot_type not in self._honeypot_classes:
                self.logger.error(f"Unsupported honeypot type: {honeypot_type}")
                return None

            honeypot_class = self._honeypot_classes[honeypot_type]
            honeypot = honeypot_class(config, event_callback=event_callback)

            self.logger.info(f"Created {honeypot_type} honeypot with ID {honeypot_id}")
            return honeypot

        except Exception as e:
            self.logger.error(f"Failed to create honeypot: {e}")
            return None

    def replace_honeypot(self, honeypot_id: str, honeypot: BaseHoneypot) -> None:
        """Replace the registered runtime after its listener starts successfully."""
        self._instances[honeypot_id] = honeypot

    def get_honeypot(self, honeypot_id: str) -> Optional[BaseHoneypot]:
        """Get a honeypot instance by ID."""
        return self._instances.get(honeypot_id)

    def remove_honeypot(self, honeypot_id: str) -> bool:
        """Remove a honeypot instance by ID."""
        try:
            honeypot = self._instances.get(honeypot_id)
            if honeypot:
                if honeypot.status == "running":
                    honeypot.stop()
                del self._instances[honeypot_id]
                self.logger.info(f"Removed honeypot with ID {honeypot_id}")
                return True
            return False
        except Exception as e:
            self.logger.error(f"Failed to remove honeypot: {e}")
            return False

    def get_all_honeypots(self) -> Dict[str, BaseHoneypot]:
        """Get all honeypot instances."""
        return self._instances.copy()

    def get_honeypot_status(self, honeypot_id: str) -> Optional[Dict[str, Any]]:
        """Get the status of a honeypot by ID."""
        honeypot = self._instances.get(honeypot_id)
        if honeypot:
            return honeypot.get_status()
        return None

    def start_honeypot(self, honeypot_id: str) -> bool:
        """Start a honeypot by ID."""
        try:
            honeypot = self._instances.get(honeypot_id)
            if honeypot:
                honeypot.start()
                return True
            return False
        except Exception as e:
            self.logger.error(f"Failed to start honeypot: {e}")
            return False

    def stop_honeypot(self, honeypot_id: str) -> bool:
        """Stop a honeypot by ID."""
        try:
            honeypot = self._instances.get(honeypot_id)
            if honeypot:
                honeypot.stop()
                return True
            return False
        except Exception as e:
            self.logger.error(f"Failed to stop honeypot: {e}")
            return False

    def update_honeypot_config(self, honeypot_id: str, new_config: Dict[str, Any]) -> bool:
        """Update the configuration of a honeypot by ID."""
        try:
            honeypot = self._instances.get(honeypot_id)
            if honeypot:
                honeypot.update_config(new_config)
                return True
            return False
        except Exception as e:
            self.logger.error(f"Failed to update honeypot configuration: {e}")
            return False

    def cleanup(self) -> None:
        """Cleanup all honeypot instances."""
        for honeypot_id in list(self._instances.keys()):
            self.remove_honeypot(honeypot_id)
