from typing import Any, Dict

from twisted.internet import endpoints, reactor
from twisted.mail import smtp

from core.reactor_manager import ensure_reactor_running
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError


class CustomSMTPMessage:
    """Custom SMTP message for the honeypot."""

    def __init__(self, honeypot: "SMTPHoneypot", client_info: Dict[str, Any]):
        self.honeypot = honeypot
        self.client_info = client_info
        self.data = []

    def lineReceived(self, line):
        """Handle received line."""
        self.data.append(line)

    def eomReceived(self):
        """Handle end of message."""
        message_info = {
            "data": b"\n".join(self.data).decode("utf-8", errors="replace"),
            "timestamp": self.honeypot._get_current_timestamp().isoformat(),
        }
        self.honeypot.log_event("smtp_message_received", {**self.client_info, **message_info})
        return None


class CustomSMTPFactory(smtp.SMTPFactory):
    """Custom SMTP factory for the honeypot."""

    def __init__(self, honeypot: "SMTPHoneypot"):
        super().__init__()
        self.honeypot = honeypot

    def buildProtocol(self, addr):
        """Build the protocol."""
        return CustomSMTP(self.honeypot)


class CustomSMTP(smtp.SMTP):
    """Custom SMTP protocol for the honeypot."""

    def __init__(self, honeypot: "SMTPHoneypot"):
        super().__init__()
        self.honeypot = honeypot
        self.client_info = None

    def connectionMade(self):
        """Handle new connection."""
        self.client_info = {
            "ip": self.transport.getPeer().host,
            "port": self.transport.getPeer().port,
            "timestamp": self.honeypot._get_current_timestamp().isoformat(),
        }
        self.honeypot.handle_connection(self.client_info)
        self.sendCode(220, b"SMTP server ready")

    def validateFrom(self, helo, origin):
        """Validate sender."""
        # Twisted hands over Address objects. Events must hold plain strings.
        self.client_info["sender"] = str(origin)
        return origin

    def validateTo(self, user):
        """Validate recipient."""
        if "recipients" not in self.client_info:
            self.client_info["recipients"] = []
        self.client_info["recipients"].append(str(user.dest))
        return lambda: CustomSMTPMessage(self.honeypot, self.client_info)

    def connectionLost(self, reason):
        """Handle connection loss."""
        self.honeypot.log_event("smtp_connection_lost", dict(self.client_info or {}))
        self.honeypot.close_connection(self.client_info)


class SMTPHoneypot(BaseHoneypot):
    """SMTP honeypot implementation."""

    def __init__(self, config: Dict[str, Any], **kwargs):
        super().__init__(config, **kwargs)
        self.port = config.get("port", 2525)
        self.factory = None
        self._listening_port = None

    def _store_listening_port(self, listening_port):
        """Retain the Twisted listener so asset removal can close it."""
        self._listening_port = listening_port
        return listening_port

    def start(self) -> None:
        """Start the SMTP honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")

            # Create factory
            self.factory = CustomSMTPFactory(self)

            # Create endpoint
            endpoint = endpoints.TCP4ServerEndpoint(reactor, self.port)
            listener = endpoint.listen(self.factory)
            if listener is not None:
                listener.addCallback(self._store_listening_port)

            ensure_reactor_running()

            self.status = "running"
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"SMTP honeypot started on port {self.port}")

        except Exception as e:
            self.logger.error(f"Failed to start SMTP honeypot: {e}")
            raise HoneypotStartError(f"Failed to start SMTP honeypot: {e}")

    def stop(self) -> None:
        """Stop the SMTP honeypot."""
        try:
            if self._listening_port is not None:
                reactor.callFromThread(self._listening_port.stopListening)
                self._listening_port = None
            self.status = "stopped"
            self.logger.info("SMTP honeypot stopped")

        except Exception as e:
            self.logger.error(f"Failed to stop SMTP honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop SMTP honeypot: {e}")

    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)
        self.log_event("smtp_connection", client_info)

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
