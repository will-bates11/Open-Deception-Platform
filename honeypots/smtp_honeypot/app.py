import base64
import binascii
import uuid
from datetime import UTC
from typing import Any, Dict, List

from twisted.internet import endpoints, protocol, reactor
from twisted.protocols import basic, policies

from core.reactor_manager import ensure_reactor_running
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

DEFAULT_HOSTNAME = "mail01.localdomain"
DEFAULT_SOFTWARE = "Postfix"
DEFAULT_MAX_MESSAGE_BYTES = 64 * 1024
ADVERTISED_SIZE_LIMIT = 10 * 1024 * 1024
IDLE_TIMEOUT_SECONDS = 300
MAX_PROTOCOL_ERRORS = 10
MAX_RECIPIENTS = 100


def _decode(value: bytes) -> str:
    return value.decode("utf-8", errors="replace")


def _address(argument: str) -> str:
    """Extract the mailbox from a MAIL FROM or RCPT TO argument."""
    _, _, remainder = argument.partition(":")
    remainder = remainder.strip()
    if remainder.startswith("<") and ">" in remainder:
        return remainder[1 : remainder.index(">")]
    return remainder.split(" ", 1)[0]


class SMTPSession(basic.LineOnlyReceiver, policies.TimeoutMixin):
    """Minimal ESMTP server that accepts and records whatever a client submits.

    The implementation is self-contained so that the conversation never depends
    on mail-library validation hooks: every recognised command gets a plausible
    reply, and credentials and message content are captured as plain strings.
    """

    # Accept bare LF as well as CRLF; scripted clients often omit the CR.
    delimiter = b"\n"
    MAX_LENGTH = 4096

    def __init__(self, honeypot: "SMTPHoneypot"):
        self.honeypot = honeypot
        self.client_info: Dict[str, Any] = {}
        self.helo: str | None = None
        self.sender: str | None = None
        self.recipients: List[str] = []
        self.errors = 0
        self._in_data = False
        self._data_lines: List[bytes] = []
        self._data_size = 0
        self._data_truncated = False
        self._auth_stage: str | None = None
        self._auth_username = ""

    # -- connection lifecycle -------------------------------------------

    def connectionMade(self):
        peer = self.transport.getPeer()
        self.client_info = {
            "ip": peer.host,
            "port": peer.port,
            "timestamp": self.honeypot._get_current_timestamp().isoformat(),
        }
        self.honeypot.handle_connection(self.client_info)
        self.setTimeout(IDLE_TIMEOUT_SECONDS)
        self.reply(220, f"{self.honeypot.hostname} ESMTP {self.honeypot.software}")

    def connectionLost(self, reason):
        self.setTimeout(None)
        # The envelope collected so far is reported with the end of the connection.
        details = {key: value for key, value in self._event().items() if key not in self.client_info}
        self.honeypot.close_connection(self.client_info, details)

    def timeoutConnection(self):
        self.reply(421, f"4.4.2 {self.honeypot.hostname} Error: timeout exceeded")
        self.transport.loseConnection()

    # -- helpers --------------------------------------------------------

    def reply(self, code: int, *lines: str) -> None:
        """Send a single or multi-line SMTP reply."""
        for index, line in enumerate(lines):
            separator = " " if index == len(lines) - 1 else "-"
            self.transport.write(f"{code}{separator}{line}\r\n".encode("utf-8", errors="replace"))

    def _event(self, **fields: Any) -> Dict[str, Any]:
        """Return a detached event payload describing the session so far."""
        event = dict(self.client_info)
        if self.helo is not None:
            event["helo"] = self.helo
        if self.sender is not None:
            event["sender"] = self.sender
        if self.recipients:
            event["recipients"] = list(self.recipients)
        event.update(fields)
        return event

    def _protocol_error(self, code: int, text: str) -> None:
        self.errors += 1
        if self.errors > MAX_PROTOCOL_ERRORS:
            self.reply(421, f"4.7.0 {self.honeypot.hostname} Error: too many errors")
            self.transport.loseConnection()
            return
        self.reply(code, text)

    def _reset_transaction(self) -> None:
        self.sender = None
        self.recipients = []
        self._data_lines = []
        self._data_size = 0
        self._data_truncated = False

    # -- line handling --------------------------------------------------

    def lineLengthExceeded(self, line):
        self.reply(500, "5.5.2 Error: line too long")
        self.transport.loseConnection()

    def lineReceived(self, line: bytes) -> None:
        self.resetTimeout()
        line = line.rstrip(b"\r")
        if self._in_data:
            self._data_line(line)
        elif self._auth_stage:
            self._auth_response(line)
        else:
            self._command(line)

    def _command(self, line: bytes) -> None:
        text = _decode(line).strip()
        if not text:
            self._protocol_error(500, "5.5.2 Error: bad syntax")
            return
        verb, _, argument = text.partition(" ")
        handler = getattr(self, f"do_{verb.upper()}", None)
        if handler is None:
            self._protocol_error(502, "5.5.2 Error: command not recognized")
            return
        handler(argument.strip())

    def do_HELO(self, argument: str) -> None:
        if not argument:
            self._protocol_error(501, "Syntax: HELO hostname")
            return
        self.helo = argument
        self._reset_transaction()
        self.reply(250, self.honeypot.hostname)

    def do_EHLO(self, argument: str) -> None:
        if not argument:
            self._protocol_error(501, "Syntax: EHLO hostname")
            return
        self.helo = argument
        self._reset_transaction()
        self.reply(
            250,
            self.honeypot.hostname,
            "PIPELINING",
            f"SIZE {ADVERTISED_SIZE_LIMIT}",
            "VRFY",
            "AUTH PLAIN LOGIN",
            "ENHANCEDSTATUSCODES",
            "8BITMIME",
        )

    def do_MAIL(self, argument: str) -> None:
        if not argument.upper().startswith("FROM:"):
            self._protocol_error(501, "5.5.4 Syntax: MAIL FROM:<address>")
            return
        self._reset_transaction()
        self.sender = _address(argument)
        self.reply(250, "2.1.0 Ok")

    def do_RCPT(self, argument: str) -> None:
        if not argument.upper().startswith("TO:"):
            self._protocol_error(501, "5.5.4 Syntax: RCPT TO:<address>")
            return
        if self.sender is None:
            self._protocol_error(503, "5.5.1 Error: need MAIL command")
            return
        if len(self.recipients) >= MAX_RECIPIENTS:
            self.reply(452, "4.5.3 Error: too many recipients")
            return
        self.recipients.append(_address(argument))
        self.reply(250, "2.1.5 Ok")

    def do_DATA(self, argument: str) -> None:
        if not self.recipients:
            self._protocol_error(503, "5.5.1 Error: need RCPT command")
            return
        self._in_data = True
        self.reply(354, "End data with <CR><LF>.<CR><LF>")

    def _data_line(self, line: bytes) -> None:
        if line == b".":
            self._in_data = False
            self._message_complete()
            return
        if line.startswith(b".."):
            line = line[1:]
        self._data_size += len(line) + 1
        stored = sum(len(item) + 1 for item in self._data_lines)
        if stored + len(line) + 1 <= self.honeypot.max_message_bytes:
            self._data_lines.append(line)
        else:
            # Keep draining the message so the client sees a normal delivery,
            # but stop retaining content beyond the configured cap.
            self._data_truncated = True

    def _message_complete(self) -> None:
        queue_id = uuid.uuid4().hex[:11].upper()
        self.honeypot.log_event(
            "smtp_message_received",
            self._event(
                data=_decode(b"\n".join(self._data_lines)),
                size=self._data_size,
                truncated=self._data_truncated,
                queue_id=queue_id,
            ),
        )
        self._reset_transaction()
        self.reply(250, f"2.0.0 Ok: queued as {queue_id}")

    def do_AUTH(self, argument: str) -> None:
        mechanism, _, initial = argument.partition(" ")
        mechanism = mechanism.upper()
        initial = initial.strip()
        if mechanism == "PLAIN":
            if initial:
                self._auth_plain(initial.encode())
            else:
                self._auth_stage = "plain"
                self.reply(334, "")
        elif mechanism == "LOGIN":
            if initial:
                self._auth_username = self._b64(initial.encode())
                self._auth_stage = "login-password"
                self.reply(334, "UGFzc3dvcmQ6")
            else:
                self._auth_stage = "login-username"
                self.reply(334, "VXNlcm5hbWU6")
        else:
            self._protocol_error(504, "5.5.4 Error: unsupported authentication mechanism")

    @staticmethod
    def _b64(value: bytes) -> str:
        try:
            return _decode(base64.b64decode(value.strip(), validate=True))
        except (binascii.Error, ValueError):
            return _decode(value.strip())

    def _auth_response(self, line: bytes) -> None:
        stage, self._auth_stage = self._auth_stage, None
        if line.strip() == b"*":
            self.reply(501, "5.7.0 Authentication aborted")
        elif stage == "plain":
            self._auth_plain(line)
        elif stage == "login-username":
            self._auth_username = self._b64(line)
            self._auth_stage = "login-password"
            self.reply(334, "UGFzc3dvcmQ6")
        else:
            self._auth_complete("LOGIN", self._auth_username, self._b64(line))

    def _auth_plain(self, encoded: bytes) -> None:
        parts = self._b64(encoded).split("\x00")
        username = parts[1] if len(parts) >= 3 else parts[0]
        password = parts[2] if len(parts) >= 3 else ""
        self._auth_complete("PLAIN", username, password)

    def _auth_complete(self, mechanism: str, username: str, password: str) -> None:
        accepted = self.honeypot.accept_auth
        self.honeypot.log_event(
            "smtp_auth_attempt",
            self._event(username=username, password=password, mechanism=mechanism, success=accepted),
        )
        if accepted:
            self.reply(235, "2.7.0 Authentication successful")
        else:
            self.reply(535, "5.7.8 Error: authentication failed")

    def do_RSET(self, argument: str) -> None:
        self._reset_transaction()
        self.reply(250, "2.0.0 Ok")

    def do_NOOP(self, argument: str) -> None:
        self.reply(250, "2.0.0 Ok")

    def do_VRFY(self, argument: str) -> None:
        self.reply(252, "2.0.0 Cannot VRFY user, but will accept message and attempt delivery")

    def do_HELP(self, argument: str) -> None:
        self.reply(214, "2.0.0 Commands: HELO EHLO MAIL RCPT DATA RSET NOOP VRFY AUTH QUIT")

    def do_STARTTLS(self, argument: str) -> None:
        self.reply(454, "4.7.0 TLS not available due to local problem")

    def do_QUIT(self, argument: str) -> None:
        self.reply(221, "2.0.0 Bye")
        self.transport.loseConnection()


class SMTPSessionFactory(protocol.ServerFactory):
    """Builds one SMTP session per client connection."""

    def __init__(self, honeypot: "SMTPHoneypot"):
        self.honeypot = honeypot

    def buildProtocol(self, addr):
        return SMTPSession(self.honeypot)


class SMTPHoneypot(BaseHoneypot):
    """SMTP honeypot implementation."""

    def __init__(self, config: Dict[str, Any], **kwargs):
        super().__init__(config, **kwargs)
        self.port = config.get("port", 2525)
        self.hostname = str(config.get("hostname") or DEFAULT_HOSTNAME)
        self.software = str(config.get("software") or DEFAULT_SOFTWARE)
        self.accept_auth = bool(config.get("accept_auth", True))
        self.max_message_bytes = self._bounded_int(config.get("max_message_bytes"), DEFAULT_MAX_MESSAGE_BYTES)
        self.factory = None
        self._listening_port = None

    @staticmethod
    def _bounded_int(value: Any, default: int) -> int:
        """Return a message size cap between 1 KiB and 1 MiB."""
        if isinstance(value, bool) or not isinstance(value, int):
            return default
        return max(1024, min(value, 1024 * 1024))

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
            self.factory = SMTPSessionFactory(self)

            # Create endpoint
            endpoint = endpoints.TCP4ServerEndpoint(reactor, self.port)
            listener = endpoint.listen(self.factory)
            if listener is not None:
                listener.addCallback(self._store_listening_port)

            ensure_reactor_running()

            self.status = "running"
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"SMTP honeypot started on port {self.port}")
            self.log_event("honeypot_started", {"host": "0.0.0.0", "port": self.port})

        except Exception as e:
            self.logger.error(f"Failed to start SMTP honeypot: {e}")
            raise HoneypotStartError(f"Failed to start SMTP honeypot: {e}")

    def stop(self) -> None:
        """Stop the SMTP honeypot."""
        try:
            was_running = self.status == "running"
            if self._listening_port is not None:
                reactor.callFromThread(self._listening_port.stopListening)
                self._listening_port = None
            self.status = "stopped"
            self.logger.info("SMTP honeypot stopped")
            if was_running:
                self.log_event("honeypot_stopped", {})

        except Exception as e:
            self.logger.error(f"Failed to stop SMTP honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop SMTP honeypot: {e}")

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
