import re
from datetime import UTC, datetime
from typing import Any, Dict, List, Tuple

from twisted.conch.telnet import TelnetProtocol, TelnetTransport
from twisted.internet import reactor
from twisted.internet.protocol import Factory

from core.reactor_manager import ensure_reactor_running
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError
from honeypots.telnet_honeypot.shell import ShellSession

DEFAULT_HOSTNAME = "ubuntu-srv01"
_HOSTNAME_PATTERN = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

# Telnet IAC byte values
_IAC = 0xFF
_WILL = 0xFB
_WONT = 0xFC
_DO = 0xFD
_DONT = 0xFE
_SB = 0xFA
_SE = 0xF0


def _strip_iac(data: bytes) -> bytes:
    """Remove IAC option-negotiation sequences from raw Telnet input.

    Filters:
    - IAC WILL/WONT/DO/DONT <option>  (3 bytes)
    - IAC SB ... IAC SE               (subnegotiation, variable length)
    - IAC <other>                     (2-byte command)
    - IAC IAC                         (escaped 0xFF literal, kept as 0xFF)
    """
    result = bytearray()
    i = 0
    while i < len(data):
        b = data[i]
        if b == _IAC and i + 1 < len(data):
            nxt = data[i + 1]
            if nxt == _IAC:
                # Escaped IAC: keep as literal 0xFF
                result.append(_IAC)
                i += 2
            elif nxt in (_WILL, _WONT, _DO, _DONT):
                # 3-byte option negotiation: skip entirely
                i += 3
            elif nxt == _SB:
                # Subnegotiation: skip until IAC SE
                end = data.find(bytes([_IAC, _SE]), i + 2)
                i = (end + 2) if end != -1 else len(data)
            else:
                # Other 2-byte IAC command: skip
                i += 2
        else:
            result.append(b)
            i += 1
    return bytes(result)


class CustomTelnetProtocol(TelnetProtocol):
    """Custom Telnet protocol for the honeypot with shell simulation."""

    def __init__(self, honeypot: "TelnetHoneypot"):
        super().__init__()
        self.honeypot = honeypot
        self.username = None
        self.password = None
        self.shell_mode = False
        self.command_count = 0
        self.prompt = b"login: "
        self._session_id = ""
        self._connection_info: Dict[str, Any] | None = None
        self._shell: ShellSession | None = None

    def connectionMade(self):
        """Handle new connection."""
        client_info = {
            "ip": self.transport.getPeer().host,
            "port": self.transport.getPeer().port,
            "timestamp": self.honeypot._get_current_timestamp().isoformat(),
        }
        self.honeypot.handle_connection(client_info)
        # Twisted serves every client on one thread, so the session cannot come
        # from thread-local state; each event carries it explicitly.
        self._connection_info = client_info
        self._session_id = client_info.get("session_id", "")
        self.transport.write(self.prompt)

    def dataReceived(self, data):
        """Handle received data based on current protocol state."""
        data = _strip_iac(data)
        if not data:
            return
        if self.username is None:
            # Waiting for username
            self.username = data.strip()
            self.prompt = b"password: "
            self.transport.write(self.prompt)
        elif self.password is None:
            # Waiting for password
            self.password = data.strip()

            username_str = self.username.decode("utf-8", errors="replace")
            password_str = self.password.decode("utf-8", errors="replace")

            client_info = {
                "ip": self.transport.getPeer().host,
                "port": self.transport.getPeer().port,
                "session_id": self._session_id,
                "username": username_str,
                "password": password_str,
                "timestamp": self.honeypot._get_current_timestamp().isoformat(),
            }
            # Log the login attempt (kept for backwards compatibility)
            self.honeypot.log_event("telnet_login_attempt", client_info)
            # Log auth success
            self.honeypot.log_event(
                "telnet_auth_success",
                {
                    "username": username_str,
                    "password": password_str,
                    "ip": self.transport.getPeer().host,
                    "port": self.transport.getPeer().port,
                    "session_id": self._session_id,
                },
            )

            # Enter shell mode: send welcome banner and prompt
            now = datetime.now(UTC).strftime("%a %b %d %H:%M:%S %Y")
            welcome = f"\nLast login: {now}\n{self._prompt(username_str)}"
            self.transport.write(welcome.encode("utf-8"))
            self.shell_mode = True
        elif self.shell_mode:
            self._handle_command(data)

    def _handle_command(self, data):
        """Process a shell command from the attacker."""
        # Decode and strip line endings
        try:
            command_text = data.decode("utf-8", errors="replace")
        except Exception:
            command_text = data.decode("latin-1", errors="replace")
        command_text = command_text.strip("\r\n").strip()

        if not command_text:
            # Empty command, just send prompt again
            self._send_prompt()
            return

        username_str = self.username.decode("utf-8", errors="replace") if self.username else "user"

        # Check for exit commands
        if command_text in ("exit", "quit", "logout"):
            self.transport.write(b"logout\n")
            self.transport.loseConnection()
            return

        # Check max_commands limit
        max_commands = self.honeypot.config.get("max_commands", 100)
        self.command_count += 1

        # Detect suspicious commands
        is_suspicious = self.honeypot.is_suspicious_command(command_text)

        # Generate response
        response = self._generate_response(command_text, username_str)

        # Log the command event
        self.honeypot.log_event(
            "telnet_command",
            {
                "command_text": command_text,
                "response_given": response[:500],
                "is_suspicious": is_suspicious,
                "command_number": self.command_count,
                "ip": self.transport.getPeer().host,
                "port": self.transport.getPeer().port,
                "session_id": self._session_id,
                "username": username_str,
            },
        )

        # Log suspicious command event separately
        if is_suspicious:
            self.honeypot.log_event(
                "telnet_suspicious_command",
                {
                    "command_text": command_text,
                    "ip": self.transport.getPeer().host,
                    "port": self.transport.getPeer().port,
                    "session_id": self._session_id,
                    "username": username_str,
                    "command_number": self.command_count,
                },
            )

        # Send response
        self.transport.write(response.encode("utf-8"))

        # Check if max commands reached
        if self.command_count >= max_commands:
            self.transport.write(b"Session timed out\n")
            self.transport.loseConnection()
            return

        # Send next prompt
        self._send_prompt()

    def _send_prompt(self):
        """Send the shell prompt to the client."""
        username_str = self.username.decode("utf-8", errors="replace") if self.username else "user"
        self.transport.write(self._prompt(username_str).encode("utf-8"))

    def _session(self, username: str) -> ShellSession:
        """Return the emulated shell of this connection, created on first use."""
        if self._shell is None or self._shell.username != username:
            self._shell = ShellSession(self.honeypot.hostname, username, on_download=self._record_download)
        return self._shell

    def _record_download(self, request: Dict[str, str]) -> None:
        """Record a transfer that an emulated download tool was asked to make."""
        peer = self.transport.getPeer() if self.transport is not None else None
        self.honeypot.log_event(
            "telnet_download_attempt",
            {
                **request,
                "ip": getattr(peer, "host", ""),
                "port": getattr(peer, "port", None),
                "session_id": self._session_id,
                "username": self._shell.username if self._shell else "",
            },
        )

    def _prompt(self, username: str) -> str:
        """Return the shell prompt for the simulated host, user, and directory."""
        return self._session(username).prompt()

    def _generate_response(self, command_text: str, username: str) -> str:
        """Run a command line in the emulated shell and return its output."""
        return self._session(username).run(command_text)

    def connectionLost(self, reason):
        """Handle connection loss."""
        self.honeypot.close_connection(self._connection_info)


class CustomTelnetFactory(Factory):
    """Custom Telnet factory for the honeypot."""

    def __init__(self, honeypot: "TelnetHoneypot"):
        self.honeypot = honeypot

    def buildProtocol(self, addr):
        """Build the protocol."""
        # TelnetTransport takes a protocol factory class and args, not a pre-built instance
        return TelnetTransport(CustomTelnetProtocol, self.honeypot)


class TelnetHoneypot(BaseHoneypot):
    """Telnet honeypot implementation with shell simulation."""

    def __init__(self, config: Dict[str, Any], **kwargs):
        super().__init__(config, **kwargs)
        self.port = config.get("port", 2323)
        configured_hostname = str(config.get("hostname") or "")
        # Host name of the simulated machine, shown in the prompt and by uname.
        self.hostname = configured_hostname if _HOSTNAME_PATTERN.match(configured_hostname) else DEFAULT_HOSTNAME
        self.factory = None
        self._listening_port = None

        # Compiled suspicious command patterns (case-insensitive)
        self._suspicious_patterns: List[Tuple[str, re.Pattern]] = [
            # Download tools
            ("download_tool", re.compile(r"\b(wget|curl|tftp|scp)\b", re.IGNORECASE)),
            # Reverse shells
            (
                "reverse_shell",
                re.compile(r"(/dev/tcp|bash\s+-i|nc\s+-e|ncat\b|python\s+-c|perl\s+-e|php\s+-r)", re.IGNORECASE),
            ),
            # Privilege escalation
            ("privilege_escalation", re.compile(r"(\bsudo\b|\bsu\s+root\b|chmod\s+\+s|chmod\s+777)", re.IGNORECASE)),
            # System modification
            ("system_modification", re.compile(r"(rm\s+-rf|mkfs\b|dd\s+if=)", re.IGNORECASE)),
            # Reconnaissance
            ("reconnaissance", re.compile(r"(cat\s+/etc/shadow|find\s+/\s+-perm|nmap\b)", re.IGNORECASE)),
            # Botnet loaders call a made-up BusyBox applet, in capitals, and
            # read the "applet not found" reply to confirm they have a shell.
            ("botnet_probe", re.compile(r"\bbusybox\s+[A-Z][A-Z0-9_]{2,}\b")),
        ]

    def is_suspicious_command(self, command_text: str) -> bool:
        """Check if a command matches any suspicious patterns.

        Returns True if any suspicious pattern matches.
        """
        for _attack_type, pattern in self._suspicious_patterns:
            if pattern.search(command_text):
                return True
        return False

    def start(self) -> None:
        """Start the Telnet honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")

            # Create factory and start listening
            self.factory = CustomTelnetFactory(self)
            self._listening_port = reactor.listenTCP(self.port, self.factory)

            ensure_reactor_running()

            self.status = "running"
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"Telnet honeypot started on port {self.port}")
            self.log_event("honeypot_started", {"host": "0.0.0.0", "port": self.port})

        except Exception as e:
            self.logger.error(f"Failed to start Telnet honeypot: {e}")
            raise HoneypotStartError(f"Failed to start Telnet honeypot: {e}")

    def stop(self) -> None:
        """Stop the Telnet honeypot."""
        try:
            was_running = self.status == "running"
            if self._listening_port is not None:
                try:
                    reactor.callFromThread(self._listening_port.stopListening)
                except Exception:
                    pass
                self._listening_port = None
            self.status = "stopped"
            self.logger.info("Telnet honeypot stopped")
            if was_running:
                self.log_event("honeypot_stopped", {})

        except Exception as e:
            self.logger.error(f"Failed to stop Telnet honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop Telnet honeypot: {e}")

    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)

    def _get_current_timestamp(self):
        """Get current timestamp."""
        return datetime.now(UTC)

    def validate_config(self) -> bool:
        """Validate the honeypot configuration."""
        if not super().validate_config():
            return False

        if not isinstance(self.port, int) or not (0 < self.port < 65536):
            self.logger.error("Invalid port number")
            return False

        return True
