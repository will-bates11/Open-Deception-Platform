import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from twisted.conch.telnet import TelnetProtocol, TelnetTransport
from twisted.internet import reactor
from twisted.internet.protocol import Factory

from core.reactor_manager import ensure_reactor_running
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

# Fake directory listing output for ls commands
_FAKE_LS_OUTPUT = (
    "total 32\n"
    "drwxr-xr-x  5 {user} {user} 4096 Jan 12 08:30 .\n"
    "drwxr-xr-x  3 root   root   4096 Jan 10 12:00 ..\n"
    "-rw-------  1 {user} {user}  220 Jan 10 12:00 .bash_history\n"
    "-rw-r--r--  1 {user} {user} 3771 Jan 10 12:00 .bashrc\n"
    "drwxr-xr-x  2 {user} {user} 4096 Jan 11 15:22 .ssh\n"
    "drwxr-xr-x  2 {user} {user} 4096 Jan 12 08:30 Documents\n"
    "drwxr-xr-x  2 {user} {user} 4096 Jan 11 09:15 Downloads\n"
    "-rw-r--r--  1 {user} {user}    0 Jan 12 08:30 .profile\n"
)

# Fake /etc/passwd content
_FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
    "sshd:x:74:74:Privilege-separated SSH:/var/empty/sshd:/sbin/nologin\n"
    "{extra_user}"
)
_PASSWD_USER_LINE = "{user}:x:1000:1000:{user},,,:/home/{user}:/bin/bash\n"

DEFAULT_HOSTNAME = "ubuntu-srv01"
_HOSTNAME_PATTERN = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

# Fake process listing
_FAKE_PS_OUTPUT = (
    "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
    "root         1  0.0  0.1 169344 11200 ?        Ss   Jan10   0:03 /sbin/init\n"
    "root         2  0.0  0.0      0     0 ?        S    Jan10   0:00 [kthreadd]\n"
    "root       412  0.0  0.1  72296  6544 ?        Ss   Jan10   0:00 /usr/sbin/sshd -D\n"
    "root       533  0.0  0.0  14888  1948 tty1     Ss+  Jan10   0:00 /sbin/agetty\n"
    "{user}    1024  0.0  0.1  21476  5120 pts/0    Ss   08:30   0:00 -bash\n"
    "{user}    1052  0.0  0.0  38376  3456 pts/0    R+   08:31   0:00 ps aux\n"
)

# Fake ifconfig output
_FAKE_IFCONFIG_OUTPUT = (
    "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
    "        inet 192.168.1.100  netmask 255.255.255.0  broadcast 192.168.1.255\n"
    "        inet6 fe80::a00:27ff:fe4e:66a1  prefixlen 64  scopeid 0x20<link>\n"
    "        ether 08:00:27:4e:66:a1  txqueuelen 1000  (Ethernet)\n"
    "        RX packets 12345  bytes 1234567 (1.2 MB)\n"
    "        TX packets 6789  bytes 567890 (567.8 KB)\n"
    "\n"
    "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
    "        inet 127.0.0.1  netmask 255.0.0.0\n"
    "        loop  txqueuelen 1000  (Local Loopback)\n"
)

# Fake netstat output
_FAKE_NETSTAT_OUTPUT = (
    "Active Internet connections (only servers)\n"
    "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n"
    "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      412/sshd\n"
    "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      650/nginx\n"
    "tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN      720/mysqld\n"
    "tcp6       0      0 :::22                   :::*                    LISTEN      412/sshd\n"
)

# Fake uptime output
_FAKE_UPTIME = " 08:31:42 up 2 days,  4:31,  1 user,  load average: 0.08, 0.03, 0.01\n"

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


# Fake w/who output
_FAKE_W_OUTPUT = (
    " 08:31:42 up 2 days,  4:31,  1 user,  load average: 0.08, 0.03, 0.01\n"
    "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
    "{user}   pts/0    192.168.1.50     08:30    0.00s  0.01s  0.00s w\n"
)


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
        self._connection_info: Optional[Dict[str, Any]] = None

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
            now = datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S %Y")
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

    def _prompt(self, username: str) -> str:
        """Return the shell prompt for the simulated host and user."""
        return f"{username}@{self.honeypot.hostname}:~{'#' if username == 'root' else '$'} "

    def _generate_response(self, command_text: str, username: str) -> str:
        """Generate a fake response for a shell command."""
        cmd_lower = command_text.lower().strip()
        cmd_parts = command_text.strip().split()
        base_cmd = cmd_parts[0] if cmd_parts else ""

        # Command dispatch
        if base_cmd == "ls":
            return _FAKE_LS_OUTPUT.format(user=username)
        # The simulated identity must agree across commands: root is uid 0 with
        # /root as home and appears once in /etc/passwd.
        is_root = username == "root"
        if base_cmd == "pwd":
            return "/root\n" if is_root else f"/home/{username}\n"
        if base_cmd == "whoami":
            return f"{username}\n"
        if base_cmd == "id":
            numeric = 0 if is_root else 1000
            return f"uid={numeric}({username}) gid={numeric}({username}) groups={numeric}({username})\n"
        if cmd_lower.startswith("uname"):
            return f"Linux {self.honeypot.hostname} 5.4.0-150-generic #167-Ubuntu SMP x86_64 GNU/Linux\n"
        if cmd_lower.startswith("cat /etc/passwd"):
            extra_user = "" if is_root else _PASSWD_USER_LINE.format(user=username)
            return _FAKE_PASSWD.format(extra_user=extra_user)
        if base_cmd in ("ps",):
            return _FAKE_PS_OUTPUT.format(user=username)
        if base_cmd in ("ifconfig",) or cmd_lower.startswith("ip addr"):
            return _FAKE_IFCONFIG_OUTPUT
        if base_cmd == "netstat":
            return _FAKE_NETSTAT_OUTPUT
        if base_cmd == "hostname":
            return f"{self.honeypot.hostname}\n"
        if base_cmd == "uptime":
            return _FAKE_UPTIME
        if base_cmd == "w" and len(cmd_parts) == 1:
            return _FAKE_W_OUTPUT.format(user=username)
        if base_cmd == "who":
            return f"{username}   pts/0    2024-01-12 08:30 (192.168.1.50)\n"
        if cmd_lower.startswith("cat /etc/shadow"):
            return "cat: /etc/shadow: Permission denied\n"
        if base_cmd == "cd":
            # cd doesn't produce output
            return ""
        if base_cmd == "echo":
            # Echo back the arguments
            return " ".join(cmd_parts[1:]) + "\n" if len(cmd_parts) > 1 else "\n"

        # Unknown command
        return f"bash: {base_cmd}: command not found\n"

    def connectionLost(self, reason):
        """Handle connection loss."""
        client_info = {
            "ip": self.transport.getPeer().host,
            "port": self.transport.getPeer().port,
            "timestamp": self.honeypot._get_current_timestamp().isoformat(),
            "session_id": self._session_id,
        }
        self.honeypot.log_event("telnet_connection_lost", client_info)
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

        except Exception as e:
            self.logger.error(f"Failed to start Telnet honeypot: {e}")
            raise HoneypotStartError(f"Failed to start Telnet honeypot: {e}")

    def stop(self) -> None:
        """Stop the Telnet honeypot."""
        try:
            if self._listening_port is not None:
                try:
                    reactor.callFromThread(self._listening_port.stopListening)
                except Exception:
                    pass
                self._listening_port = None
            self.status = "stopped"
            self.logger.info("Telnet honeypot stopped")

        except Exception as e:
            self.logger.error(f"Failed to stop Telnet honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop Telnet honeypot: {e}")

    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)
        self.log_event("telnet_connection", client_info)

    def _get_current_timestamp(self):
        """Get current timestamp."""
        return datetime.now(timezone.utc)

    def validate_config(self) -> bool:
        """Validate the honeypot configuration."""
        if not super().validate_config():
            return False

        if not isinstance(self.port, int) or not (0 < self.port < 65536):
            self.logger.error("Invalid port number")
            return False

        return True
