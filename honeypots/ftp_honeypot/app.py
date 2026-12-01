import hashlib
import posixpath
import random
import re
import socket
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

# Add parent directories to path for imports
sys.path.append(str(Path(__file__).parent.parent.parent))

from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

# Longest accepted control connection line, in bytes.
MAX_COMMAND_LENGTH = 1024
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")

# Passive mode limits.
MAX_PASSIVE_PORTS = 100
DATA_ACCEPT_TIMEOUT = 15.0
DATA_TRANSFER_TIMEOUT = 30.0
# Upload limits. Content is hashed and counted as it arrives and then dropped.
DEFAULT_MAX_UPLOAD_BYTES = 1024 * 1024
HARD_MAX_UPLOAD_BYTES = 16 * 1024 * 1024
MAX_SESSION_UPLOADS = 20


def parse_passive_ports(value: Any) -> Optional[Tuple[int, int]]:
    """Return the inclusive passive port range of an asset configuration.

    Accepts ``"START-END"`` or a two-item list. ``None`` and an empty string
    mean that no range is configured.
    """
    if value is None or value == "":
        return None
    try:
        if isinstance(value, str):
            start_text, end_text = value.split("-", 1)
            start, end = int(start_text), int(end_text)
        else:
            start, end = value
            if (
                isinstance(start, bool)
                or isinstance(end, bool)
                or not isinstance(start, int)
                or not isinstance(end, int)
            ):
                raise ValueError
    except (TypeError, ValueError) as error:
        raise ValueError("passive_ports must use START-END format") from error
    if not 1024 <= start <= end <= 65535:
        raise ValueError("passive_ports must be between 1024 and 65535 with START <= END")
    if end - start + 1 > MAX_PASSIVE_PORTS:
        raise ValueError(f"passive_ports may span at most {MAX_PASSIVE_PORTS} ports")
    return start, end


class FTPHoneypot(BaseHoneypot):
    """FTP Honeypot implementation."""

    def __init__(self, config: Dict[str, Any], **kwargs):
        super().__init__(config, **kwargs)
        self.port = config.get("port", 2121)
        self.host = config.get("host", "0.0.0.0")
        self.max_connections = config.get("max_connections", 50)
        self.server_socket: Optional[socket.socket] = None
        self.server_thread: Optional[threading.Thread] = None
        self.running = False

        # FTP banner
        self.banner = config.get("banner", "220 FTP Server ready.")

        # Fake file system: directory to the names it contains. A name that
        # is itself a key is a directory; every other name is a file.
        self.fake_files = {
            "/": ["bin", "etc", "home", "var", "tmp"],
            "/bin": [],
            "/home": ["user1", "user2", "admin"],
            "/home/user1": ["documents", "downloads"],
            "/home/user1/documents": [],
            "/home/user1/downloads": [],
            "/home/user2": [],
            "/home/admin": [],
            "/etc": ["passwd", "shadow", "hosts"],
            "/tmp": [],  # nosec B108 - a directory name in the emulated listing
            "/var": ["log", "www"],
            "/var/log": ["auth.log", "syslog"],
            "/var/www": ["html"],
            "/var/www/html": ["index.html", "config.php"],
        }

        self.current_dir = "/"

        # Passive mode. With a configured range, data listeners use only those
        # ports, which a container deployment has to publish. Without one, the
        # operating system assigns a port, unless the deployment publishes a
        # bounded range, in which case an unpublished port would be unreachable
        # and passive mode stays off.
        self.passive_ports = parse_passive_ports(config.get("passive_ports"))
        self.passive_enabled = self.passive_ports is not None or not config.get("passive_requires_range", False)
        advertised = config.get("passive_address")
        self.passive_address = advertised if self._is_ipv4(advertised) else None
        try:
            configured_limit = int(config.get("max_upload_bytes", DEFAULT_MAX_UPLOAD_BYTES))
        except (TypeError, ValueError):
            configured_limit = DEFAULT_MAX_UPLOAD_BYTES
        self.max_upload_bytes = min(max(configured_limit, 0), HARD_MAX_UPLOAD_BYTES)
        self._passive_lock = threading.Lock()
        self._passive_in_use: set = set()

    @staticmethod
    def _is_ipv4(value: Any) -> bool:
        if not isinstance(value, str):
            return False
        try:
            socket.inet_aton(value)
        except OSError:
            return False
        return value.count(".") == 3

    def start(self) -> None:
        """Start the FTP honeypot server."""
        try:
            if self.running:
                self.logger.warning("FTP honeypot is already running")
                return

            self._check_port_available()

            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(self.max_connections)

            self.running = True
            self.status = "running"
            self.start_time = datetime.now(timezone.utc)

            self.server_thread = threading.Thread(target=self._server_loop, daemon=True)
            self.server_thread.start()

            self.logger.info(f"FTP honeypot started on {self.host}:{self.port}")
            self.log_event("honeypot_started", {"host": self.host, "port": self.port, "banner": self.banner})

        except Exception as e:
            self.logger.error(f"Failed to start FTP honeypot: {e}")
            raise HoneypotStartError(f"Failed to start FTP honeypot: {e}")

    def stop(self) -> None:
        """Stop the FTP honeypot server."""
        try:
            if not self.running:
                self.logger.warning("FTP honeypot is not running")
                return

            self.running = False
            self.status = "stopped"

            if self.server_socket:
                self.server_socket.close()

            if self.server_thread and self.server_thread.is_alive():
                self.server_thread.join(timeout=5)

            self.logger.info("FTP honeypot stopped")
            self.log_event("honeypot_stopped", {})

        except Exception as e:
            self.logger.error(f"Failed to stop FTP honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop FTP honeypot: {e}")

    def _server_loop(self) -> None:
        """Main server loop to handle incoming connections."""
        while self.running:
            try:
                if not self.server_socket:
                    break

                self.server_socket.settimeout(1.0)
                client_socket, client_address = self.server_socket.accept()

                # Handle connection in a separate thread
                client_thread = threading.Thread(
                    target=self._handle_client, args=(client_socket, client_address), daemon=True
                )
                client_thread.start()

            except socket.timeout:
                continue
            except Exception as e:
                if self.running:
                    self.logger.error(f"Error in server loop: {e}")
                break

    def _handle_client(self, client_socket: socket.socket, client_address: tuple) -> None:
        """Handle individual FTP client connection."""
        client_info: Dict[str, Any] = {}
        try:
            # Check max connections limit
            if not self._can_accept_connection():
                try:
                    self._send_response(client_socket, "421 Too many connections. Try again later.")
                except Exception:
                    pass
                client_socket.close()
                return

            client_info.update(
                {
                    "ip": client_address[0],
                    "port": client_address[1],
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            )

            self.add_connection(client_info)
            self.handle_connection(client_info)

            # Send FTP banner
            self._send_response(client_socket, self.banner)

            # Handle FTP commands
            self._handle_ftp_session(client_socket, client_info)

        except Exception as e:
            self.logger.error(f"Error handling FTP client {client_address}: {e}")
        finally:
            self.close_connection(client_info)
            try:
                client_socket.close()
            except Exception:
                pass

    def _handle_ftp_session(self, client_socket: socket.socket, client_info: Dict[str, Any]) -> None:
        """Handle FTP session with commands."""
        session = _FTPSession(self, client_socket, client_info)
        try:
            client_socket.settimeout(300)  # 5 minute timeout
            for data in self._read_commands(client_socket):
                if not session.handle(data):
                    break
        except socket.timeout:
            self.logger.debug(f"FTP session timeout for {client_info['ip']}")
        except Exception as e:
            self.logger.debug(f"Error in FTP session: {e}")
        finally:
            session.close_data_listener()

    # -- passive data listeners ---------------------------------------------

    def open_data_listener(self) -> Optional[socket.socket]:
        """Bind a listener for one data connection, or return None when none is available."""
        if not self.passive_enabled:
            return None
        candidates: List[int]
        if self.passive_ports is None:
            candidates = [0]
        else:
            candidates = list(range(self.passive_ports[0], self.passive_ports[1] + 1))
            random.shuffle(candidates)
        with self._passive_lock:
            for port in candidates:
                if port in self._passive_in_use:
                    continue
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    listener.bind((self.host, port))
                    listener.listen(1)
                except OSError:
                    listener.close()
                    continue
                self._passive_in_use.add(listener.getsockname()[1])
                return listener
        return None

    def release_data_listener(self, listener: socket.socket) -> None:
        try:
            port = listener.getsockname()[1]
        except OSError:
            port = None
        try:
            listener.close()
        except OSError:
            pass
        with self._passive_lock:
            self._passive_in_use.discard(port)

    def _read_commands(self, client_socket: socket.socket) -> Iterator[str]:
        """Yield one command line at a time from the control connection.

        TCP has no message boundaries: a client may send several commands in
        one segment or split one command across segments. Input is therefore
        buffered and split on line endings. Control characters are removed so
        that reflected arguments cannot inject additional reply lines.
        """
        buffer = b""
        while True:
            chunk = client_socket.recv(1024)
            if not chunk:
                return
            buffer += chunk
            while b"\n" in buffer:
                raw, buffer = buffer.split(b"\n", 1)
                if len(raw) > MAX_COMMAND_LENGTH:
                    self._send_response(client_socket, "500 Line too long.")
                    return
                line = _CONTROL_CHARACTERS.sub("", raw.decode("utf-8", errors="ignore")).strip()
                if line:
                    yield line
            if len(buffer) > MAX_COMMAND_LENGTH:
                self._send_response(client_socket, "500 Line too long.")
                return

    def _send_response(self, client_socket: socket.socket, response: str) -> None:
        """Send FTP response to client."""
        try:
            if not response.endswith("\r\n"):
                response += "\r\n"
            client_socket.send(response.encode("utf-8"))
        except Exception as e:
            self.logger.debug(f"Error sending FTP response: {e}")

    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.logger.info(f"FTP connection from {client_info['ip']}:{client_info['port']}")


class _FTPSession:
    """State of one control connection: login, directory, and data channel."""

    _FEATURES = ("EPSV", "PASV", "SIZE", "UTF8")

    def __init__(self, honeypot: FTPHoneypot, control: socket.socket, client_info: Dict[str, Any]):
        self.honeypot = honeypot
        self.control = control
        self.client_info = client_info
        self.authenticated = False
        self.username = ""
        self.current_dir = "/"
        self.listener: Optional[socket.socket] = None
        # Files this session uploaded: path to size.
        self.uploaded: Dict[str, int] = {}
        self._listed_at = datetime.now(timezone.utc)

    # -- helpers ------------------------------------------------------------

    def _reply(self, text: str) -> None:
        self.honeypot._send_response(self.control, text)

    def _data(self, **data: Any) -> Dict[str, Any]:
        """Return event data that carries the client and session of this connection."""
        return {**self.client_info, **data}

    def _resolve(self, path: str) -> str:
        return posixpath.normpath(posixpath.join(self.current_dir, path or "."))

    def _is_directory(self, path: str) -> bool:
        return path in self.honeypot.fake_files

    def _entries(self, directory: str) -> List[Tuple[str, bool, int]]:
        """Return (name, is_directory, size) for a directory, including uploads."""
        entries = []
        for name in self.honeypot.fake_files.get(directory, []):
            child = posixpath.join(directory, name)
            is_directory = self._is_directory(child)
            entries.append((name, is_directory, 4096 if is_directory else 1024 + 37 * len(name)))
        for path, size in self.uploaded.items():
            if posixpath.dirname(path) == directory:
                entries.append((posixpath.basename(path), False, size))
        return entries

    def _file_size(self, path: str) -> Optional[int]:
        if path in self.uploaded:
            return self.uploaded[path]
        for name, is_directory, size in self._entries(posixpath.dirname(path)):
            if name == posixpath.basename(path) and not is_directory:
                return size
        return None

    def close_data_listener(self) -> None:
        if self.listener is not None:
            self.honeypot.release_data_listener(self.listener)
            self.listener = None

    def _accept_data(self) -> Optional[socket.socket]:
        """Accept the data connection that the client opens after PASV or EPSV."""
        listener = self.listener
        if listener is None:
            return None
        try:
            listener.settimeout(DATA_ACCEPT_TIMEOUT)
            connection, address = listener.accept()
        except OSError:
            return None
        finally:
            self.close_data_listener()
        # Only the client of this control connection may use its data port.
        # Anyone else connecting to it could read a listing or inject a file.
        if address[0] != self.client_info.get("ip"):
            connection.close()
            return None
        connection.settimeout(DATA_TRANSFER_TIMEOUT)
        return connection

    # -- commands -----------------------------------------------------------

    def handle(self, line: str) -> bool:
        """Process one command line. Returns False when the session should end."""
        parts = line.split(" ", 1)
        command = parts[0].upper()
        args = parts[1].strip() if len(parts) > 1 else ""

        self.honeypot.log_event(
            "ftp_command",
            self._data(
                command=command,
                # The password is recorded once, in ftp_auth_attempt.
                args="" if command == "PASS" else args,
                authenticated=self.authenticated,
                username=self.username,
            ),
        )

        if command == "USER":
            self.username = args
            self._reply("331 Password required for " + self.username)
        elif command == "PASS":
            self.honeypot.log_event("ftp_auth_attempt", self._data(username=self.username, password=args))
            # Every login is accepted so that the session can be observed.
            self.authenticated = True
            self._reply("230 User logged in, proceed.")
        elif command == "QUIT":
            self._reply("221 Goodbye.")
            return False
        elif command == "SYST":
            self._reply("215 UNIX Type: L8")
        elif command == "FEAT":
            self._reply("211-Features:\r\n" + "".join(f" {feature}\r\n" for feature in self._FEATURES) + "211 End")
        elif command == "OPTS":
            self._reply("200 Always in UTF8 mode." if args.upper().startswith("UTF8") else "501 Option not understood.")
        elif command == "NOOP":
            self._reply("200 NOOP ok.")
        elif command == "TYPE":
            self._reply(
                "200 Switching to ASCII mode." if args.upper().startswith("A") else "200 Switching to Binary mode."
            )
        elif command in ("PORT", "EPRT"):
            # Active mode would make this host connect to an address the
            # client chooses, which can be aimed at third parties.
            self._reply("500 Illegal PORT command.")
        elif not self.authenticated and command in (
            "PWD",
            "CWD",
            "CDUP",
            "LIST",
            "NLST",
            "PASV",
            "EPSV",
            "RETR",
            "STOR",
            "SIZE",
            "MKD",
            "DELE",
        ):
            if command in ("LIST", "NLST"):
                self.honeypot.log_event(
                    "ftp_directory_listing",
                    self._data(
                        command=command,
                        directory=self.current_dir,
                        authenticated=False,
                        username=self.username,
                    ),
                )
            self._reply("530 Please login with USER and PASS.")
        elif command == "PWD":
            self._reply(f'257 "{self.current_dir}" is the current directory')
        elif command in ("CWD", "CDUP"):
            target = self._resolve(".." if command == "CDUP" else args)
            success = self._is_directory(target)
            self.honeypot.log_event(
                "ftp_directory_access", self._data(directory=target, success=success, username=self.username)
            )
            if success:
                self.current_dir = target
                self._reply("250 Directory successfully changed.")
            else:
                self._reply("550 Failed to change directory.")
        elif command in ("PASV", "EPSV"):
            self._passive(command)
        elif command in ("LIST", "NLST"):
            self._list(command, args)
        elif command == "RETR":
            self._retrieve(args)
        elif command == "STOR":
            self._store(args)
        elif command == "SIZE":
            size = self._file_size(self._resolve(args))
            self._reply(f"213 {size}" if size is not None else "550 Could not get file size.")
        elif command == "MKD":
            self._reply("550 Create directory operation failed.")
        elif command == "DELE":
            self._reply("550 Delete operation failed.")
        else:
            self._reply("502 Command not implemented.")
        return True

    def _passive(self, command: str) -> None:
        self.close_data_listener()
        listener = self.honeypot.open_data_listener()
        if listener is None:
            self._reply(
                "502 Command not implemented."
                if not self.honeypot.passive_enabled
                else "421 Service not available, no free data port."
            )
            return
        self.listener = listener
        port = listener.getsockname()[1]
        if command == "EPSV":
            self._reply(f"229 Entering Extended Passive Mode (|||{port}|)")
            return
        # The address the client reached this server on, unless the operator
        # configured the one to advertise, as servers behind address
        # translation require.
        address = self.honeypot.passive_address or self.control.getsockname()[0]
        self._reply(f"227 Entering Passive Mode ({address.replace('.', ',')},{port >> 8},{port & 255}).")

    def _list(self, command: str, args: str) -> None:
        target = next((word for word in args.split() if not word.startswith("-")), "")
        directory = self._resolve(target)
        self.honeypot.log_event(
            "ftp_directory_listing",
            self._data(command=command, directory=directory, authenticated=True, username=self.username),
        )
        if self.listener is None:
            self._reply("425 Use PORT or PASV first.")
            return
        self._reply("150 Here comes the directory listing.")
        connection = self._accept_data()
        if connection is None:
            self._reply("425 Failed to establish connection.")
            return
        try:
            lines = []
            for name, is_directory, size in self._entries(directory):
                if command == "NLST":
                    lines.append(name)
                    continue
                uploaded = posixpath.join(directory, name) in self.uploaded
                # Dates are relative to the session, so a listing is not the
                # same on every visit, and older than six months show a year.
                stamp = (
                    self._listed_at
                    if uploaded
                    else self._listed_at - timedelta(days=41 + 17 * len(name), hours=len(name))
                )
                mode = "drwxr-xr-x" if is_directory else "-rw-r--r--"
                owner = "ftp      ftp     " if uploaded else "root     root    "
                lines.append(
                    f"{mode}    {2 if is_directory else 1} {owner} {size:>8} {stamp.strftime('%b %d %H:%M')} {name}"
                )
            connection.sendall("".join(line + "\r\n" for line in lines).encode("utf-8"))
        except OSError:
            self._reply("426 Failure writing network stream.")
            return
        finally:
            connection.close()
        self._reply("226 Directory send OK.")

    def _retrieve(self, args: str) -> None:
        path = self._resolve(args)
        size = self._file_size(path)
        self.honeypot.log_event(
            "ftp_file_download",
            self._data(
                filename=args,
                directory=self.current_dir,
                path=path,
                success=False,
                username=self.username,
            ),
        )
        if size is None:
            self._reply("550 Failed to open file.")
        elif self.listener is None:
            self._reply("425 Use PORT or PASV first.")
        else:
            # File contents are not emulated: the request is refused the way a
            # server does for a file the account may not read.
            self.close_data_listener()
            self._reply("550 Permission denied.")

    def _store(self, args: str) -> None:
        path = self._resolve(args)
        if not args or not self._is_directory(posixpath.dirname(path)) or self._is_directory(path):
            self.honeypot.log_event(
                "ftp_file_upload",
                self._data(
                    filename=args,
                    directory=self.current_dir,
                    path=path,
                    accepted=False,
                    username=self.username,
                ),
            )
            self._reply("553 Could not create file.")
            return
        if self.listener is None:
            self.honeypot.log_event(
                "ftp_file_upload",
                self._data(
                    filename=args,
                    directory=self.current_dir,
                    path=path,
                    accepted=False,
                    username=self.username,
                ),
            )
            self._reply("425 Use PORT or PASV first.")
            return
        if len(self.uploaded) >= MAX_SESSION_UPLOADS and path not in self.uploaded:
            self.close_data_listener()
            self.honeypot.log_event(
                "ftp_file_upload",
                self._data(
                    filename=args,
                    directory=self.current_dir,
                    path=path,
                    accepted=False,
                    username=self.username,
                ),
            )
            self._reply("552 Requested file action aborted. Exceeded storage allocation.")
            return
        self._reply("150 Ok to send data.")
        connection = self._accept_data()
        if connection is None:
            self.honeypot.log_event(
                "ftp_file_upload",
                self._data(
                    filename=args,
                    directory=self.current_dir,
                    path=path,
                    accepted=False,
                    username=self.username,
                ),
            )
            self._reply("425 Failed to establish connection.")
            return
        # The content is hashed and counted as it arrives and is never
        # written to disk, parsed, or run.
        digest = hashlib.sha256()
        received = 0
        truncated = False
        complete = True
        limit = self.honeypot.max_upload_bytes
        try:
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                if received + len(chunk) > limit:
                    chunk = chunk[: limit - received]
                    truncated = True
                digest.update(chunk)
                received += len(chunk)
                if truncated:
                    break
        except OSError:
            complete = False
        finally:
            connection.close()
        self.uploaded[path] = received
        self.honeypot.log_event(
            "ftp_file_upload",
            self._data(
                filename=args,
                directory=self.current_dir,
                path=path,
                accepted=True,
                size=received,
                sha256=digest.hexdigest(),
                truncated=truncated,
                complete=complete and not truncated,
                username=self.username,
            ),
        )
        if truncated:
            self._reply("552 Requested file action aborted. Exceeded storage allocation.")
        elif not complete:
            self._reply("426 Failure reading network stream.")
        else:
            self._reply("226 Transfer complete.")


# Standalone server for testing
if __name__ == "__main__":
    config = {
        "id": "ftp-test",
        "type": "ftp",
        "port": 2121,
        "host": "0.0.0.0",
        "banner": "220 FTP Server ready.",
        "log_level": "INFO",
    }

    honeypot = FTPHoneypot(config)

    try:
        honeypot.start()
        print(f"FTP Honeypot running on port {config['port']}. Press Ctrl+C to stop.")

        # Keep the main thread alive
        import time

        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\nStopping honeypot...")
        honeypot.stop()
        honeypot.cleanup()
