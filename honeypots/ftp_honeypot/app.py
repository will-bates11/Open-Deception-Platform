import re
import socket
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, Optional

# Add parent directories to path for imports
sys.path.append(str(Path(__file__).parent.parent.parent))

from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

# Longest accepted control connection line, in bytes.
MAX_COMMAND_LENGTH = 1024
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")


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

        # Fake file system
        self.fake_files = {
            "/": ["bin", "etc", "home", "var", "tmp"],
            "/home": ["user1", "user2", "admin"],
            "/home/user1": ["documents", "downloads"],
            "/etc": ["passwd", "shadow", "hosts"],
            "/var": ["log", "www"],
            "/var/log": ["auth.log", "syslog"],
            "/var/www": ["html"],
            "/var/www/html": ["index.html", "config.php"],
        }

        self.current_dir = "/"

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
        authenticated = False
        username = ""
        current_dir = "/"

        try:
            client_socket.settimeout(300)  # 5 minute timeout

            for data in self._read_commands(client_socket):
                # Parse FTP command
                parts = data.split(" ", 1)
                command = parts[0].upper()
                args = parts[1].strip() if len(parts) > 1 else ""

                self.log_event(
                    "ftp_command",
                    {
                        **client_info,
                        "command": command,
                        # The password is recorded once, in ftp_auth_attempt.
                        "args": "" if command == "PASS" else args,
                        "authenticated": authenticated,
                        "username": username,
                    },
                )

                # Handle FTP commands
                if command == "USER":
                    username = args
                    self._send_response(client_socket, "331 Password required for " + username)

                elif command == "PASS":
                    password = args
                    self.log_event("ftp_auth_attempt", {**client_info, "username": username, "password": password})

                    # Always accept authentication for honeypot
                    authenticated = True
                    self._send_response(client_socket, "230 User logged in, proceed.")

                elif command == "SYST":
                    self._send_response(client_socket, "215 UNIX Type: L8")

                elif command == "PWD":
                    self._send_response(client_socket, f'257 "{current_dir}" is current directory.')

                elif command == "CWD":
                    target_dir = args
                    success = target_dir in self.fake_files
                    self.log_event(
                        "ftp_directory_access",
                        {
                            **client_info,
                            "directory": target_dir,
                            "success": success,
                            "username": username,
                        },
                    )
                    if success:
                        current_dir = target_dir
                        self._send_response(client_socket, "250 Directory successfully changed.")
                    else:
                        self._send_response(client_socket, "550 Failed to change directory.")

                elif command == "LIST" or command == "NLST":
                    self.log_event(
                        "ftp_directory_listing",
                        {
                            **client_info,
                            "command": command,
                            "directory": current_dir,
                            "authenticated": authenticated,
                            "username": username,
                        },
                    )
                    if not authenticated:
                        self._send_response(client_socket, "530 Please login with USER and PASS.")
                    else:
                        self._send_response(client_socket, "150 Here comes the directory listing.")
                        # Send fake directory listing
                        files = self.fake_files.get(current_dir, [])
                        for file in files:
                            listing = f"drwxr-xr-x 2 root root 4096 Jan 01 12:00 {file}\r\n"
                            client_socket.send(listing.encode("utf-8"))
                        self._send_response(client_socket, "226 Directory send OK.")

                elif command == "TYPE":
                    self._send_response(client_socket, "200 Switching to Binary mode.")

                elif command == "PASV":
                    self._send_response(client_socket, "502 Command not implemented.")

                elif command == "RETR":
                    filename = args
                    self.log_event("ftp_file_download", {**client_info, "filename": filename, "directory": current_dir})
                    self._send_response(client_socket, "425 Can't open data connection.")

                elif command == "STOR":
                    filename = args
                    self.log_event("ftp_file_upload", {**client_info, "filename": filename, "directory": current_dir})
                    self._send_response(client_socket, "550 Permission denied.")

                elif command == "QUIT":
                    self._send_response(client_socket, "221 Goodbye.")
                    break

                else:
                    self._send_response(client_socket, "502 Command not implemented.")

        except socket.timeout:
            self.logger.debug(f"FTP session timeout for {client_info['ip']}")
        except Exception as e:
            self.logger.debug(f"Error in FTP session: {e}")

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
