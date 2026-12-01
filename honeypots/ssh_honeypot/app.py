import io
import os
import socket
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

# Add parent directories to path for imports
sys.path.append(str(Path(__file__).parent.parent.parent))

from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError


class _ServerInterface(paramiko.ServerInterface):
    """Paramiko server interface that captures credentials."""

    def __init__(self, honeypot: "SSHHoneypot", client_info: Dict[str, Any]):
        self.honeypot = honeypot
        self.client_info = client_info

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username: str, password: str) -> int:
        self.honeypot.log_event(
            "ssh_auth_attempt",
            {
                **self.client_info,
                "username": username,
                "password": password,
                "auth_type": "password",
            },
        )
        # Always deny
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        self.honeypot.log_event(
            "ssh_auth_attempt",
            {
                **self.client_info,
                "username": username,
                "password": "",
                "auth_type": "publickey",
                "key_type": key.get_name(),
            },
        )
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username: str) -> str:
        return "password,publickey"


class SSHHoneypot(BaseHoneypot):
    """SSH Honeypot using paramiko's server interface for real protocol support."""

    def __init__(self, config: Dict[str, Any], **kwargs):
        super().__init__(config, **kwargs)
        self.port = config.get("port", 2222)
        self.host = config.get("host", "0.0.0.0")
        self.max_connections = config.get("max_connections", 50)
        self.server_socket: Optional[socket.socket] = None
        self.server_thread: Optional[threading.Thread] = None
        self.running = False

        self.banner = config.get("banner", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")

        # A real server keeps its host keys. When the platform provides a state
        # directory the keys are stored there and reused, so the fingerprint is
        # stable across restarts. A standalone honeypot generates them per run.
        state_dir = config.get("state_dir")
        self._host_keys = [
            self._load_or_create_key(state_dir, "rsa", paramiko.RSAKey, lambda: paramiko.RSAKey.generate(2048)),
            self._load_or_create_key(state_dir, "ecdsa", paramiko.ECDSAKey, paramiko.ECDSAKey.generate),
        ]
        # Current OpenSSH servers also offer an Ed25519 host key, and clients
        # prefer it. A server without one stands out.
        ed25519_key = self._load_or_create_ed25519_key(state_dir)
        if ed25519_key is not None:
            self._host_keys.append(ed25519_key)
        self._host_key = self._host_keys[0]

    def _load_or_create_key(self, state_dir: Optional[str], kind: str, key_class: Any, generate: Any) -> Any:
        """Load a persisted host key for this asset, or create and persist one."""
        if not state_dir:
            return generate()
        key_path = Path(state_dir) / f"ssh_host_{kind}_{self.id}.key"
        try:
            return key_class.from_private_key_file(str(key_path))
        except FileNotFoundError:
            pass
        except (OSError, paramiko.SSHException) as error:
            self.logger.warning(f"Replacing unreadable SSH host key {key_path}: {error}")
        key = generate()
        try:
            key_path.parent.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "w") as handle:
                key.write_private_key(handle)
        except OSError as error:
            self.logger.warning(f"Could not persist SSH host key {key_path}: {error}")
        return key

    def _load_or_create_ed25519_key(self, state_dir: Optional[str]) -> Optional[Any]:
        """Load the persisted Ed25519 host key of this asset, or create and persist one.

        paramiko reads Ed25519 keys but does not create or write them, so the
        key is generated with the cryptography library in OpenSSH format.
        Returns None when the key cannot be produced, in which case the
        honeypot runs with its other host keys.
        """
        key_path = Path(state_dir) / f"ssh_host_ed25519_{self.id}.key" if state_dir else None
        if key_path is not None:
            try:
                return paramiko.Ed25519Key.from_private_key_file(str(key_path))
            except FileNotFoundError:
                pass
            except (OSError, paramiko.SSHException, ValueError) as error:
                self.logger.warning(f"Replacing unreadable SSH host key {key_path}: {error}")
        try:
            text = (
                ed25519.Ed25519PrivateKey.generate()
                .private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.OpenSSH,
                    serialization.NoEncryption(),
                )
                .decode("ascii")
            )
            key = paramiko.Ed25519Key.from_private_key(io.StringIO(text))
        except Exception as error:
            self.logger.warning(f"Ed25519 host key is unavailable: {error}")
            return None
        if key_path is not None:
            try:
                key_path.parent.mkdir(parents=True, exist_ok=True)
                descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(descriptor, "w") as handle:
                    handle.write(text)
            except OSError as error:
                self.logger.warning(f"Could not persist SSH host key {key_path}: {error}")
        return key

    def start(self) -> None:
        """Start the SSH honeypot server."""
        try:
            if self.running:
                self.logger.warning("SSH honeypot is already running")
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

            self.logger.info(f"SSH honeypot started on {self.host}:{self.port}")
            self.log_event("honeypot_started", {"host": self.host, "port": self.port, "banner": self.banner})

        except Exception as e:
            self.logger.error(f"Failed to start SSH honeypot: {e}")
            raise HoneypotStartError(f"Failed to start SSH honeypot: {e}")

    def stop(self) -> None:
        """Stop the SSH honeypot server."""
        try:
            if not self.running:
                self.logger.warning("SSH honeypot is not running")
                return

            self.running = False
            self.status = "stopped"

            if self.server_socket:
                self.server_socket.close()

            if self.server_thread and self.server_thread.is_alive():
                self.server_thread.join(timeout=5)

            self.logger.info("SSH honeypot stopped")
            self.log_event("honeypot_stopped", {})

        except Exception as e:
            self.logger.error(f"Failed to stop SSH honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop SSH honeypot: {e}")

    def _server_loop(self) -> None:
        """Main server loop to accept incoming connections."""
        while self.running:
            try:
                if not self.server_socket:
                    break

                self.server_socket.settimeout(1.0)
                client_socket, client_address = self.server_socket.accept()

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
        """Handle an individual SSH client using paramiko Transport."""
        transport = None
        client_info: Dict[str, Any] = {}
        try:
            if not self._can_accept_connection():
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

            transport = paramiko.Transport(client_socket)
            transport.local_version = self.banner
            for host_key in self._host_keys:
                transport.add_server_key(host_key)

            server_interface = _ServerInterface(self, client_info)

            # negotiate() runs the full SSH-2 key exchange
            transport.start_server(server=server_interface)

            # Wait briefly for auth attempts before closing
            transport.join(timeout=30)

        except paramiko.SSHException as e:
            self.logger.debug(f"SSH negotiation error from {client_address}: {e}")
        except Exception as e:
            self.logger.debug(f"Error handling SSH client {client_address}: {e}")
        finally:
            self.close_connection(client_info)
            try:
                if transport:
                    transport.close()
            except Exception:
                pass
            try:
                client_socket.close()
            except Exception:
                pass

    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Log a new connection."""
        self.logger.info(f"SSH connection from {client_info['ip']}:{client_info['port']}")


# Standalone server for testing
if __name__ == "__main__":
    config = {
        "id": "ssh-test",
        "type": "ssh",
        "port": 2222,
        "host": "0.0.0.0",
        "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
        "log_level": "INFO",
    }

    honeypot = SSHHoneypot(config)

    try:
        honeypot.start()
        print(f"SSH Honeypot running on port {config['port']}. Press Ctrl+C to stop.")

        import time

        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\nStopping honeypot...")
        honeypot.stop()
        honeypot.cleanup()
