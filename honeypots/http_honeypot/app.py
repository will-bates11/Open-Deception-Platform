import re
import socket
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Add parent directories to path for imports
sys.path.append(str(Path(__file__).parent.parent.parent))

from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError


class HTTPHoneypot(BaseHoneypot):
    """HTTP Honeypot implementation."""

    def __init__(self, config: Dict[str, Any], **kwargs):
        super().__init__(config, **kwargs)
        self.port = config.get("port", 8080)
        self.host = config.get("host", "0.0.0.0")
        self.max_connections = config.get("max_connections", 100)
        self.server_socket: Optional[socket.socket] = None
        self.server_thread: Optional[threading.Thread] = None
        self.running = False

        # HTTP response templates
        self.responses = {
            "default": self._get_default_response(),
            "wordpress": self._get_wordpress_response(),
            "apache": self._get_apache_response(),
            "nginx": self._get_nginx_response(),
        }

        self.response_type = config.get("response_type", "default")

        # Compiled attack detection patterns (case-insensitive)
        self._attack_patterns: List[Tuple[str, re.Pattern]] = [
            (
                "sql_injection",
                re.compile(
                    r"('(\s|%20)*or\b|union(\s|%20)+select|1\s*=\s*1|drop(\s|%20)+table|;\s*--|--)", re.IGNORECASE
                ),
            ),
            ("xss", re.compile(r"(<script|javascript\s*:|onerror\s*=|onload\s*=|alert\s*\()", re.IGNORECASE)),
            ("path_traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|%2e%2e)", re.IGNORECASE)),
            ("command_injection", re.compile(r"(;\s*ls\b|\|\s*cat\b|&&\s*cat\b|`[^`]+`)", re.IGNORECASE)),
        ]

        # Compiled scanner detection patterns (case-insensitive, checked against User-Agent)
        self._scanner_patterns: List[Tuple[str, re.Pattern]] = [
            ("Nmap", re.compile(r"nmap", re.IGNORECASE)),
            ("Nikto", re.compile(r"Nikto", re.IGNORECASE)),
            ("sqlmap", re.compile(r"sqlmap", re.IGNORECASE)),
            ("Burp Suite", re.compile(r"Burp", re.IGNORECASE)),
            ("DirBuster", re.compile(r"DirBuster", re.IGNORECASE)),
            ("gobuster", re.compile(r"gobuster", re.IGNORECASE)),
            ("WPScan", re.compile(r"WPScan", re.IGNORECASE)),
            ("ZAP", re.compile(r"(ZAP|OWASP)", re.IGNORECASE)),
            ("Masscan", re.compile(r"masscan", re.IGNORECASE)),
            ("Shodan", re.compile(r"Shodan", re.IGNORECASE)),
        ]

    def _detect_attacks(self, path: str, headers: Dict[str, str], body: str) -> List[Dict[str, str]]:
        """Detect attack patterns in the HTTP request.

        Checks the path, header values, and body against compiled regex patterns.
        Returns a list of dicts with 'attack_type' and 'matched_pattern' keys.
        """
        detected: List[Dict[str, str]] = []
        # Combine all text to search: path, all header values, and body
        search_texts = [path, body] + list(headers.values())
        combined = "\n".join(search_texts)

        for attack_type, pattern in self._attack_patterns:
            match = pattern.search(combined)
            if match:
                detected.append(
                    {
                        "attack_type": attack_type,
                        "matched_pattern": match.group(0),
                    }
                )
        return detected

    def _detect_scanners(self, user_agent: str) -> List[Dict[str, str]]:
        """Detect known scanner tools from the User-Agent header.

        Returns a list of dicts with 'scanner_name' for each match.
        """
        detected: List[Dict[str, str]] = []
        for scanner_name, pattern in self._scanner_patterns:
            if pattern.search(user_agent):
                detected.append({"scanner_name": scanner_name})
        return detected

    @staticmethod
    def _build_http_response(status: str, content_type: str, server: str, body: str, extra_header: str = "") -> str:
        """Build an HTTP response with a Content-Length that matches the actual body."""
        body_bytes = body.encode("utf-8")
        return (
            f"HTTP/1.1 {status}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            f"Server: {server}\r\n"
            f"{extra_header}"
            "Connection: close\r\n"
            "\r\n" + body
        )

    def _get_default_response(self) -> str:
        """Get default HTTP response."""
        body = (
            "<!DOCTYPE html>\n"
            "<html>\n"
            "<head><title>Welcome</title></head>\n"
            "<body>\n"
            "<h1>Welcome to our website</h1>\n"
            "<p>This site is under construction.</p>\n"
            "</body>\n"
            "</html>"
        )
        return self._build_http_response("200 OK", "text/html", "Apache/2.4.41", body)

    def _get_wordpress_response(self) -> str:
        """Get WordPress-like HTTP response."""
        body = (
            "<!DOCTYPE html>\n"
            "<html>\n"
            "<head><title>WordPress Site</title></head>\n"
            "<body>\n"
            "<h1>Just another WordPress site</h1>\n"
            '<div class="wp-content">\n'
            "<p>Coming soon...</p>\n"
            "</div>\n"
            "</body>\n"
            "</html>"
        )
        return self._build_http_response(
            "200 OK",
            "text/html",
            "Apache/2.4.41",
            body,
            extra_header="X-Powered-By: PHP/7.4.3\r\n",
        )

    def _get_apache_response(self) -> str:
        """Get Apache default page response."""
        body = (
            "<!DOCTYPE html>\n"
            "<html>\n"
            "<head><title>Apache2 Ubuntu Default Page</title></head>\n"
            "<body>\n"
            "<h1>Apache2 Ubuntu Default Page</h1>\n"
            "<p>It works!</p>\n"
            "</body>\n"
            "</html>"
        )
        return self._build_http_response("200 OK", "text/html", "Apache/2.4.41 (Ubuntu)", body)

    def _get_nginx_response(self) -> str:
        """Get Nginx default page response."""
        body = (
            "<!DOCTYPE html>\n"
            "<html>\n"
            "<head><title>Welcome to nginx!</title></head>\n"
            "<body>\n"
            "<h1>Welcome to nginx!</h1>\n"
            "<p>Thank you for using nginx.</p>\n"
            "</body>\n"
            "</html>"
        )
        return self._build_http_response("200 OK", "text/html", "nginx/1.18.0", body)

    def start(self) -> None:
        """Start the HTTP honeypot server."""
        try:
            if self.running:
                self.logger.warning("HTTP honeypot is already running")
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

            self.logger.info(f"HTTP honeypot started on {self.host}:{self.port}")
            self.log_event(
                "honeypot_started", {"host": self.host, "port": self.port, "response_type": self.response_type}
            )

        except Exception as e:
            self.logger.error(f"Failed to start HTTP honeypot: {e}")
            raise HoneypotStartError(f"Failed to start HTTP honeypot: {e}")

    def stop(self) -> None:
        """Stop the HTTP honeypot server."""
        try:
            if not self.running:
                self.logger.warning("HTTP honeypot is not running")
                return

            self.running = False
            self.status = "stopped"

            if self.server_socket:
                self.server_socket.close()

            if self.server_thread and self.server_thread.is_alive():
                self.server_thread.join(timeout=5)

            self.logger.info("HTTP honeypot stopped")
            self.log_event("honeypot_stopped", {})

        except Exception as e:
            self.logger.error(f"Failed to stop HTTP honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop HTTP honeypot: {e}")

    def _server_loop(self) -> None:
        """Main server loop to handle incoming connections."""
        while self.running:
            try:
                if not self.server_socket:
                    break

                self.server_socket.settimeout(1.0)  # Non-blocking with timeout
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
        """Handle individual client connection."""
        connection_id = None
        try:
            # Check max connections limit
            if not self._can_accept_connection():
                try:
                    client_socket.send(b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
                except Exception:
                    pass
                client_socket.close()
                return

            client_info = {
                "ip": client_address[0],
                "port": client_address[1],
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

            connection_id = self.add_connection(client_info)
            self.handle_connection(client_info)

            # Read the full HTTP request: headers until \r\n\r\n, then body by Content-Length
            request_data = self._read_http_request(client_socket)

            if request_data:
                # Parse HTTP request
                request_lines = request_data.split("\n")
                if request_lines:
                    request_line = request_lines[0].strip()
                    parts = request_line.split(" ")

                    if len(parts) >= 3:
                        method = parts[0]
                        path = parts[1]
                        version = parts[2]

                        # Extract headers and body
                        headers = {}
                        body = ""
                        header_section = True
                        for line in request_lines[1:]:
                            if header_section:
                                stripped = line.strip()
                                if stripped == "":
                                    header_section = False
                                    continue
                                if ":" in stripped:
                                    key, value = stripped.split(":", 1)
                                    headers[key.strip()] = value.strip()
                            else:
                                body += line

                        try:
                            content_length = int(headers.get("Content-Length", "0"))
                        except (ValueError, TypeError):
                            content_length = 0

                        content_type = headers.get("Content-Type", "")

                        # Detect scanner tools from User-Agent
                        user_agent = headers.get("User-Agent", "")
                        scanners = self._detect_scanners(user_agent)
                        for scanner in scanners:
                            self.log_event(
                                "scanner_detected",
                                {
                                    **client_info,
                                    "scanner_name": scanner["scanner_name"],
                                    "identifying_header": user_agent,
                                    "source_ip": client_info["ip"],
                                    "path": path,
                                    "method": method,
                                },
                            )

                        # Detect attack patterns
                        attacks = self._detect_attacks(path, headers, body)
                        for attack in attacks:
                            self.log_event(
                                "attack_detected",
                                {
                                    **client_info,
                                    "attack_type": attack["attack_type"],
                                    "matched_pattern": attack["matched_pattern"],
                                    "path": path,
                                    "method": method,
                                },
                            )

                        # Log POST/PUT body data
                        if method in ("POST", "PUT") and body:
                            self.log_event(
                                "http_post_data",
                                {
                                    **client_info,
                                    "method": method,
                                    "path": path,
                                    "content_type": content_type,
                                    "content_length": content_length,
                                    "body": body[:4000],
                                    "source_ip": client_info["ip"],
                                },
                            )

                        # Log the request
                        request_event_data = {
                            "method": method,
                            "path": path,
                            "version": version,
                            "headers": headers,
                            "user_agent": user_agent,
                            "host": headers.get("Host", ""),
                            "content_type": content_type,
                            "content_length": content_length,
                            "raw_request": request_data[:1000],  # Limit size
                        }

                        self.log_event("http_request", {**client_info, **request_event_data})

                        # Send response
                        response = self.responses.get(self.response_type, self.responses["default"])
                        client_socket.send(response.encode("utf-8"))

        except Exception as e:
            self.logger.error(f"Error handling client {client_address}: {e}")
        finally:
            try:
                client_socket.close()
            except Exception:
                pass
            if connection_id is not None:
                self.remove_connection(connection_id)

    def _read_http_request(self, sock: socket.socket) -> str:
        """Read a complete HTTP request: headers until \\r\\n\\r\\n, then body by Content-Length."""
        buf = b""
        sock.settimeout(10.0)
        try:
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > 65536:
                    break
        except socket.timeout:
            pass

        sep = b"\r\n\r\n"
        idx = buf.find(sep)
        if idx == -1:
            return buf.decode("utf-8", errors="ignore")

        headers_raw = buf[: idx + len(sep)]
        body_bytes = buf[idx + len(sep) :]

        # Parse Content-Length from the header block
        content_length = 0
        for line in headers_raw.decode("utf-8", errors="ignore").split("\r\n"):
            if line.lower().startswith("content-length:"):
                try:
                    content_length = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
                break

        # Read any remaining body bytes
        try:
            while len(body_bytes) < content_length:
                chunk = sock.recv(min(4096, content_length - len(body_bytes)))
                if not chunk:
                    break
                body_bytes += chunk
        except socket.timeout:
            pass

        return (headers_raw + body_bytes).decode("utf-8", errors="ignore")

    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.logger.info(f"HTTP connection from {client_info['ip']}:{client_info['port']}")


# Standalone server for testing
if __name__ == "__main__":
    config = {
        "id": "http-test",
        "type": "http",
        "port": 8080,
        "host": "0.0.0.0",
        "response_type": "default",
        "log_level": "INFO",
    }

    honeypot = HTTPHoneypot(config)

    try:
        honeypot.start()
        print(f"HTTP Honeypot running on port {config['port']}. Press Ctrl+C to stop.")

        # Keep the main thread alive
        import time

        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\nStopping honeypot...")
        honeypot.stop()
        honeypot.cleanup()
