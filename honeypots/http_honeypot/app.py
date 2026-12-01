import re
import socket
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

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
        if self.response_type not in self.responses:
            self.response_type = "default"
        # Responses for specific paths. Operator-supplied entries replace the
        # built-in ones for the same path.
        self.paths: Dict[str, Dict[str, Any]] = {
            **self._builtin_paths(),
            **self._validated_paths(config.get("paths")),
        }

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

    # Limits for operator-supplied path responses.
    MAX_CUSTOM_PATHS = 200
    MAX_CUSTOM_BODY_BYTES = 64 * 1024
    _REASONS = {
        200: "OK",
        301: "Moved Permanently",
        302: "Found",
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        410: "Gone",
        500: "Internal Server Error",
        503: "Service Unavailable",
    }
    _SERVERS = {
        "default": "Apache/2.4.41",
        "wordpress": "Apache/2.4.41",
        "apache": "Apache/2.4.41 (Ubuntu)",
        "nginx": "nginx/1.18.0",
    }

    @property
    def server_header(self) -> str:
        return self._SERVERS[self.response_type]

    @classmethod
    def _validated_paths(cls, paths: Any) -> Dict[str, Dict[str, Any]]:
        """Check operator-supplied path responses and return them in normal form.

        ``paths`` maps a request path to ``status``, ``body``, ``content_type``,
        and an optional ``location`` for redirects. The values are sent to
        clients as written, so they are restricted to what a header line and a
        bounded body can safely carry.
        """
        if paths is None:
            return {}
        if not isinstance(paths, dict):
            raise ValueError("paths must map request paths to response settings")
        if len(paths) > cls.MAX_CUSTOM_PATHS:
            raise ValueError(f"paths may define at most {cls.MAX_CUSTOM_PATHS} entries")
        validated: Dict[str, Dict[str, Any]] = {}
        for path, entry in paths.items():
            if not isinstance(path, str) or not path.startswith("/") or len(path) > 512:
                raise ValueError("each path must be a string of at most 512 characters that starts with '/'")
            if not isinstance(entry, dict):
                raise ValueError(f"the response for {path} must be an object")
            status = entry.get("status", 200)
            if isinstance(status, bool) or not isinstance(status, int) or not 200 <= status <= 599:
                raise ValueError(f"the status for {path} must be an integer from 200 to 599")
            body = entry.get("body", "")
            content_type = entry.get("content_type", "text/html")
            location = entry.get("location")
            if not isinstance(body, str) or len(body.encode("utf-8")) > cls.MAX_CUSTOM_BODY_BYTES:
                raise ValueError(f"the body for {path} must be text of at most {cls.MAX_CUSTOM_BODY_BYTES} bytes")
            for name, value in (("content_type", content_type), ("location", location)):
                if value is None and name == "location":
                    continue
                # A line break would let a configured value add response headers.
                if not isinstance(value, str) or not value or len(value) > 512 or re.search(r"[\r\n\x00]", value):
                    raise ValueError(f"the {name} for {path} must be a single line of at most 512 characters")
            validated[path] = {"status": status, "body": body, "content_type": content_type, "location": location}
        return validated

    def _error_page(self, status: int) -> str:
        """Return the error document the imitated server sends for a status."""
        reason = self._REASONS.get(status, "Error")
        if self.response_type == "nginx":
            return (
                "<html>\r\n"
                f"<head><title>{status} {reason}</title></head>\r\n"
                "<body>\r\n"
                f"<center><h1>{status} {reason}</h1></center>\r\n"
                f"<hr><center>{self.server_header}</center>\r\n"
                "</body>\r\n"
                "</html>\r\n"
            )
        detail = {
            403: "You don't have permission to access this resource.",
            404: "The requested URL was not found on this server.",
            405: "The requested method is not allowed for this URL.",
            400: "Your browser sent a request that this server could not understand.<br />",
        }.get(status, "The server encountered an internal error or misconfiguration.")
        return (
            '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n'
            "<html><head>\n"
            f"<title>{status} {reason}</title>\n"
            "</head><body>\n"
            f"<h1>{reason}</h1>\n"
            f"<p>{detail}</p>\n"
            "<hr>\n"
            f"<address>{self.server_header} Server at {self.config.get('server_name', 'localhost')} "
            f"Port {self.port}</address>\n"
            "</body></html>\n"
        )

    def _builtin_paths(self) -> Dict[str, Dict[str, Any]]:
        """Responses for paths that scanners request to confirm what a host runs."""
        forbidden = {"status": 403, "body": None, "content_type": "text/html"}
        paths: Dict[str, Dict[str, Any]] = {
            path: dict(forbidden) for path in ("/.env", "/.git/config", "/.htaccess", "/.htpasswd", "/server-status")
        }
        if self.response_type in ("default", "wordpress"):
            paths["/robots.txt"] = {
                "status": 200,
                "content_type": "text/plain",
                "body": "User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\n"
                if self.response_type == "wordpress"
                else "User-agent: *\nDisallow: /admin/\n",
            }
        if self.response_type == "default":
            login = {
                "status": 200,
                "content_type": "text/html",
                "body": self._login_form("Administration", "/admin/login.php"),
            }
            for path in ("/admin", "/admin/", "/admin/login.php", "/login"):
                paths[path] = dict(login)
        if self.response_type == "wordpress":
            paths["/wp-login.php"] = {
                "status": 200,
                "content_type": "text/html; charset=UTF-8",
                "body": self._login_form(
                    "Log In &lsaquo; WordPress", "/wp-login.php", user_field="log", password_field="pwd"
                ),
            }
            for path in ("/wp-admin", "/wp-admin/"):
                paths[path] = {"status": 302, "content_type": "text/html", "body": "", "location": "/wp-login.php"}
            paths["/xmlrpc.php"] = {
                "status": 405,
                "content_type": "text/plain",
                "body": "XML-RPC server accepts POST requests only.",
            }
        return paths

    @staticmethod
    def _login_form(title: str, action: str, user_field: str = "username", password_field: str = "password") -> str:
        return (
            "<!DOCTYPE html>\n"
            "<html>\n"
            f"<head><title>{title}</title></head>\n"
            "<body>\n"
            f'<form name="loginform" action="{action}" method="post">\n'
            f'<p><label>Username <input type="text" name="{user_field}" size="20"></label></p>\n'
            f'<p><label>Password <input type="password" name="{password_field}" size="20"></label></p>\n'
            '<p><input type="submit" value="Log In"></p>\n'
            "</form>\n"
            "</body>\n"
            "</html>"
        )

    def _respond(self, method: str, target: str) -> Tuple[int, str]:
        """Choose the response for a request and return its status and full text.

        The landing page answers ``/`` and its index documents, configured and
        built-in decoys answer their own paths, and every other path gets the
        imitated server's 404 page. A host that answers 200 to any path is
        recognised as a trap by scanners, which then stop probing.
        """
        path = unquote(urlsplit(target).path) or "/"
        headers = f"Date: {datetime.now(timezone.utc).strftime('%a, %d %b %Y %H:%M:%S GMT')}\r\n"
        if self.response_type == "wordpress":
            headers += "X-Powered-By: PHP/7.4.3\r\n"
        entry = self.paths.get(path)
        if entry is None and path in ("/", "/index.html", "/index.php" if self.response_type == "wordpress" else "/"):
            response = self.responses[self.response_type]
            status, content_type = 200, "text/html"
            body = response.split("\r\n\r\n", 1)[1]
        elif entry is None:
            status, content_type, body = 404, "text/html", self._error_page(404)
        else:
            status = entry["status"]
            content_type = entry["content_type"]
            body = entry["body"] if entry["body"] is not None else self._error_page(status)
            if entry.get("location"):
                headers += f"Location: {entry['location']}\r\n"
            # WordPress answers XML-RPC posts; only other methods are refused.
            if path == "/xmlrpc.php" and method == "POST" and status == 405:
                status, content_type = 200, "text/xml; charset=UTF-8"
                body = (
                    '<?xml version="1.0" encoding="UTF-8"?>\n<methodResponse><fault><value><struct>'
                    "<member><name>faultCode</name><value><int>-32700</int></value></member>"
                    "<member><name>faultString</name><value><string>parse error. not well formed</string></value>"
                    "</member></struct></value></fault></methodResponse>\n"
                )
        if "charset" not in content_type and content_type.startswith("text/html") and status >= 400:
            content_type = "text/html; charset=iso-8859-1" if self.response_type != "nginx" else content_type
        reason = self._REASONS.get(status, "Unknown")
        text = self._build_http_response(f"{status} {reason}", content_type, self.server_header, body, headers)
        if method == "HEAD":
            # The headers describe the document; the document itself is omitted.
            text = text.split("\r\n\r\n", 1)[0] + "\r\n\r\n"
        return status, text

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

                        status, response = self._respond(method, path)
                        request_event_data["status"] = status
                        self.log_event("http_request", {**client_info, **request_event_data})

                        client_socket.sendall(response.encode("utf-8"))
                    else:
                        # A request line that is not "METHOD target VERSION".
                        date = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
                        response = self._build_http_response(
                            "400 Bad Request",
                            "text/html" if self.response_type == "nginx" else "text/html; charset=iso-8859-1",
                            self.server_header,
                            self._error_page(400),
                            f"Date: {date}\r\n",
                        )
                        self.log_event(
                            "http_request",
                            {
                                **client_info,
                                "method": "",
                                "path": "",
                                "status": 400,
                                "raw_request": request_data[:1000],
                            },
                        )
                        client_socket.sendall(response.encode("utf-8"))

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
