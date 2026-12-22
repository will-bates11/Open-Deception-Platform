"""Syslog forwarding plugin: sends honeypot events to a syslog receiver.

Messages follow RFC 5424. The body is the canonical event as JSON, or a CEF
line when ``SIEM_SYSLOG_FORMAT=cef``.
"""

import json
import logging
import os
import socket
import ssl
import threading
import time
from datetime import UTC, datetime
from typing import Any, Dict

from core.plugin_manager import Plugin

logger = logging.getLogger(__name__)

PRODUCT_VERSION = "1.0.0"
DEFAULT_PORTS = {"udp": 514, "tcp": 514, "tls": 6514}
FORMATS = ("json", "cef")
# Facility local0. The platform is not one of the system facilities.
FACILITY = 16
SYSLOG_SEVERITY = {"critical": 2, "high": 3, "medium": 4, "low": 6, "info": 6}
CEF_SEVERITY = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}
# A datagram larger than this cannot be sent over IPv4.
MAX_DATAGRAM_BYTES = 65507


class SyslogConfigurationError(ValueError):
    """The syslog settings in the environment cannot be used."""


def _header_token(value: Any, limit: int) -> str:
    """Return a value usable as an RFC 5424 header field: printable ASCII without spaces."""
    token = "".join(character for character in str(value) if 33 <= ord(character) <= 126)[:limit]
    return token or "-"


def _cef_header(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_extension(value: Any) -> str:
    text = str(value).replace("\\", "\\\\").replace("=", "\\=")
    return text.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\n")


def _epoch_milliseconds(timestamp: Any) -> int | None:
    try:
        return int(datetime.fromisoformat(str(timestamp)).timestamp() * 1000)
    except ValueError:
        return None


def format_cef(event: Dict[str, Any]) -> str:
    """Render an event as one ArcSight Common Event Format line."""
    event_type = str(event.get("event_type") or "honeypot_event")
    severity = CEF_SEVERITY.get(str(event.get("severity", "")).lower(), 5)
    header = "|".join(
        [
            "CEF:0",
            "Open Deception Platform",
            "open-deception-platform",
            PRODUCT_VERSION,
            _cef_header(event_type),
            _cef_header(event_type.replace("_", " ")),
            str(severity),
        ]
    )
    raw_data = event.get("data")
    data: Dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
    protocol = event.get("protocol") or event.get("honeypot_type") or event.get("asset_type")
    fields: Dict[str, Any] = {
        "rt": _epoch_milliseconds(event.get("timestamp")),
        "src": event.get("source_ip"),
        "spt": event.get("source_port"),
        "app": protocol,
        "deviceExternalId": event.get("honeypot_id") or event.get("asset_id"),
        "externalId": event.get("id"),
        "suser": data.get("username"),
        "cs1Label": "sessionId" if event.get("session_id") else None,
        "cs1": event.get("session_id"),
    }
    extension = " ".join(f"{key}={_cef_extension(value)}" for key, value in fields.items() if value not in (None, ""))
    return f"{header}|{extension}"


def format_message(event: Dict[str, Any], body_format: str, hostname: str) -> bytes:
    """Return one RFC 5424 message for the event, without transport framing."""
    severity = SYSLOG_SEVERITY.get(str(event.get("severity", "")).lower(), 5)
    priority = FACILITY * 8 + severity
    timestamp = str(event.get("timestamp") or datetime.now(UTC).isoformat())
    try:
        timestamp = datetime.fromisoformat(timestamp).astimezone(UTC).isoformat(timespec="milliseconds")
    except ValueError:
        timestamp = datetime.now(UTC).isoformat(timespec="milliseconds")
    timestamp = timestamp.replace("+00:00", "Z")
    message_id = _header_token(event.get("event_type") or "event", 32)
    if body_format == "cef":
        body = format_cef(event)
    else:
        body = json.dumps(event, separators=(",", ":"), default=str, ensure_ascii=False)
    # A line break would end the message early on a newline-framed stream.
    body = body.replace("\r", " ").replace("\n", " ")
    header = f"<{priority}>1 {timestamp} {_header_token(hostname, 255)} open-deception {os.getpid()} {message_id} -"
    return f"{header} {body}".encode()


class SyslogForwarder(Plugin):
    """Forward honeypot events to a syslog receiver over UDP, TCP, or TLS.

    Configuration via environment variables:
        SIEM_SYSLOG_HOST: Receiver host name or address. Unset disables forwarding.
        SIEM_SYSLOG_PORT: Receiver port. Defaults to 514, or 6514 for TLS.
        SIEM_SYSLOG_PROTOCOL: ``udp``, ``tcp``, or ``tls``. Defaults to ``tcp``.
        SIEM_SYSLOG_FORMAT: ``json`` or ``cef``. Defaults to ``json``.
        SIEM_SYSLOG_CA_FILE: CA bundle that the receiver's TLS certificate must chain to.
            Defaults to the system trust store.
    """

    CONNECT_TIMEOUT_SECONDS = 5
    # After a failed delivery, events are discarded for this long instead of
    # each one waiting for the connection timeout.
    RETRY_AFTER_SECONDS = 30

    def __init__(self) -> None:
        super().__init__(name="syslog_forwarder", version="1.0.0")
        self.configuration_error: str | None = None
        self._host = (os.environ.get("SIEM_SYSLOG_HOST") or "").strip() or None
        self._protocol = "tcp"
        self._port = DEFAULT_PORTS["tcp"]
        self._format = "json"
        self._ca_file = (os.environ.get("SIEM_SYSLOG_CA_FILE") or "").strip() or None
        self._hostname = socket.gethostname()
        self._socket: socket.socket | None = None
        self._lock = threading.Lock()
        self._retry_at = 0.0
        self._last_success_at: str | None = None
        self._last_failure_at: str | None = None
        self._last_error: str | None = None
        self._undelivered = 0
        if self._host:
            try:
                self._read_settings()
            except SyslogConfigurationError as error:
                self.configuration_error = f"Syslog forwarding is off: {error}"
                logger.error(self.configuration_error)

    def _read_settings(self) -> None:
        protocol = (os.environ.get("SIEM_SYSLOG_PROTOCOL") or "tcp").strip().lower()
        if protocol not in DEFAULT_PORTS:
            raise SyslogConfigurationError("SIEM_SYSLOG_PROTOCOL must be udp, tcp, or tls")
        body_format = (os.environ.get("SIEM_SYSLOG_FORMAT") or "json").strip().lower()
        if body_format not in FORMATS:
            raise SyslogConfigurationError("SIEM_SYSLOG_FORMAT must be json or cef")
        raw_port = (os.environ.get("SIEM_SYSLOG_PORT") or "").strip()
        try:
            port = int(raw_port) if raw_port else DEFAULT_PORTS[protocol]
        except ValueError as error:
            raise SyslogConfigurationError("SIEM_SYSLOG_PORT must be a number from 1 to 65535") from error
        if not 1 <= port <= 65535:
            raise SyslogConfigurationError("SIEM_SYSLOG_PORT must be a number from 1 to 65535")
        if self._ca_file and not os.path.isfile(self._ca_file):
            raise SyslogConfigurationError("SIEM_SYSLOG_CA_FILE does not name a readable file")
        self._protocol, self._port, self._format = protocol, port, body_format

    @property
    def _active(self) -> bool:
        return bool(self._host) and self.configuration_error is None

    def on_deploy(self, asset: Dict[str, Any]) -> None:
        self._forward(self._asset_event("asset_deployed", asset))

    def on_remove(self, asset: Dict[str, Any]) -> None:
        self._forward(self._asset_event("asset_removed", asset))

    def on_event(self, event: Dict[str, Any]) -> None:
        self._forward(event)

    @staticmethod
    def _asset_event(event_type: str, asset: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": event_type,
            "severity": "low",
            "asset_id": asset.get("id", ""),
            "asset_type": asset.get("type", ""),
        }

    def _forward(self, event: Dict[str, Any]) -> None:
        if not self._active:
            return
        with self._lock:
            if time.monotonic() < self._retry_at:
                self._undelivered += 1
                return
            try:
                self._send(format_message(event, self._format, self._hostname))
            except (OSError, ssl.SSLError) as error:
                self._record_failure(error)
            else:
                self._record_success()

    def _record_success(self) -> None:
        if self._last_error is not None and self._retry_at:
            logger.info("Syslog delivery to %s resumed", self._target())
        self._retry_at = 0.0
        self._last_success_at = datetime.now(UTC).isoformat()

    def _record_failure(self, error: Exception) -> None:
        self._close()
        self._undelivered += 1
        self._retry_at = time.monotonic() + self.RETRY_AFTER_SECONDS
        self._last_failure_at = datetime.now(UTC).isoformat()
        self._last_error = self._failure_summary(error)
        logger.error(
            "Syslog delivery to %s failed: %s. Events are discarded for %d seconds before the next attempt.",
            self._target(),
            self._last_error,
            self.RETRY_AFTER_SECONDS,
        )

    def _send(self, message: bytes) -> None:
        """Send one message, reconnecting once when an idle stream was closed by the receiver."""
        if self._protocol == "udp":
            if len(message) > MAX_DATAGRAM_BYTES:
                raise OSError("The event is too large for one UDP datagram")
            if self._socket is None:
                self._socket = self._connect()
            self._socket.send(message)
            return
        # RFC 5425 requires octet counting over TLS. Plain TCP uses the
        # newline framing that receivers accept without configuration.
        framed = f"{len(message)} ".encode("ascii") + message if self._protocol == "tls" else message + b"\n"
        reused = self._socket is not None
        try:
            if self._socket is None:
                self._socket = self._connect()
            self._socket.sendall(framed)
        except (OSError, ssl.SSLError):
            self._close()
            if not reused:
                raise
            self._socket = self._connect()
            self._socket.sendall(framed)

    def _connect(self) -> socket.socket:
        assert self._host is not None
        if self._protocol == "udp":
            family, kind, proto, _, address = socket.getaddrinfo(self._host, self._port, type=socket.SOCK_DGRAM)[0]
            connection = socket.socket(family, kind, proto)
            connection.settimeout(self.CONNECT_TIMEOUT_SECONDS)
            connection.connect(address)
            return connection
        connection = socket.create_connection((self._host, self._port), timeout=self.CONNECT_TIMEOUT_SECONDS)
        if self._protocol == "tls":
            context = ssl.create_default_context(cafile=self._ca_file)
            try:
                connection = context.wrap_socket(connection, server_hostname=self._host)
            except BaseException:
                connection.close()
                raise
        return connection

    def _close(self) -> None:
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None

    def _target(self) -> str | None:
        if not self._host:
            return None
        host = f"[{self._host}]" if ":" in self._host else self._host
        return f"{self._protocol}://{host}:{self._port}"

    @staticmethod
    def _failure_summary(error: Exception) -> str:
        """Describe a delivery failure in terms an operator can act on."""
        if isinstance(error, ssl.SSLCertVerificationError):
            return "The TLS certificate of the receiver could not be verified"
        if isinstance(error, ssl.SSLError):
            return "The TLS connection to the receiver could not be established"
        if isinstance(error, socket.gaierror):
            return "The receiver host name could not be resolved"
        if isinstance(error, TimeoutError):
            return "The receiver did not answer in time"
        if isinstance(error, ConnectionError):
            return "The receiver refused or closed the connection"
        return str(error) if "UDP datagram" in str(error) else "The message could not be sent"

    def describe(self) -> Dict[str, Any]:
        return {
            "configured": self._active,
            "target": self._target() if self._active else None,
            "format": self._format if self._active else None,
            "configuration_error": self.configuration_error,
            "last_success_at": self._last_success_at,
            "last_failure_at": self._last_failure_at,
            "last_error": self._last_error,
            "undelivered": self._undelivered,
        }

    def test_connection(self) -> Dict[str, Any]:
        """Send one marked test message to the receiver and report what happened."""
        tested_at = datetime.now(UTC).isoformat()
        result: Dict[str, Any] = {
            "target": self._target() if self._active else None,
            "ok": False,
            "status_code": None,
            "duration_ms": None,
            "tested_at": tested_at,
        }
        if not self._active:
            result["detail"] = self.configuration_error or "No syslog receiver is configured (SIEM_SYSLOG_HOST)"
            return result
        event = {"timestamp": tested_at, "event_type": "connection_test", "severity": "low"}
        started = time.perf_counter()
        with self._lock:
            try:
                self._close()
                self._send(format_message(event, self._format, self._hostname))
            except (OSError, ssl.SSLError) as error:
                self._close()
                result["detail"] = self._failure_summary(error)
            else:
                result["ok"] = True
                result["detail"] = (
                    "The test message was sent. UDP gives no confirmation that it arrived"
                    if self._protocol == "udp"
                    else "The receiver accepted the connection and the test message was sent"
                )
        result["duration_ms"] = round((time.perf_counter() - started) * 1000)
        return result


def register() -> SyslogForwarder:
    """Plugin loader expects register() to return a Plugin instance."""
    return SyslogForwarder()
