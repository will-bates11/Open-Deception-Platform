"""Syslog forwarding to real local receivers over UDP, TCP, and TLS."""

import json
import re
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from core.plugin_manager import PluginManager
from plugins.siem_integration import syslog_forwarder
from plugins.siem_integration.syslog_forwarder import SyslogForwarder, format_cef, format_message

EVENT = {
    "id": 42,
    "timestamp": "2026-12-21T21:30:00.123456+00:00",
    "protocol": "ssh",
    "honeypot_type": "ssh",
    "honeypot_id": "asset-1",
    "event_type": "ssh_auth_attempt",
    "severity": "medium",
    "source_ip": "203.0.113.7",
    "source_port": 50123,
    "session_id": "session-9",
    "data": {"username": "root", "password": "pa|ss=w\\ord\nnext"},
}
HEADER = re.compile(rb"^<(\d+)>1 (\S+) (\S+) open-deception (\d+) (\S+) - (.*)$", re.S)


class Receiver:
    """A syslog receiver on the loopback interface that keeps what it was sent."""

    def __init__(self, protocol, context=None):
        self.protocol = protocol
        self.context = context
        self.received = []
        self.connections = 0
        self._arrived = threading.Condition()
        kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
        self._server = socket.socket(socket.AF_INET, kind)
        self._server.bind(("127.0.0.1", 0))
        self.port = self._server.getsockname()[1]
        self._server.settimeout(0.2)
        if protocol != "udp":
            self._server.listen()
        self._stopped = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _add(self, message):
        with self._arrived:
            self.received.append(message)
            self._arrived.notify_all()

    def _serve(self):
        while not self._stopped.is_set():
            try:
                if self.protocol == "udp":
                    self._add(self._server.recvfrom(65535)[0])
                    continue
                connection, _ = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._read, args=(connection,), daemon=True).start()

    def _read(self, connection):
        try:
            if self.context is not None:
                connection = self.context.wrap_socket(connection, server_side=True)
            connection.settimeout(0.2)
            buffer = b""
            while not self._stopped.is_set():
                try:
                    chunk = connection.recv(65535)
                except TimeoutError:
                    continue
                if not chunk:
                    return
                buffer += chunk
                buffer = self._split(buffer)
        except OSError:
            return
        finally:
            connection.close()

    def _split(self, buffer):
        if self.protocol == "tls":
            # Octet counting: "LENGTH SPACE MESSAGE".
            while b" " in buffer:
                length, rest = buffer.split(b" ", 1)
                if len(rest) < int(length):
                    break
                self._add(rest[: int(length)])
                buffer = rest[int(length) :]
            return buffer
        *complete, buffer = buffer.split(b"\n")
        for message in complete:
            self._add(message)
        return buffer

    def wait_for(self, count, timeout=5.0):
        with self._arrived:
            assert self._arrived.wait_for(lambda: len(self.received) >= count, timeout), self.received
        return self.received

    def close(self):
        self._stopped.set()
        self._server.close()
        self._thread.join(2)


@pytest.fixture
def certificate(tmp_path):
    """A self-signed certificate for 127.0.0.1 and its files."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = tmp_path / "receiver.pem", tmp_path / "receiver.key"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    return context, cert_file


@pytest.fixture
def receivers():
    started = []

    def start(protocol, context=None):
        receiver = Receiver(protocol, context)
        started.append(receiver)
        return receiver

    yield start
    for receiver in started:
        receiver.close()


@pytest.fixture
def forwarder(monkeypatch):
    for name in ("HOST", "PORT", "PROTOCOL", "FORMAT", "CA_FILE"):
        monkeypatch.delenv(f"SIEM_SYSLOG_{name}", raising=False)
    created = []

    def create(**settings):
        for name, value in settings.items():
            monkeypatch.setenv(f"SIEM_SYSLOG_{name.upper()}", str(value))
        plugin = SyslogForwarder()
        created.append(plugin)
        return plugin

    yield create
    for plugin in created:
        plugin._close()


def test_message_is_rfc_5424_with_the_event_as_json():
    priority, timestamp, hostname, _pid, message_id, body = HEADER.match(
        format_message(EVENT, "json", "sensor one")
    ).groups()

    # Facility local0 (16) and severity warning (4) for a medium event.
    assert int(priority) == 16 * 8 + 4
    assert timestamp == b"2026-12-21T21:30:00.123Z"
    assert hostname == b"sensorone"
    assert message_id == b"ssh_auth_attempt"
    assert json.loads(body) == EVENT
    assert b"\n" not in body


@pytest.mark.parametrize(
    ("severity", "expected"), [("low", 6), ("medium", 4), ("high", 3), ("critical", 2), ("unheard-of", 5)]
)
def test_event_severity_maps_to_a_syslog_severity(severity, expected):
    priority = HEADER.match(format_message({**EVENT, "severity": severity}, "json", "host")).group(1)

    assert int(priority) % 8 == expected


def test_an_unusable_timestamp_or_host_name_still_gives_a_valid_header():
    match = HEADER.match(format_message({"event_type": "x y", "timestamp": "yesterday"}, "json", ""))

    assert match
    assert match.group(3) == b"-"
    assert match.group(5) == b"xy"
    assert datetime.fromisoformat(match.group(2).decode().replace("Z", "+00:00"))


def test_cef_line_carries_the_canonical_fields_and_escapes_them():
    line = format_cef({**EVENT, "event_type": "odd|type", "session_id": "a=b\\c"})

    header, extension = line.rsplit("|", 1)
    assert header == "CEF:0|Open Deception Platform|open-deception-platform|1.0.0|odd\\|type|odd\\|type|5"
    fields = dict(re.findall(r"(\w+)=((?:\\.|[^=\\])*?)(?= \w+=|$)", extension))
    assert fields["src"] == "203.0.113.7"
    assert fields["spt"] == "50123"
    assert fields["app"] == "ssh"
    assert fields["suser"] == "root"
    assert fields["deviceExternalId"] == "asset-1"
    assert fields["externalId"] == "42"
    assert fields["rt"] == "1797888600123"
    assert fields["cs1Label"] == "sessionId"
    assert fields["cs1"] == "a\\=b\\\\c"
    # A captured password is not placed in a CEF field.
    assert "pa" not in extension


def test_cef_omits_fields_the_event_does_not_have():
    line = format_cef({"event_type": "asset_deployed", "severity": "low", "asset_id": "asset-3", "asset_type": "http"})

    assert line.endswith("|3|app=http deviceExternalId=asset-3")


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
def test_events_reach_a_receiver(protocol, receivers, forwarder):
    receiver = receivers(protocol)
    plugin = forwarder(host="127.0.0.1", port=receiver.port, protocol=protocol)

    plugin.on_event(EVENT)
    plugin.on_event({**EVENT, "id": 43})
    plugin.on_deploy({"id": "asset-2", "type": "ftp"})

    messages = [HEADER.match(message) for message in receiver.wait_for(3)]
    assert [json.loads(message.group(6)).get("id") for message in messages[:2]] == [42, 43]
    assert messages[2].group(5) == b"asset_deployed"
    assert json.loads(messages[2].group(6))["asset_id"] == "asset-2"
    status = plugin.describe()
    assert status["configured"] is True
    assert status["target"] == f"{protocol}://127.0.0.1:{receiver.port}"
    assert status["last_success_at"]
    assert status["undelivered"] == 0
    if protocol == "tcp":
        assert receiver.connections == 1


def test_tls_delivery_verifies_the_receiver_and_counts_octets(certificate, receivers, forwarder):
    context, cert_file = certificate
    receiver = receivers("tls", context)
    plugin = forwarder(host="127.0.0.1", port=receiver.port, protocol="tls", ca_file=cert_file, format="cef")

    plugin.on_event(EVENT)
    plugin.on_event(EVENT)

    first, second = receiver.wait_for(2)
    assert first == second
    assert HEADER.match(first).group(6).startswith(b"CEF:0|Open Deception Platform|")
    assert plugin.test_connection()["ok"] is True


def test_tls_refuses_a_receiver_whose_certificate_is_not_trusted(certificate, receivers, forwarder):
    context, _ = certificate
    receiver = receivers("tls", context)
    plugin = forwarder(host="127.0.0.1", port=receiver.port, protocol="tls")

    plugin.on_event(EVENT)

    status = plugin.describe()
    assert status["last_error"] == "The TLS certificate of the receiver could not be verified"
    assert status["undelivered"] == 1
    assert receiver.received == []
    result = plugin.test_connection()
    assert result["ok"] is False
    assert result["detail"] == "The TLS certificate of the receiver could not be verified"


def test_a_stream_the_receiver_closed_is_reopened_without_losing_the_event(receivers, forwarder):
    receiver = receivers("tcp")
    plugin = forwarder(host="127.0.0.1", port=receiver.port, protocol="tcp")
    plugin.on_event(EVENT)
    receiver.wait_for(1)

    # The receiver drops the idle connection, as a restart would.
    plugin._socket.close()
    plugin.on_event({**EVENT, "id": 44})

    assert json.loads(HEADER.match(receiver.wait_for(2)[1]).group(6))["id"] == 44
    assert plugin.describe()["undelivered"] == 0


def test_an_unreachable_receiver_is_reported_and_not_retried_for_every_event(forwarder, monkeypatch):
    with socket.socket() as placeholder:
        placeholder.bind(("127.0.0.1", 0))
        closed_port = placeholder.getsockname()[1]
    plugin = forwarder(host="127.0.0.1", port=closed_port, protocol="tcp")
    attempts = []
    connect = plugin._connect
    monkeypatch.setattr(plugin, "_connect", lambda: attempts.append(1) or connect())

    for _ in range(5):
        plugin.on_event(EVENT)

    status = plugin.describe()
    assert len(attempts) == 1
    assert status["undelivered"] == 5
    assert status["last_error"] == "The receiver refused or closed the connection"
    assert status["last_failure_at"]

    # Once the pause is over, delivery is attempted again.
    monkeypatch.setattr(syslog_forwarder.time, "monotonic", lambda: plugin._retry_at + 1)
    plugin.on_event(EVENT)
    assert len(attempts) == 2


def test_delivery_resumes_when_the_receiver_comes_back(receivers, forwarder, monkeypatch):
    receiver = receivers("tcp")
    plugin = forwarder(host="127.0.0.1", port=receiver.port, protocol="tcp")
    monkeypatch.setattr(plugin, "_connect", lambda: (_ for _ in ()).throw(ConnectionRefusedError()))
    plugin.on_event(EVENT)
    assert plugin.describe()["undelivered"] == 1

    monkeypatch.undo()
    plugin._retry_at = 0.0
    plugin.on_event(EVENT)

    receiver.wait_for(1)
    assert plugin.describe()["last_success_at"]


def test_an_event_too_large_for_a_datagram_is_reported(receivers, forwarder):
    receiver = receivers("udp")
    plugin = forwarder(host="127.0.0.1", port=receiver.port, protocol="udp")

    plugin.on_event({**EVENT, "data": {"body": "x" * 70000}})

    assert plugin.describe()["last_error"] == "The event is too large for one UDP datagram"


def test_without_a_host_nothing_is_sent_and_the_test_says_why(forwarder):
    plugin = forwarder()

    plugin.on_event(EVENT)

    assert plugin.describe()["configured"] is False
    assert plugin.describe()["target"] is None
    result = plugin.test_connection()
    assert result["ok"] is False
    assert "SIEM_SYSLOG_HOST" in result["detail"]


@pytest.mark.parametrize(
    ("settings", "message"),
    [
        ({"protocol": "sctp"}, "SIEM_SYSLOG_PROTOCOL must be udp, tcp, or tls"),
        ({"format": "leef"}, "SIEM_SYSLOG_FORMAT must be json or cef"),
        ({"port": "syslog"}, "SIEM_SYSLOG_PORT must be a number from 1 to 65535"),
        ({"port": "70000"}, "SIEM_SYSLOG_PORT must be a number from 1 to 65535"),
        ({"protocol": "tls", "ca_file": "missing.pem"}, "SIEM_SYSLOG_CA_FILE does not name a readable file"),
    ],
)
def test_unusable_settings_turn_forwarding_off_and_say_so(settings, message, forwarder):
    plugin = forwarder(host="127.0.0.1", **settings)

    assert plugin.configuration_error == f"Syslog forwarding is off: {message}"
    assert plugin.describe()["configured"] is False
    assert plugin.test_connection()["detail"] == plugin.configuration_error
    plugin.on_event(EVENT)
    assert plugin.describe()["undelivered"] == 0


def test_defaults_are_tcp_514_json_and_tls_uses_6514(forwarder):
    plain = forwarder(host="logs.example.com")
    assert plain.describe()["target"] == "tcp://logs.example.com:514"
    assert plain.describe()["format"] == "json"

    assert forwarder(host="2001:db8::5", protocol="tls").describe()["target"] == "tls://[2001:db8::5]:6514"


def test_the_plugin_manager_loads_the_forwarder_and_reports_its_configuration_error(monkeypatch, tmp_path):
    monkeypatch.setenv("SIEM_SYSLOG_HOST", "logs.example.com")
    monkeypatch.setenv("SIEM_SYSLOG_PROTOCOL", "carrier-pigeon")
    manager = PluginManager(state_path=tmp_path / "plugins.json")
    try:
        assert "syslog_forwarder" in manager.plugins
        assert manager.plugins["syslog_forwarder"].supports_connection_test
        assert "Syslog forwarding is off: SIEM_SYSLOG_PROTOCOL must be udp, tcp, or tls" in (
            manager.configuration_warnings()
        )
    finally:
        manager.shutdown()


def test_the_plugin_manager_warns_when_syslog_is_configured_but_the_plugin_is_missing(monkeypatch, tmp_path):
    monkeypatch.setenv("SIEM_SYSLOG_HOST", "logs.example.com")
    manager = PluginManager(plugin_dir=str(tmp_path / "empty"), state_path=tmp_path / "plugins.json")
    try:
        assert any(warning.startswith("SIEM_SYSLOG_HOST is set") for warning in manager.configuration_warnings())
    finally:
        manager.shutdown()
