"""SMTP honeypot protocol behavior."""

import base64
import json
import socket
import time
from unittest.mock import MagicMock, patch

import pytest
from twisted.internet.testing import StringTransport

from honeypots.smtp_honeypot.app import MAX_PROTOCOL_ERRORS, SMTPHoneypot, SMTPSession


def _b64(text: str) -> bytes:
    return base64.b64encode(text.encode())


@pytest.fixture
def session():
    events = []
    honeypot = SMTPHoneypot({"id": "smtp-test", "type": "smtp", "port": 19025}, event_callback=events.append)
    protocol = SMTPSession(honeypot)
    transport = StringTransport(peerAddress=MagicMock(host="192.0.2.10", port=54321))
    protocol.makeConnection(transport)

    def send(*lines: bytes) -> str:
        transport.clear()
        protocol.dataReceived(b"".join(line + b"\r\n" for line in lines))
        return transport.value().decode()

    protocol.send = send
    protocol.events = events
    protocol.test_transport = transport
    yield protocol
    if transport.connected and not transport.disconnecting:
        protocol.connectionLost(None)
    protocol.setTimeout(None)


def _events(protocol, event_type):
    return [event for event in protocol.events if event["event_type"] == event_type]


def test_greeting_identifies_a_mail_server_and_records_the_peer(session):
    assert session.test_transport.value().decode() == "220 mail01.localdomain ESMTP Postfix\r\n"
    connection = _events(session, "connection_started")[0]
    assert _events(session, "smtp_connection") == []
    assert connection["source_ip"] == "192.0.2.10"
    assert connection["source_port"] == 54321


def test_ehlo_advertises_capabilities(session):
    reply = session.send(b"EHLO scanner.example")

    lines = reply.splitlines()
    assert lines[0] == "250-mail01.localdomain"
    assert "250-AUTH PLAIN LOGIN" in lines
    assert lines[-1].startswith("250 ")


def test_helo_is_accepted(session):
    assert session.send(b"HELO scanner.example") == "250 mail01.localdomain\r\n"


def test_full_message_is_accepted_and_recorded(session):
    reply = session.send(
        b"EHLO evil.example",
        b"MAIL FROM:<attacker@example.org> SIZE=120",
        b"RCPT TO:<victim@example.net>",
        b"RCPT TO:<second@example.net>",
        b"DATA",
        b"Subject: hi",
        b"",
        b"..leading dot",
        b"\xff body",
        b".",
        b"QUIT",
    )

    codes = [line[:3] for line in reply.splitlines() if line[3:4] == " "]
    assert codes == ["250", "250", "250", "250", "354", "250", "221"]
    message = _events(session, "smtp_message_received")[0]
    assert message["severity"] == "medium"
    assert message["data"]["sender"] == "attacker@example.org"
    assert message["data"]["recipients"] == ["victim@example.net", "second@example.net"]
    assert message["data"]["helo"] == "evil.example"
    assert message["data"]["data"].splitlines()[:3] == ["Subject: hi", "", ".leading dot"]
    assert message["data"]["truncated"] is False
    json.dumps(session.events)


def test_data_without_helo_is_accepted(session):
    reply = session.send(b"MAIL FROM:<a@b.c>", b"RCPT TO:<v@x.y>", b"DATA", b"body", b".")

    assert "354" in reply
    assert reply.splitlines()[-1].startswith("250 2.0.0 Ok: queued as ")
    assert len(_events(session, "smtp_message_received")) == 1


def test_stored_message_content_is_capped_but_delivery_succeeds(session):
    session.honeypot.max_message_bytes = 1024
    body = [b"x" * 100 for _ in range(50)]

    reply = session.send(b"MAIL FROM:<a@b.c>", b"RCPT TO:<v@x.y>", b"DATA", *body, b".")

    assert reply.splitlines()[-1].startswith("250 ")
    message = _events(session, "smtp_message_received")[0]["data"]
    assert message["truncated"] is True
    assert len(message["data"]) <= 1024
    assert message["size"] == 50 * 101


def test_auth_plain_with_initial_response_records_credentials(session):
    reply = session.send(b"EHLO x", b"AUTH PLAIN " + _b64("\x00admin\x00hunter2"))

    assert reply.splitlines()[-1].startswith("235 ")
    attempt = _events(session, "smtp_auth_attempt")[0]
    assert attempt["severity"] == "medium"
    assert attempt["data"]["username"] == "admin"
    assert attempt["data"]["password"] == "hunter2"
    assert attempt["data"]["mechanism"] == "PLAIN"
    assert attempt["data"]["success"] is True


def test_auth_plain_with_continuation(session):
    assert session.send(b"AUTH PLAIN") == "334 \r\n"
    assert session.send(_b64("\x00bob\x00pw")).startswith("235 ")
    assert _events(session, "smtp_auth_attempt")[0]["data"]["username"] == "bob"


def test_auth_login_prompts_for_username_and_password(session):
    assert session.send(b"AUTH LOGIN") == "334 VXNlcm5hbWU6\r\n"
    assert session.send(_b64("root")) == "334 UGFzc3dvcmQ6\r\n"
    assert session.send(_b64("toor")).startswith("235 ")

    attempt = _events(session, "smtp_auth_attempt")[0]["data"]
    assert (attempt["username"], attempt["password"], attempt["mechanism"]) == ("root", "toor", "LOGIN")


def test_auth_can_be_configured_to_reject(session):
    session.honeypot.accept_auth = False

    reply = session.send(b"AUTH LOGIN " + _b64("root"), _b64("toor"))

    assert reply.splitlines()[-1].startswith("535 ")
    assert _events(session, "smtp_auth_attempt")[0]["data"]["success"] is False


def test_malformed_auth_payload_is_recorded_without_failing(session):
    reply = session.send(b"AUTH PLAIN not-base64!!")

    assert reply.startswith("235 ")
    assert _events(session, "smtp_auth_attempt")[0]["data"]["username"] == "not-base64!!"


def test_auth_abort_and_unsupported_mechanism(session):
    assert session.send(b"AUTH LOGIN", b"*").splitlines()[-1].startswith("501 ")
    assert session.send(b"AUTH CRAM-MD5").startswith("504 ")
    assert _events(session, "smtp_auth_attempt") == []


def test_sequence_and_syntax_errors(session):
    assert session.send(b"RCPT TO:<v@x.y>").startswith("503 ")
    assert session.send(b"DATA").startswith("503 ")
    assert session.send(b"MAIL <a@b.c>").startswith("501 ")
    assert session.send(b"BOGUS").startswith("502 ")
    assert session.send(b"").startswith("500 ")
    assert session.send(b"STARTTLS").startswith("454 ")
    assert session.send(b"NOOP", b"RSET", b"VRFY root", b"HELP").count("\r\n") == 4


def test_repeated_errors_close_the_connection(session):
    reply = session.send(*[b"BOGUS"] * (MAX_PROTOCOL_ERRORS + 1))

    assert reply.splitlines()[-1].startswith("421 ")
    assert session.test_transport.disconnecting


def test_overlong_line_closes_the_connection(session):
    reply = session.send(b"MAIL FROM:<" + b"a" * 5000 + b">")

    assert reply.startswith("500 ")
    assert session.test_transport.disconnecting


def test_bare_linefeed_clients_are_supported(session):
    session.test_transport.clear()
    session.dataReceived(b"HELO x\nMAIL FROM:<a@b.c>\nRCPT TO:<v@x.y>\n")

    assert [line[:3] for line in session.test_transport.value().decode().splitlines()] == ["250", "250", "250"]


def test_connection_lost_reports_envelope_as_plain_strings(session):
    session.send(b"MAIL FROM:<a@b.c>", b"RCPT TO:<v@x.y>")
    session.connectionLost(None)
    session.test_transport.connected = False

    closed = _events(session, "connection_closed")
    assert len(closed) == 1
    assert closed[0]["data"]["sender"] == "a@b.c"
    assert closed[0]["data"]["recipients"] == ["v@x.y"]
    assert closed[0]["data"]["status"] == "closed"
    assert _events(session, "smtp_connection_lost") == []
    assert session.honeypot.connections == []


def test_idle_timeout_closes_the_connection(session):
    session.timeoutConnection()

    assert session.test_transport.value().decode().splitlines()[-1].startswith("421 ")
    assert session.test_transport.disconnecting


def test_message_cap_configuration_is_bounded():
    def cap(value):
        return SMTPHoneypot({"id": "x", "type": "smtp", "port": 1, "max_message_bytes": value}).max_message_bytes

    assert cap(None) == 64 * 1024
    assert cap("big") == 64 * 1024
    assert cap(True) == 64 * 1024
    assert cap(1) == 1024
    assert cap(10**9) == 1024 * 1024


def test_identity_is_configurable():
    honeypot = SMTPHoneypot(
        {"id": "x", "type": "smtp", "port": 1, "hostname": "mx.corp.example", "software": "Exim 4.96"}
    )
    protocol = SMTPSession(honeypot)
    transport = StringTransport(peerAddress=MagicMock(host="192.0.2.1", port=1))
    protocol.makeConnection(transport)
    protocol.setTimeout(None)

    assert transport.value() == b"220 mx.corp.example ESMTP Exim 4.96\r\n"


def test_real_session_over_a_socket():
    events = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    honeypot = SMTPHoneypot({"id": "smtp-live", "type": "smtp", "port": port}, event_callback=events.append)
    honeypot.start()
    try:
        deadline = time.monotonic() + 5
        while True:
            try:
                client = socket.create_connection(("127.0.0.1", port), timeout=3)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        with client:
            client.settimeout(3)
            reader = client.makefile("rb")
            assert reader.readline().startswith(b"220 ")
            client.sendall(
                b"EHLO evil.com\r\nAUTH LOGIN\r\n" + _b64("admin") + b"\r\n" + _b64("password") + b"\r\n"
                b"MAIL FROM:<a@b.c>\r\nRCPT TO:<v@x.y>\r\nDATA\r\nSubject: hi\r\n\r\nbody\r\n.\r\nQUIT\r\n"
            )
            replies = []
            while True:
                line = reader.readline()
                if not line:
                    break
                replies.append(line.decode())
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not any(e["event_type"] == "connection_closed" for e in events):
            time.sleep(0.02)
    finally:
        honeypot.stop()

    assert not any(reply.startswith(("5", "4")) for reply in replies), replies
    assert replies[-1].startswith("221 ")
    types = [event["event_type"] for event in events]
    assert "smtp_auth_attempt" in types
    assert "smtp_message_received" in types


def test_smtp_stop_closes_the_listener():
    honeypot = SMTPHoneypot({"id": "smtp-test", "type": "smtp", "port": 19025})
    listener = MagicMock()
    honeypot._listening_port = listener

    with patch("honeypots.smtp_honeypot.app.reactor.callFromThread", side_effect=lambda callback: callback()):
        honeypot.stop()

    listener.stopListening.assert_called_once_with()
    assert honeypot._listening_port is None
    assert honeypot.status == "stopped"
