from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from honeypots.smtp_honeypot.app import CustomSMTP, SMTPHoneypot


def test_smtp_connection_sends_bytes_and_serializable_timestamp():
    honeypot = MagicMock()
    honeypot._get_current_timestamp.return_value = datetime(2026, 7, 15, tzinfo=timezone.utc)
    protocol = CustomSMTP(honeypot)
    protocol.transport = MagicMock()
    protocol.transport.getPeer.return_value = MagicMock(host="192.0.2.10", port=54321)
    protocol.sendCode = MagicMock()

    protocol.connectionMade()

    protocol.sendCode.assert_called_once_with(220, b"SMTP server ready")
    assert protocol.client_info["timestamp"] == "2026-07-15T00:00:00+00:00"
    honeypot.handle_connection.assert_called_once_with(protocol.client_info)


def test_smtp_stop_closes_the_listener():
    honeypot = SMTPHoneypot({"id": "smtp-test", "type": "smtp", "port": 19025})
    listener = MagicMock()
    honeypot._listening_port = listener

    with patch("honeypots.smtp_honeypot.app.reactor.callFromThread", side_effect=lambda callback: callback()):
        honeypot.stop()

    listener.stopListening.assert_called_once_with()
    assert honeypot._listening_port is None
    assert honeypot.status == "stopped"
