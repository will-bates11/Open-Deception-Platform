"""Tests for the standalone honeypot container runner."""

from unittest.mock import MagicMock, patch

import pytest

from honeypots import standalone


def test_runtime_config_uses_protocol_default(monkeypatch):
    monkeypatch.setenv("HONEYPOT_TYPE", "http")
    monkeypatch.delenv("HONEYPOT_PORT", raising=False)
    assert standalone.runtime_config() == ("http", 8080, "tcp")


def test_runtime_config_rejects_unknown_protocol(monkeypatch):
    monkeypatch.setenv("HONEYPOT_TYPE", "unknown")
    with pytest.raises(ValueError, match="HONEYPOT_TYPE"):
        standalone.runtime_config()


def test_build_honeypot_loads_only_selected_module(monkeypatch):
    monkeypatch.setenv("HONEYPOT_TYPE", "ftp")
    honeypot_class = MagicMock()
    module = MagicMock(FTPHoneypot=honeypot_class)
    with patch.object(standalone.importlib, "import_module", return_value=module) as importer:
        standalone.build_honeypot()
    importer.assert_called_once_with("honeypots.ftp_honeypot.app")
    honeypot_class.assert_called_once_with({"id": "standalone-ftp", "type": "ftp", "host": "0.0.0.0", "port": 2121})


def test_tcp_health_check_connects_to_local_listener(monkeypatch):
    monkeypatch.setenv("HONEYPOT_TYPE", "ssh")
    connection = MagicMock()
    connection.__enter__.return_value = connection
    with patch.object(standalone.socket, "create_connection", return_value=connection) as connect:
        standalone.check_health()
    connect.assert_called_once_with(("127.0.0.1", 2222), timeout=3)
