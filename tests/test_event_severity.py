"""Every event type a honeypot emits must have an explicit, consistent severity."""

import ast
from pathlib import Path

import pytest

from core.event_schema import SEVERITIES
from honeypots.base import SEVERITY_MAP

HONEYPOT_SOURCES = Path(__file__).resolve().parents[1] / "honeypots"


def _emitted_event_types():
    """Collect the literal event types passed to log_event across the honeypot sources."""
    emitted = {}
    for path in sorted(HONEYPOT_SOURCES.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "log_event" and node.args:
                argument = node.args[0]
                assert isinstance(argument, ast.Constant) and isinstance(argument.value, str), (
                    f"{path}:{node.lineno} passes a computed event type; use a literal so it can be cataloged"
                )
                emitted.setdefault(argument.value, f"{path.name}:{node.lineno}")
    return emitted


def test_every_emitted_event_type_is_cataloged():
    missing = {name: where for name, where in _emitted_event_types().items() if name not in SEVERITY_MAP}

    assert not missing, f"event types without an explicit severity: {missing}"


def test_catalog_has_no_stale_entries():
    # brute_force_detected is published by the event bus rather than a honeypot.
    stale = set(SEVERITY_MAP) - set(_emitted_event_types()) - {"brute_force_detected"}

    assert not stale, f"cataloged event types that nothing emits: {sorted(stale)}"


def test_catalog_uses_only_schema_severities():
    assert set(SEVERITY_MAP.values()) <= SEVERITIES


@pytest.mark.parametrize(
    "equivalent",
    [
        ["ftp_auth_attempt", "mysql_login_attempt", "smtp_auth_attempt", "ssh_auth_attempt", "telnet_login_attempt"],
        ["mysql_auth_success", "telnet_auth_success"],
        ["ftp_file_upload", "ftp_file_download"],
        ["telnet_command", "mysql_query"],
        ["mysql_connection", "smtp_connection", "telnet_connection", "connection_started"],
        ["attack_detected", "mysql_attack_detected", "scanner_detected", "telnet_suspicious_command"],
    ],
)
def test_equivalent_actions_share_a_severity(equivalent):
    assert len({SEVERITY_MAP[name] for name in equivalent}) == 1, equivalent


def test_severity_ordering_reflects_risk():
    assert SEVERITY_MAP["connection_started"] == "low"
    assert SEVERITY_MAP["ssh_auth_attempt"] == "medium"
    assert SEVERITY_MAP["ftp_file_upload"] == "medium"
    assert SEVERITY_MAP["telnet_suspicious_command"] == "high"
