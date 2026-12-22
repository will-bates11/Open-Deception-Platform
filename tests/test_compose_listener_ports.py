"""Host port mappings of the built-in listeners in the Compose file."""

from pathlib import Path

import pytest
import yaml

from core.orchestrator import Orchestrator

ROOT = Path(__file__).resolve().parents[1]


def _api_ports():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    return compose["services"]["api"]["ports"]


@pytest.mark.parametrize(
    ("asset_type", "variable"),
    [
        ("ftp", "HONEYPOT_FTP_HOST_PORT"),
        ("ssh", "HONEYPOT_SSH_HOST_PORT"),
        ("telnet", "HONEYPOT_TELNET_HOST_PORT"),
        ("smtp", "HONEYPOT_SMTP_HOST_PORT"),
        ("mysql", "HONEYPOT_MYSQL_HOST_PORT"),
        ("http", "HONEYPOT_HTTP_HOST_PORT"),
    ],
)
def test_each_tcp_listener_has_a_configurable_host_port_that_defaults_to_its_own(asset_type, variable):
    port = Orchestrator.DEFAULT_PORTS[asset_type]

    assert f"${{{variable}:-{port}}}:{port}/tcp" in _api_ports()


def test_every_host_port_variable_is_in_both_environment_templates():
    variables = {
        mapping.split(":-", 1)[0].removeprefix("${")
        for mapping in _api_ports()
        if mapping.startswith("${HONEYPOT_") and "_HOST_PORT" in mapping
    }

    assert len(variables) == 7
    for template in (".env.example", ".env.template"):
        text = (ROOT / template).read_text(encoding="utf-8")
        for variable in variables:
            assert f"\n{variable}=" in text, f"{variable} is missing from {template}"
