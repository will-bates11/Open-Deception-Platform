"""CPU admission smoothing, effective listener reporting, and plugin packaging."""

import socket
from pathlib import Path

import pytest

from core.capacity import CapacityEvaluator, CapacityLimits
from core.orchestrator import Orchestrator
from core.plugin_manager import PluginManager

ROOT = Path(__file__).resolve().parents[1]


def _limits(**overrides):
    values = {
        "global_assets": 100,
        "role_assets": {"admin": 100, "viewer": 0},
        "per_user_assets": None,
        "max_cpu_percent": 90.0,
        "min_memory_available_bytes": 0,
        "min_disk_free_bytes": 0,
        "min_file_descriptors": 0,
        "max_unhealthy_assets": 0,
    }
    values.update(overrides)
    return CapacityLimits(**values)


class FakeHost:
    """Scripted CPU sampler and clock."""

    def __init__(self, samples):
        self.samples = list(samples)
        self.now = 0.0
        self.calls = 0

    def sample(self):
        self.calls += 1
        return self.samples.pop(0) if self.samples else 0.0

    def clock(self):
        return self.now


def _evaluator(host):
    return CapacityEvaluator(limits=_limits(), cpu_sampler=host.sample, clock=host.clock)


def _cpu_reasons(evaluator):
    status = evaluator.status({}, {"username": "admin", "role": "admin"})
    return status["resources"]["cpu_percent"], [reason["code"] for reason in status["reasons"]]


def test_momentary_cpu_spike_does_not_block_deployment():
    host = FakeHost([0.0, 100.0, 100.0, 100.0])
    evaluator = _evaluator(host)

    # Requests arriving in a burst reuse the averaged value and take no new sample.
    for _ in range(5):
        host.now += 0.01
        assert _cpu_reasons(evaluator) == (0.0, [])
    assert host.calls == 1


def test_sustained_cpu_saturation_blocks_deployment():
    host = FakeHost([0.0, 97.5])
    evaluator = _evaluator(host)

    host.now += CapacityEvaluator.CPU_WINDOW_SECONDS
    cpu, reasons = _cpu_reasons(evaluator)

    assert cpu == 97.5
    assert reasons == ["cpu_pressure"]


def test_cpu_gate_clears_after_load_drops():
    host = FakeHost([0.0, 99.0, 20.0])
    evaluator = _evaluator(host)

    host.now += CapacityEvaluator.CPU_WINDOW_SECONDS
    assert _cpu_reasons(evaluator)[1] == ["cpu_pressure"]
    host.now += CapacityEvaluator.CPU_WINDOW_SECONDS
    assert _cpu_reasons(evaluator) == (20.0, [])


def test_capacity_reports_the_averaging_window():
    evaluator = _evaluator(FakeHost([0.0]))

    resources = evaluator.status({}, None)["resources"]

    assert resources["cpu_window_seconds"] == CapacityEvaluator.CPU_WINDOW_SECONDS


@pytest.fixture
def make_orchestrator(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'assets.db'}")
    for name in ("HONEYPOT_TCP_PORT_RANGE", "HONEYPOT_UDP_PORT_RANGE", "HONEYPOT_BIND_HOST"):
        monkeypatch.delenv(name, raising=False)
    instances = []

    def factory():
        instances.append(Orchestrator())
        return instances[-1]

    yield factory
    for instance in instances:
        instance.shutdown()


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def test_default_deployment_reports_its_effective_listener(make_orchestrator, monkeypatch):
    port = _free_port()
    monkeypatch.setitem(Orchestrator.DEFAULT_PORTS, "http", port)
    monkeypatch.setenv("HONEYPOT_BIND_HOST", "127.0.0.1")
    orchestrator = make_orchestrator()

    asset = orchestrator.deploy_asset("http")

    assert asset["config"] == {"port": port, "host": "127.0.0.1"}
    assert orchestrator.get_asset_status(asset["id"])["config"]["port"] == port


def test_explicit_configuration_is_preserved_with_effective_host(make_orchestrator):
    port = _free_port()
    orchestrator = make_orchestrator()

    asset = orchestrator.deploy_asset("http", {"port": port, "host": "127.0.0.1", "response_type": "nginx"})

    assert asset["config"] == {"port": port, "host": "127.0.0.1", "response_type": "nginx"}


def test_assets_stored_without_a_listener_are_backfilled_on_restore(make_orchestrator, monkeypatch):
    port = _free_port()
    monkeypatch.setitem(Orchestrator.DEFAULT_PORTS, "http", port)
    monkeypatch.setenv("HONEYPOT_BIND_HOST", "127.0.0.1")
    first = make_orchestrator()
    first.asset_manager.add_asset({"id": "legacy-asset", "type": "http", "status": "running", "config": {}})
    first.shutdown()

    second = make_orchestrator()
    assert second.restore_assets() == {"legacy-asset": "running"}

    assert second.get_asset_status("legacy-asset")["config"] == {"port": port, "host": "127.0.0.1"}
    third = make_orchestrator()
    assert third.asset_manager.get_asset("legacy-asset")["config"]["port"] == port


def test_default_plugin_directory_is_absolute_and_loads_the_bundled_plugin(monkeypatch, tmp_path):
    monkeypatch.delenv("PLUGIN_DIR", raising=False)
    monkeypatch.chdir(tmp_path)

    manager = PluginManager()

    assert manager.plugin_dir == ROOT / "plugins"
    assert "siem_connector" in manager.plugins


def test_plugin_directory_can_be_configured(monkeypatch, tmp_path):
    monkeypatch.setenv("PLUGIN_DIR", str(tmp_path))

    assert PluginManager().plugin_dir == tmp_path
    assert PluginManager(plugin_dir="explicit").plugin_dir == Path("explicit")


def test_configured_siem_without_loaded_plugin_is_reported(monkeypatch, tmp_path, caplog):
    monkeypatch.setenv("PLUGIN_DIR", str(tmp_path))
    monkeypatch.setenv("SIEM_WEBHOOK_URL", "https://siem.example.com/events")

    with caplog.at_level("WARNING"):
        manager = PluginManager()

    assert len(manager.configuration_warnings()) == 1
    assert "SIEM_WEBHOOK_URL is set but the SIEM plugin is not loaded" in caplog.text


def test_no_warning_when_siem_plugin_is_loaded_or_not_configured(monkeypatch, tmp_path):
    monkeypatch.delenv("PLUGIN_DIR", raising=False)
    monkeypatch.setenv("SIEM_WEBHOOK_URL", "https://siem.example.com/events")
    assert PluginManager().configuration_warnings() == []

    monkeypatch.setenv("PLUGIN_DIR", str(tmp_path))
    monkeypatch.delenv("SIEM_WEBHOOK_URL")
    assert PluginManager().configuration_warnings() == []


def test_api_image_contains_the_bundled_plugins():
    dockerfile = (ROOT / "api" / "Dockerfile").read_text(encoding="utf-8")
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()

    assert "COPY plugins/ ./plugins/" in dockerfile
    assert not any(line.strip().rstrip("/") == "plugins" for line in ignored)
