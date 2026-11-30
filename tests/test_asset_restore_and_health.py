"""Asset runtimes must survive a process restart and report truthful health."""

import socket
import time

import pytest

from core.capacity import CapacityEvaluator
from core.orchestrator import Orchestrator


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _accepts_connections(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def _wait_for(port: int, available: bool) -> None:
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if _accepts_connections(port) == available:
            return
        time.sleep(0.05)
    raise AssertionError(f"port {port} did not become {'open' if available else 'closed'}")


@pytest.fixture
def make_orchestrator(tmp_path, monkeypatch):
    """Create orchestrators that share one asset database, as successive processes would."""
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'assets.db'}")
    monkeypatch.delenv("HONEYPOT_TCP_PORT_RANGE", raising=False)
    monkeypatch.delenv("HONEYPOT_UDP_PORT_RANGE", raising=False)
    monkeypatch.delenv("HONEYPOT_BIND_HOST", raising=False)
    instances = []

    def factory():
        instance = Orchestrator()
        instances.append(instance)
        return instance

    yield factory
    for instance in instances:
        instance.shutdown()


def test_running_asset_serves_traffic_again_after_restart(make_orchestrator):
    port = _free_port()
    first = make_orchestrator()
    asset = first.deploy_asset("http", {"host": "127.0.0.1", "port": port})
    _wait_for(port, True)
    first.shutdown()
    _wait_for(port, False)

    second = make_orchestrator()
    assert second.asset_manager.get_asset(asset["id"])["status"] == "running"
    assert second.honeypot_factory.get_honeypot(asset["id"]) is None

    assert second.restore_assets() == {asset["id"]: "running"}

    _wait_for(port, True)
    restored = second.get_asset_status(asset["id"])
    assert restored["status"] == "running"
    assert "status_reason" not in restored
    assert restored["created_at"].endswith("+00:00")
    assert second.restore_assets() == {}


def test_stopped_asset_stays_stopped_after_restart_and_can_be_started(make_orchestrator):
    port = _free_port()
    first = make_orchestrator()
    asset = first.deploy_asset("http", {"host": "127.0.0.1", "port": port})
    first.control_asset(asset["id"], "stop")
    first.shutdown()

    second = make_orchestrator()
    assert second.restore_assets() == {asset["id"]: "stopped"}
    assert not _accepts_connections(port)
    assert second.get_asset_status(asset["id"])["status"] == "stopped"

    started = second.control_asset(asset["id"], "start")

    assert started["status"] == "running"
    _wait_for(port, True)


def test_asset_that_cannot_be_restored_is_reported_as_error(make_orchestrator):
    port = _free_port()
    first = make_orchestrator()
    asset = first.deploy_asset("http", {"host": "127.0.0.1", "port": port})
    first.shutdown()
    _wait_for(port, False)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as squatter:
        squatter.bind(("127.0.0.1", port))
        squatter.listen(1)
        second = make_orchestrator()
        assert second.restore_assets() == {asset["id"]: "error"}

    failed = second.get_asset_status(asset["id"])
    assert failed["status"] == "error"
    assert "Restore failed" in failed["status_reason"]

    recovered = second.control_asset(asset["id"], "start")
    assert recovered["status"] == "running"
    assert "status_reason" not in recovered
    _wait_for(port, True)


def test_lifecycle_and_config_actions_rebuild_missing_runtime(make_orchestrator):
    port, new_port = _free_port(), _free_port()
    first = make_orchestrator()
    asset = first.deploy_asset("http", {"host": "127.0.0.1", "port": port})
    first.shutdown()
    _wait_for(port, False)

    second = make_orchestrator()
    restarted = second.control_asset(asset["id"], "restart")
    assert restarted["status"] == "running"
    _wait_for(port, True)

    second.honeypot_factory.remove_honeypot(asset["id"])
    _wait_for(port, False)
    updated = second.update_asset_config(asset["id"], {"port": new_port})
    assert updated["status"] == "running"
    _wait_for(new_port, True)


def test_stopped_asset_is_not_reported_unhealthy(make_orchestrator):
    orchestrator = make_orchestrator()
    http = orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": _free_port()})
    telnet = orchestrator.deploy_asset("telnet", {"host": "127.0.0.1", "port": _free_port()})
    orchestrator.control_asset(http["id"], "stop")
    orchestrator.control_asset(telnet["id"], "stop")

    assert orchestrator.check_asset_health() == {}

    assert orchestrator.get_asset_status(http["id"])["status"] == "stopped"
    assert orchestrator.get_asset_status(telnet["id"])["status"] == "stopped"


def test_stopped_asset_does_not_block_deployments(make_orchestrator):
    orchestrator = make_orchestrator()
    asset = orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": _free_port()})
    orchestrator.control_asset(asset["id"], "stop")
    orchestrator.check_asset_health()

    status = CapacityEvaluator().status(orchestrator.asset_manager.assets, {"username": "admin", "role": "admin"})

    assert status["usage"]["unhealthy_assets"] == 0
    assert not any(reason["code"] == "deployment_health" for reason in status["reasons"])


def test_failed_runtime_is_reported_unhealthy_and_recovers(make_orchestrator):
    port = _free_port()
    orchestrator = make_orchestrator()
    asset = orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": port})
    runtime = orchestrator.honeypot_factory.get_honeypot(asset["id"])

    # Simulate a listener that died without a lifecycle action.
    runtime.stop()
    assert orchestrator.check_asset_health() == {asset["id"]: "unhealthy"}
    unhealthy = orchestrator.get_asset_status(asset["id"])
    assert unhealthy["status"] == "unhealthy"
    assert unhealthy["status_reason"]

    runtime.start()
    assert orchestrator.check_asset_health() == {asset["id"]: "running"}
    assert "status_reason" not in orchestrator.get_asset_status(asset["id"])


def test_running_asset_without_runtime_is_reported_as_error(make_orchestrator):
    orchestrator = make_orchestrator()
    asset = orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": _free_port()})
    orchestrator.honeypot_factory.remove_honeypot(asset["id"])

    assert orchestrator.check_asset_health() == {asset["id"]: "error"}
    assert orchestrator.check_asset_health() == {}


def test_orchestrator_can_be_started_again_after_shutdown(make_orchestrator):
    orchestrator = make_orchestrator()
    orchestrator.event_bus.publish({"honeypot_type": "http", "event_type": "http_request"})
    orchestrator.shutdown()
    assert not orchestrator.event_bus.has_persistent_storage
    assert not orchestrator._health_check_thread.is_alive()

    orchestrator.start()
    orchestrator.start()

    assert orchestrator.event_bus.has_persistent_storage
    assert orchestrator._health_check_thread.is_alive()
    assert orchestrator.event_bus.count_events() == 1
