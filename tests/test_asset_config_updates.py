import socket
import time
from unittest.mock import MagicMock, patch

import pytest

from core.asset_manager import AssetManager, AssetManagerError
from core.orchestrator import DeploymentError, Orchestrator, OrchestratorError


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _http_response(port: int) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=2) as connection:
        connection.sendall(b"GET / HTTP/1.1\r\nHost: update.test\r\nConnection: close\r\n\r\n")
        return connection.recv(4096)


def _wait_for_http(port: int, available: bool) -> None:
    deadline = time.monotonic() + 3
    last_available = False
    while time.monotonic() < deadline:
        try:
            _http_response(port)
            last_available = True
        except OSError:
            last_available = False
        if last_available == available:
            return
        time.sleep(0.05)
    raise AssertionError(f"port {port} availability was {last_available}, expected {available}")


@pytest.fixture
def orchestrator(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'assets.db'}")
    monkeypatch.delenv("HONEYPOT_TCP_PORT_RANGE", raising=False)
    monkeypatch.delenv("HONEYPOT_UDP_PORT_RANGE", raising=False)
    instance = Orchestrator()
    try:
        yield instance
    finally:
        instance.shutdown()


def test_update_restarts_listener_and_returns_effective_config(orchestrator):
    old_port = _free_port()
    new_port = _free_port()
    deployed = orchestrator.deploy_asset(
        "http",
        {"host": "127.0.0.1", "port": old_port, "response_type": "apache"},
    )
    assert b"Apache2 Ubuntu Default Page" in _http_response(old_port)

    updated = orchestrator.update_asset_config(
        deployed["id"],
        {"port": new_port, "response_type": "nginx"},
    )

    assert updated["status"] == "running"
    assert updated["config"] == {
        "host": "127.0.0.1",
        "port": new_port,
        "response_type": "nginx",
    }
    assert orchestrator.honeypot_factory.get_honeypot(deployed["id"]).port == new_port
    _wait_for_http(old_port, False)
    assert b"Welcome to nginx!" in _http_response(new_port)


def test_non_socket_config_update_restarts_on_same_port(orchestrator):
    port = _free_port()
    deployed = orchestrator.deploy_asset(
        "http",
        {"host": "127.0.0.1", "port": port, "response_type": "apache"},
    )
    original_runtime = orchestrator.honeypot_factory.get_honeypot(deployed["id"])

    updated = orchestrator.update_asset_config(deployed["id"], {"response_type": "nginx"})

    replacement = orchestrator.honeypot_factory.get_honeypot(deployed["id"])
    assert replacement is not original_runtime
    assert updated["config"]["port"] == port
    assert updated["config"]["response_type"] == "nginx"
    assert b"Welcome to nginx!" in _http_response(port)


@pytest.mark.parametrize("invalid_config", [{"port": 0}, {"type": "ssh"}, {"port": "8080"}])
def test_invalid_update_keeps_existing_runtime_and_record(orchestrator, invalid_config):
    old_port = _free_port()
    deployed = orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": old_port})
    asset_id = deployed["id"]
    original_runtime = orchestrator.honeypot_factory.get_honeypot(asset_id)
    original_record = orchestrator.asset_manager.get_asset(asset_id).copy()

    with pytest.raises(DeploymentError):
        orchestrator.update_asset_config(asset_id, invalid_config)

    assert orchestrator.honeypot_factory.get_honeypot(asset_id) is original_runtime
    assert orchestrator.asset_manager.get_asset(asset_id) == original_record
    assert b"HTTP/1.1" in _http_response(old_port)


def test_update_rechecks_port_conflicts(orchestrator):
    first_port = _free_port()
    second_port = _free_port()
    first = orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": first_port})
    second = orchestrator.deploy_asset("ftp", {"host": "127.0.0.1", "port": second_port})

    with pytest.raises(DeploymentError, match=f"TCP port {second_port}"):
        orchestrator.update_asset_config(first["id"], {"port": second_port})

    assert b"HTTP/1.1" in _http_response(first_port)
    assert orchestrator.asset_manager.get_asset(first["id"])["config"]["port"] == first_port
    assert orchestrator.asset_manager.get_asset(second["id"])["config"]["port"] == second_port


def test_failed_replacement_start_restores_existing_runtime(orchestrator):
    old_port = _free_port()
    new_port = _free_port()
    deployed = orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": old_port})
    asset_id = deployed["id"]
    original_runtime = orchestrator.honeypot_factory.get_honeypot(asset_id)
    replacement = MagicMock(status="stopped")
    replacement.start.side_effect = RuntimeError("replacement failed")

    with (
        patch.object(orchestrator.honeypot_factory, "build_honeypot", return_value=replacement),
        pytest.raises(DeploymentError, match="replacement failed"),
    ):
        orchestrator.update_asset_config(asset_id, {"port": new_port})

    replacement.stop.assert_called_once_with()
    assert orchestrator.honeypot_factory.get_honeypot(asset_id) is original_runtime
    assert orchestrator.asset_manager.get_asset(asset_id)["config"]["port"] == old_port
    _wait_for_http(old_port, True)
    _wait_for_http(new_port, False)


def test_persistence_failure_restores_existing_runtime(orchestrator):
    old_port = _free_port()
    new_port = _free_port()
    deployed = orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": old_port})
    asset_id = deployed["id"]
    original_runtime = orchestrator.honeypot_factory.get_honeypot(asset_id)

    with (
        patch.object(orchestrator.asset_manager, "update_asset", side_effect=RuntimeError("storage failed")),
        pytest.raises(OrchestratorError, match="previous runtime restored"),
    ):
        orchestrator.update_asset_config(asset_id, {"port": new_port})

    assert orchestrator.honeypot_factory.get_honeypot(asset_id) is original_runtime
    assert orchestrator.asset_manager.get_asset(asset_id)["config"]["port"] == old_port
    _wait_for_http(old_port, True)
    _wait_for_http(new_port, False)


def test_lifecycle_stop_start_and_restart_keep_runtime_and_record_aligned(orchestrator):
    port = _free_port()
    deployed = orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": port})
    asset_id = deployed["id"]

    stopped = orchestrator.control_asset(asset_id, "stop")
    assert stopped["status"] == "stopped"
    assert stopped["last_action"] == "stop"
    _wait_for_http(port, False)

    started = orchestrator.control_asset(asset_id, "start")
    assert started["status"] == "running"
    assert started["last_action"] == "start"
    assert b"HTTP/1.1" in _http_response(port)

    restarted = orchestrator.control_asset(asset_id, "restart")
    assert restarted["status"] == "running"
    assert restarted["last_action"] == "restart"
    assert b"HTTP/1.1" in _http_response(port)


def test_lifecycle_rejects_unknown_actions(orchestrator):
    port = _free_port()
    deployed = orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": port})

    with pytest.raises(DeploymentError, match="Unsupported asset action"):
        orchestrator.control_asset(deployed["id"], "pause")


def test_lifecycle_persistence_failure_restores_runtime_state(orchestrator):
    port = _free_port()
    deployed = orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": port})

    with (
        patch.object(orchestrator.asset_manager, "update_asset", side_effect=RuntimeError("storage failed")),
        pytest.raises(OrchestratorError, match="previous runtime state restored"),
    ):
        orchestrator.control_asset(deployed["id"], "stop")

    assert orchestrator.honeypot_factory.get_honeypot(deployed["id"]).status == "running"
    assert orchestrator.asset_manager.get_asset(deployed["id"])["status"] == "running"
    assert b"HTTP/1.1" in _http_response(port)


def test_json_asset_updates_are_written_before_success(tmp_path):
    storage_path = tmp_path / "assets.json"
    manager = AssetManager(storage_path=str(storage_path))
    manager.add_asset({"id": "asset-1", "type": "http", "status": "running", "config": {"port": 18080}})

    manager.update_asset(
        "asset-1",
        {"id": "asset-1", "type": "http", "status": "running", "config": {"port": 18081}},
    )

    reloaded = AssetManager(storage_path=str(storage_path))
    assert reloaded.get_asset("asset-1")["config"]["port"] == 18081


def test_failed_json_update_preserves_memory_and_last_valid_file(tmp_path):
    storage_path = tmp_path / "assets.json"
    manager = AssetManager(storage_path=str(storage_path))
    original = {"id": "asset-1", "type": "http", "status": "running", "config": {"port": 18080}}
    manager.add_asset(original)

    with (
        patch("core.asset_manager.json.dump", side_effect=OSError("disk full")),
        pytest.raises(AssetManagerError, match="disk full"),
    ):
        manager.update_asset(
            "asset-1",
            {"id": "asset-1", "type": "http", "status": "running", "config": {"port": 18081}},
        )

    assert manager.get_asset("asset-1") == original
    assert not storage_path.with_suffix(".json.tmp").exists()
    reloaded = AssetManager(storage_path=str(storage_path))
    assert reloaded.get_asset("asset-1") == original
