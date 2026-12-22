import logging
import threading
from unittest.mock import MagicMock

import pytest

from core.asset_manager import AssetManager
from core.capacity import CapacityConfigurationError, CapacityError, CapacityEvaluator, CapacityLimits
from core.orchestrator import Orchestrator


def _limits(**overrides):
    values = {
        "global_assets": 10,
        "role_assets": {"admin": 5, "viewer": 0},
        "per_user_assets": 2,
        "max_cpu_percent": 90.0,
        "min_memory_available_bytes": 100,
        "min_disk_free_bytes": 100,
        "min_file_descriptors": 10,
        "max_unhealthy_assets": 0,
    }
    values.update(overrides)
    return CapacityLimits(**values)


def _resources(**overrides):
    values = {
        "cpu_percent": 10.0,
        "memory_available_bytes": 1_000,
        "disk_free_bytes": 1_000,
        "file_descriptors_available": 1_000,
    }
    values.update(overrides)
    return values


def _evaluator(limits=None, resources=None):
    evaluator = CapacityEvaluator(limits or _limits())
    evaluator._resources = MagicMock(return_value=resources or _resources())
    return evaluator


def test_global_limit_is_enforced_at_exact_boundary():
    evaluator = _evaluator(_limits(global_assets=1))
    assets = {"one": {"owner": "other", "owner_role": "admin"}}

    with pytest.raises(CapacityError) as raised:
        evaluator.require_available(assets, {"username": "alice", "role": "admin"})

    assert raised.value.code == "global_limit"
    assert raised.value.status_code == 409
    assert raised.value.as_dict()["capacity"]["usage"]["global_assets"] == 1


def test_role_and_user_limits_are_enforced_independently():
    assets = {
        "one": {"owner": "alice", "owner_role": "admin"},
        "two": {"owner": "bob", "owner_role": "admin"},
    }

    role_status = _evaluator(_limits(role_assets={"admin": 2}, per_user_assets=None)).status(
        assets, {"username": "carol", "role": "admin"}
    )
    user_status = _evaluator(_limits(role_assets={"admin": 10}, per_user_assets=1)).status(
        assets, {"username": "alice", "role": "admin"}
    )

    assert role_status["reasons"][0]["code"] == "role_limit"
    assert user_status["reasons"][0]["code"] == "user_limit"


@pytest.mark.parametrize(
    ("resource_override", "expected_code"),
    [
        ({"cpu_percent": 90.0}, "cpu_pressure"),
        ({"memory_available_bytes": 99}, "memory_pressure"),
        ({"disk_free_bytes": 99}, "disk_pressure"),
        ({"file_descriptors_available": 9}, "file_descriptor_pressure"),
    ],
)
def test_resource_pressure_returns_structured_reason(resource_override, expected_code):
    evaluator = _evaluator(resources=_resources(**resource_override))

    with pytest.raises(CapacityError) as raised:
        evaluator.require_available({}, {"username": "alice", "role": "admin"})

    assert raised.value.code == expected_code
    assert raised.value.status_code == 503
    assert raised.value.as_dict()["capacity"]["available"] is False


def test_unhealthy_deployment_threshold_blocks_new_assets():
    evaluator = _evaluator()
    assets = {"one": {"status": "unhealthy", "owner": "bob", "owner_role": "admin"}}

    with pytest.raises(CapacityError) as raised:
        evaluator.require_available(assets, {"username": "alice", "role": "admin"})

    assert raised.value.code == "deployment_health"
    assert raised.value.status_code == 503


def test_optional_per_user_limit_can_be_disabled(monkeypatch):
    monkeypatch.setenv("MAX_ASSETS_PER_USER", "disabled")
    assert CapacityLimits.from_environment().per_user_assets is None


def test_invalid_capacity_configuration_fails_fast(monkeypatch):
    monkeypatch.setenv("MAX_ASSETS_GLOBAL", "zero")
    with pytest.raises(CapacityConfigurationError, match="MAX_ASSETS_GLOBAL"):
        CapacityLimits.from_environment()


def test_asset_owner_and_role_survive_database_reload(tmp_path):
    from api.database import User

    database_url = f"sqlite:///{tmp_path / 'capacity.db'}"
    manager = AssetManager(db_url=database_url)
    session = manager._SessionLocal()
    try:
        session.add(
            User(
                username="alice",
                password_hash="test-only",
                is_active=True,
                permissions={"role": "admin"},
            )
        )
        session.commit()
    finally:
        session.close()

    manager.add_asset(
        {
            "id": "asset-owned",
            "type": "http",
            "status": "running",
            "config": {"port": 18080},
            "owner": "alice",
            "owner_role": "admin",
        }
    )

    reloaded = AssetManager(db_url=database_url)
    assert reloaded.assets["asset-owned"]["owner"] == "alice"
    assert reloaded.assets["asset-owned"]["owner_role"] == "admin"


def test_concurrent_deployments_cannot_cross_global_limit(tmp_path, monkeypatch):
    evaluator = _evaluator(_limits(global_assets=1, role_assets={"admin": 10}, per_user_assets=None))
    orchestrator = Orchestrator.__new__(Orchestrator)
    orchestrator.logger = logging.getLogger("capacity-concurrency-test")
    orchestrator._asset_lock = threading.Lock()
    orchestrator.asset_manager = AssetManager(storage_path=str(tmp_path / "assets.json"))
    orchestrator.capacity_evaluator = evaluator
    orchestrator._published_port_ranges = {"tcp": None, "udp": None}
    orchestrator.event_bus = MagicMock()
    orchestrator.plugin_manager = MagicMock()
    orchestrator.honeypot_factory = MagicMock()
    orchestrator.honeypot_factory._honeypot_classes = {"http": object}
    honeypot = MagicMock()
    orchestrator.honeypot_factory.create_honeypot.side_effect = [honeypot, honeypot]
    monkeypatch.setattr(orchestrator, "_check_socket_available", lambda *args: None)

    barrier = threading.Barrier(3)
    results = []

    def deploy(port):
        barrier.wait()
        try:
            results.append(orchestrator.deploy_asset("http", {"host": "127.0.0.1", "port": port}))
        except Exception as error:
            results.append(error)

    threads = [threading.Thread(target=deploy, args=(19001,)), threading.Thread(target=deploy, args=(19002,))]
    for thread in threads:
        thread.start()
    barrier.wait()
    for thread in threads:
        thread.join()

    assert sum(isinstance(result, dict) for result in results) == 1
    errors = [result for result in results if isinstance(result, CapacityError)]
    assert len(errors) == 1
    assert errors[0].code == "global_limit"


def _status_orchestrator(tmp_path, published_ranges):
    orchestrator = Orchestrator.__new__(Orchestrator)
    orchestrator.asset_manager = AssetManager(storage_path=str(tmp_path / "assets.json"))
    orchestrator.capacity_evaluator = _evaluator(_limits())
    orchestrator._published_port_ranges = published_ranges
    return orchestrator


def test_capacity_status_lists_the_ports_a_bounded_deployment_publishes(tmp_path):
    orchestrator = _status_orchestrator(tmp_path, {"tcp": (10000, 10009), "udp": (10000, 10009)})

    published = orchestrator.get_capacity_status()["published_ports"]

    assert published["tcp"] == {"defaults": [2121, 2222, 2323, 2525, 3307, 8080], "range": [10000, 10009]}
    assert published["udp"] == {"defaults": [5353], "range": [10000, 10009]}
    for protocol, entry in published.items():
        for port in (*entry["defaults"], *entry["range"]):
            orchestrator._validate_published_port(port, protocol)


def test_capacity_status_reports_unrestricted_ports_as_null(tmp_path):
    orchestrator = _status_orchestrator(tmp_path, {"tcp": None, "udp": None})

    assert orchestrator.get_capacity_status()["published_ports"] == {"tcp": None, "udp": None}
