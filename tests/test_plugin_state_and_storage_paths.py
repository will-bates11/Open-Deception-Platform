"""Plugin toggles, their persistence, and where persistent state is stored."""

import json
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from api.app import app, orchestrator
from api.config import settings
from core.orchestrator import Orchestrator
from core.plugin_manager import Plugin, PluginManager, PluginNotFoundError


def _manager(tmp_path, names=("alpha", "beta")):
    manager = PluginManager(plugin_dir="nonexistent_dir_for_test", state_path=tmp_path / "plugin_state.json")
    for name in names:
        manager.plugins[name] = Plugin(name=name, version="1.0.0")
    manager._apply_saved_state()
    return manager


def test_unknown_plugin_raises_not_found(tmp_path):
    manager = _manager(tmp_path)

    with pytest.raises(PluginNotFoundError):
        manager.enable_plugin("nope")
    with pytest.raises(PluginNotFoundError):
        manager.disable_plugin("nope")
    assert not (tmp_path / "plugin_state.json").exists()


def test_toggle_reports_whether_state_changed(tmp_path):
    manager = _manager(tmp_path)

    assert manager.enable_plugin("alpha") is False
    assert manager.disable_plugin("alpha") is True
    assert manager.disable_plugin("alpha") is False
    assert manager.enable_plugin("alpha") is True


def test_disabled_state_survives_a_restart(tmp_path):
    _manager(tmp_path).disable_plugin("beta")

    restarted = _manager(tmp_path)

    assert restarted.plugins["alpha"].enabled is True
    assert restarted.plugins["beta"].enabled is False
    assert json.loads((tmp_path / "plugin_state.json").read_text()) == {"disabled": ["beta"]}

    restarted.enable_plugin("beta")
    assert _manager(tmp_path).plugins["beta"].enabled is True


@pytest.mark.parametrize("content", ["{broken", "[]", '{"disabled": "beta"}', '{"disabled": ["ghost"]}'])
def test_unusable_state_file_does_not_prevent_startup(tmp_path, content):
    (tmp_path / "plugin_state.json").write_text(content)

    manager = _manager(tmp_path)

    assert manager.plugins["alpha"].enabled is True


def test_manager_without_state_path_keeps_state_in_memory(tmp_path):
    manager = PluginManager(plugin_dir="nonexistent_dir_for_test")
    manager.plugins["alpha"] = Plugin(name="alpha", version="1.0.0")

    assert manager.disable_plugin("alpha") is True


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.mark.parametrize("action", ["enable", "disable"])
def test_api_returns_404_and_no_audit_for_unknown_plugin(client, caplog, action):
    with caplog.at_level("INFO"):
        response = client.post(f"/plugins/does-not-exist/{action}")

    assert response.status_code == 404
    assert response.json()["detail"]["code"] == "plugin_not_found"
    assert "administrative_action" not in caplog.text


def test_api_audits_only_real_state_changes(client, caplog, monkeypatch, tmp_path):
    plugin = MagicMock(spec=Plugin)
    plugin.name, plugin.version, plugin.enabled = "api-toggle", "1.0.0", True
    monkeypatch.setitem(orchestrator.plugin_manager.plugins, "api-toggle", plugin)
    monkeypatch.setattr(orchestrator.plugin_manager, "_state_path", tmp_path / "state.json")

    with caplog.at_level("INFO"):
        assert client.post("/plugins/api-toggle/enable").status_code == 200
        assert "plugin_enable" not in caplog.text
        assert client.post("/plugins/api-toggle/disable").status_code == 200
        assert caplog.text.count("action=plugin_disable") == 1
        assert client.post("/plugins/api-toggle/disable").status_code == 200
        assert caplog.text.count("action=plugin_disable") == 1


def test_events_database_defaults_next_to_the_sqlite_database(tmp_path, monkeypatch):
    monkeypatch.delenv("EVENTS_DB_PATH", raising=False)

    path = Orchestrator._resolve_events_db_path(f"sqlite:///{tmp_path / 'state' / 'odp.db'}")

    assert path == str(tmp_path / "state" / "events.db")


def test_events_database_path_can_be_set_explicitly(tmp_path, monkeypatch):
    monkeypatch.setenv("EVENTS_DB_PATH", str(tmp_path / "custom-events.db"))

    assert Orchestrator._resolve_events_db_path("sqlite:///ignored.db") == str(tmp_path / "custom-events.db")
    assert Orchestrator._resolve_events_db_path("postgresql://u:p@db/odp") == str(tmp_path / "custom-events.db")


def test_events_are_memory_only_for_other_databases_without_an_explicit_path(monkeypatch):
    monkeypatch.delenv("EVENTS_DB_PATH", raising=False)

    assert Orchestrator._resolve_events_db_path("postgresql://u:p@db/odp") is None


def test_orchestrator_and_api_share_the_default_database_url():
    assert Orchestrator._default_database_url() == settings.DATABASE_URL


def test_orchestrator_keeps_all_state_in_the_database_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'state' / 'odp.db'}")
    monkeypatch.delenv("EVENTS_DB_PATH", raising=False)
    instance = Orchestrator()
    try:
        instance.event_bus.publish({"honeypot_type": "http", "event_type": "http_request"})
        assert (tmp_path / "state" / "events.db").exists()
        assert instance.plugin_manager._state_path == tmp_path / "state" / "plugin_state.json"
    finally:
        instance.shutdown()
