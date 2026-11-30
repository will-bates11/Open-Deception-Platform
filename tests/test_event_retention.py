"""Event retention, store statistics, and what reaches the application log."""

import logging
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from core.event_bus import EventBus
from core.orchestrator import ConfigurationError, Orchestrator
from honeypots.base import BaseHoneypot


@pytest.fixture
def bus(tmp_path):
    instance = EventBus(db_path=str(tmp_path / "events.db"))
    yield instance
    instance.close()


def _publish(bus, age_days=0.0, **fields):
    timestamp = datetime.now(timezone.utc) - timedelta(days=age_days)
    return bus.publish(
        {"timestamp": timestamp.isoformat(), "honeypot_type": "http", "event_type": "http_request", **fields}
    )


def test_prune_by_age_removes_only_old_events(bus):
    for age in (0, 1, 6.9, 7.1, 30):
        _publish(bus, age)

    assert bus.prune(retention_days=7) == 2
    assert bus.count_events() == 3
    assert bus.prune(retention_days=7) == 0


def test_prune_by_row_count_keeps_the_newest(bus):
    ids = [_publish(bus)["id"] for _ in range(10)]

    assert bus.prune(max_rows=4) == 6

    assert [event["id"] for event in bus.get_events(limit=50)] == list(reversed(ids[-4:]))


def test_both_limits_apply_together(bus):
    for age in (40, 40, 0, 0, 0, 0):
        _publish(bus, age)

    assert bus.prune(retention_days=30, max_rows=3) == 3
    assert bus.count_events() == 3


def test_prune_is_a_no_op_without_limits_or_persistence(bus):
    _publish(bus, 400)

    assert bus.prune() == 0
    assert bus.prune(retention_days=0, max_rows=0) == 0
    assert bus.count_events() == 1
    assert EventBus().prune(retention_days=1) == 0


def test_row_limit_larger_than_the_table_removes_nothing(bus):
    for _ in range(3):
        _publish(bus)

    assert bus.prune(max_rows=10) == 0
    assert bus.prune(max_rows=3) == 0
    assert bus.count_events() == 3


def test_new_events_keep_unique_ids_after_pruning(bus):
    before = [_publish(bus)["id"] for _ in range(5)]
    bus.prune(max_rows=1)

    assert _publish(bus)["id"] == max(before) + 1


def test_storage_stats_report_rows_and_size(bus, tmp_path):
    assert bus.storage_stats()["rows"] == 0
    for _ in range(25):
        _publish(bus)

    stats = bus.storage_stats()

    assert stats["rows"] == 25
    assert stats["bytes"] > 0
    assert EventBus().storage_stats() == {"rows": 0, "bytes": 0}


def test_event_store_uses_wal_with_normal_synchronization(bus):
    assert bus._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert bus._conn.execute("PRAGMA synchronous").fetchone()[0] == 1


@pytest.fixture
def orchestrator_factory(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'odp.db'}")
    monkeypatch.delenv("EVENTS_DB_PATH", raising=False)
    instances = []

    def factory(**environment):
        for name in ("EVENT_RETENTION_DAYS", "EVENT_MAX_ROWS"):
            monkeypatch.delenv(name, raising=False)
        for name, value in environment.items():
            monkeypatch.setenv(name, value)
        instances.append(Orchestrator())
        return instances[-1]

    yield factory
    for instance in instances:
        instance.shutdown()


def test_orchestrator_applies_configured_retention_at_start(orchestrator_factory, tmp_path):
    first = orchestrator_factory()
    for age in (0, 10, 100):
        _publish(first.event_bus, age)
    first.shutdown()

    second = orchestrator_factory(EVENT_RETENTION_DAYS="30")
    second.start()

    assert second.event_bus.count_events() == 2


def test_periodic_pruning_runs_at_most_once_per_interval(orchestrator_factory):
    orchestrator = orchestrator_factory(EVENT_MAX_ROWS="2")
    for _ in range(5):
        _publish(orchestrator.event_bus)

    assert orchestrator.prune_events() == 3
    for _ in range(5):
        _publish(orchestrator.event_bus)
    assert orchestrator.prune_events() == 0, "pruning must wait for the interval"
    assert orchestrator.prune_events(force=True) == 5


def test_retention_is_off_by_default(orchestrator_factory):
    orchestrator = orchestrator_factory()
    _publish(orchestrator.event_bus, 5000)

    assert orchestrator.prune_events(force=True) == 0
    assert orchestrator.event_bus.count_events() == 1


@pytest.mark.parametrize("value", ["-1", "ninety", "1.5"])
def test_invalid_retention_settings_stop_startup(orchestrator_factory, value):
    with pytest.raises(ConfigurationError, match="EVENT_RETENTION_DAYS"):
        orchestrator_factory(EVENT_RETENTION_DAYS=value)


class _Honeypot(BaseHoneypot):
    def start(self):
        pass

    def stop(self):
        pass

    def handle_connection(self, client_info):
        pass


def test_captured_credentials_are_not_logged_at_the_default_level(caplog):
    honeypot = _Honeypot({"id": "log-check", "type": "ssh", "port": 1})

    with caplog.at_level(logging.INFO, logger="honeypots.base"):
        honeypot.log_event(
            "ssh_auth_attempt",
            {"ip": "192.0.2.8", "port": 5, "username": "root", "password": "Sup3rS3cret!", "session_id": "s-1"},
        )

    assert "Sup3rS3cret!" not in caplog.text
    assert "type=ssh_auth_attempt" in caplog.text
    assert "source=192.0.2.8" in caplog.text
    assert "session=s-1" in caplog.text


def test_event_payload_is_available_at_debug(caplog):
    honeypot = _Honeypot({"id": "log-check", "type": "ssh", "port": 1, "log_level": "DEBUG"})

    with caplog.at_level(logging.DEBUG, logger="honeypots.base"):
        honeypot.log_event("ssh_auth_attempt", {"password": "Sup3rS3cret!"})

    assert "Sup3rS3cret!" in caplog.text


def test_persist_failures_are_counted(tmp_path):
    from core.monitoring import monitoring

    bus = EventBus(db_path=str(tmp_path / "events.db"))
    before = monitoring.persist_failures._value.get()
    bus._conn.close()
    bus._conn = sqlite3.connect(str(tmp_path / "events.db"), check_same_thread=False)
    bus._conn.execute("DROP TABLE events")
    try:
        bus.publish({"honeypot_type": "http", "event_type": "http_request"})
    finally:
        bus.close()

    assert monitoring.persist_failures._value.get() == before + 1
