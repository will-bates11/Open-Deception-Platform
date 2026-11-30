"""Time range semantics and aggregation must be identical across event queries."""

import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from core.event_bus import EventBus

BASE = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def bus(tmp_path):
    instance = EventBus(db_path=str(tmp_path / "events.db"))
    yield instance
    instance.close()


def _publish(bus, offset_seconds, **fields):
    event = {
        "timestamp": (BASE + timedelta(seconds=offset_seconds)).isoformat(),
        "honeypot_id": "hp",
        "honeypot_type": "ssh",
        "event_type": "ssh_auth_attempt",
        "severity": "medium",
        "source_ip": "192.0.2.1",
        "session_id": "s-1",
        "data": {"username": "root", "password": "toor"},
    }
    event.update(fields)
    return bus.publish(event)


# The same instant written three ways: Z suffix, numeric offset, and naive UTC.
EQUIVALENT_BOUNDS = ["2026-03-01T12:00:10Z", "2026-03-01T14:00:10+02:00", "2026-03-01T12:00:10"]


@pytest.mark.parametrize("bound", EQUIVALENT_BOUNDS)
def test_equivalent_bounds_select_the_same_events_everywhere(bus, bound):
    for offset in (0, 10, 20):
        _publish(bus, offset)

    assert [e["timestamp"] for e in bus.get_events(time_from=bound)] == [
        "2026-03-01T12:00:20+00:00",
        "2026-03-01T12:00:10+00:00",
    ]
    assert bus.count_events(time_from=bound) == 2
    assert bus.count_events(time_to=bound) == 2
    assert bus.query_credentials(time_from=bound)[0]["count"] == 2
    assert bus.query_sources(time_from=bound)[0]["event_count"] == 2
    assert bus.query_sessions(time_from=bound)[0]["event_count"] == 2
    assert bus.query_credentials(time_to=bound)[0]["count"] == 2


def test_fractional_seconds_order_correctly_against_whole_second_bounds(bus):
    _publish(bus, 0)
    bus.publish(
        {
            "timestamp": "2026-03-01T12:00:00.500000+00:00",
            "honeypot_type": "ssh",
            "event_type": "ssh_auth_attempt",
            "source_ip": "192.0.2.1",
        }
    )

    assert bus.count_events(time_from="2026-03-01T12:00:00Z") == 2
    assert bus.count_events(time_from="2026-03-01T12:00:00.250Z") == 1
    assert bus.count_events(time_to="2026-03-01T12:00:00Z") == 1


def test_invalid_bounds_match_nothing(bus):
    _publish(bus, 0)

    assert bus.get_events(time_from="garbage") == []
    assert bus.count_events(time_to="garbage") == 0
    assert bus.query_credentials(time_from="garbage") == []
    assert bus.query_sources(time_from="garbage") == []
    assert bus.query_sessions(time_to="garbage") == []


def test_range_filters_use_the_timestamp_index(bus):
    plan = bus._read_conn.execute(
        "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM events WHERE timestamp >= ? AND timestamp <= ?",
        ("2026-03-01T00:00:00+00:00", "2026-03-02T00:00:00+00:00"),
    ).fetchall()

    assert any("SEARCH" in row[3] and "timestamp>" in row[3] for row in plan), plan


def test_legacy_timestamps_are_canonicalized_once(tmp_path):
    db_path = str(tmp_path / "legacy.db")
    EventBus(db_path=db_path).close()
    connection = sqlite3.connect(db_path)
    connection.execute("PRAGMA user_version = 0")
    connection.executemany(
        "INSERT INTO events (timestamp, honeypot_type, protocol, event_type, severity, source_ip, session_id, data) "
        "VALUES (?, 'ssh', 'ssh', 'ssh_auth_attempt', 'medium', '192.0.2.1', 's', '{}')",
        [("2026-03-01T12:00:00Z",), ("2026-03-01T14:00:05+02:00",), ("2026-03-01 12:00:09",), ("not-a-time",)],
    )
    connection.commit()
    connection.close()

    bus = EventBus(db_path=db_path)
    try:
        stored = [row[0] for row in bus._read_conn.execute("SELECT timestamp FROM events ORDER BY id")]
        assert stored == [
            "2026-03-01T12:00:00+00:00",
            "2026-03-01T12:00:05+00:00",
            "2026-03-01T12:00:09+00:00",
            "1970-01-01T00:00:00+00:00",
        ]
        assert bus.count_events(time_from="2026-03-01T12:00:00Z", time_to="2026-03-01T12:00:09Z") == 3
        assert bus._read_conn.execute("PRAGMA user_version").fetchone()[0] == EventBus._SCHEMA_VERSION
    finally:
        bus.close()


def test_dashboard_activity_matches_a_brute_force_aggregation(bus):
    shapes = [("ssh", "ssh_auth_attempt", "medium"), ("http", "attack_detected", "high"), ("ftp", "ftp_command", "low")]
    expected_buckets = [0, 0, 0, 0]
    expected_protocols = {}
    for index in range(120):
        protocol, event_type, severity = shapes[index % 3]
        offset = index * 30
        _publish(
            bus,
            offset,
            honeypot_type=protocol,
            event_type=event_type,
            severity=severity,
            source_ip=f"192.0.2.{index % 7}",
        )
        expected_buckets[min(3, offset // 900)] += 1
        expected_protocols[protocol] = expected_protocols.get(protocol, 0) + 1
    _publish(bus, -5)
    _publish(bus, 3601)

    result = bus.query_dashboard_activity(BASE.isoformat(), (BASE + timedelta(hours=1)).isoformat(), 900)

    assert result["total_events"] == 120
    assert [bucket["total"] for bucket in result["buckets"]] == expected_buckets
    assert {item["name"]: item["count"] for item in result["protocol_counts"]} == expected_protocols
    assert result["severity_counts"] == {"high": 40, "medium": 40, "low": 40, "unknown": 0}
    assert result["unique_sources"] == 7
    assert sum(sum(bucket["protocols"].values()) for bucket in result["buckets"]) == 120


def test_dashboard_activity_is_identical_with_and_without_persistence(tmp_path):
    persisted = EventBus(db_path=str(tmp_path / "events.db"))
    memory = EventBus()
    try:
        for target in (persisted, memory):
            for index in range(40):
                _publish(target, index * 60, source_ip=f"192.0.2.{index % 5}", severity=("high", "low")[index % 2])
        window = (BASE.isoformat(), (BASE + timedelta(hours=1)).isoformat(), 300)

        left = persisted.query_dashboard_activity(*window)
        right = memory.query_dashboard_activity(*window)

        for key in ("total_events", "unique_sources", "severity_counts", "protocol_counts", "event_type_counts"):
            assert left[key] == right[key], key
        assert [b["total"] for b in left["buckets"]] == [b["total"] for b in right["buckets"]]
    finally:
        persisted.close()


def test_credentials_skip_rows_with_invalid_json_and_empty_pairs(bus):
    _publish(bus, 0)
    _publish(bus, 1, data={"username": "", "password": ""})
    _publish(bus, 2, data={"username": "admin"})
    with bus._db_lock:
        bus._conn.execute(
            "INSERT INTO events (timestamp, honeypot_type, protocol, event_type, severity, source_ip, session_id, data) "
            "VALUES ('2026-03-01T12:00:03+00:00', 'ssh', 'ssh', 'ssh_auth_attempt', 'medium', '', '', '{broken')"
        )
        bus._conn.commit()

    credentials = bus.query_credentials()

    assert {(item["username"], item["password"]) for item in credentials} == {("root", "toor"), ("admin", "")}


def test_event_capture_is_not_blocked_by_a_running_read(bus):
    _publish(bus, 0)
    release = threading.Event()
    holding = threading.Event()

    def slow_reader():
        with bus._read_lock:
            holding.set()
            release.wait(5)

    reader = threading.Thread(target=slow_reader)
    reader.start()
    try:
        assert holding.wait(2)
        started = time.perf_counter()
        _publish(bus, 1)
        assert time.perf_counter() - started < 1
    finally:
        release.set()
        reader.join()
    assert bus.count_events() == 2
