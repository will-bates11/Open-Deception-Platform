"""Rollup-backed aggregates must equal aggregates computed from the events."""

import random
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

from core.event_bus import EventBus

BASE = datetime(2026, 3, 1, 0, 0, 0, tzinfo=timezone.utc)
SHAPES = [
    ("ssh", "ssh_auth_attempt", "medium"),
    ("http", "http_request", "low"),
    ("telnet", "telnet_login_attempt", "low"),
    ("http", "attack_detected", "high"),
    ("", "connection_started", ""),
]


def _events(seed=7, count=1500, days=20):
    generator = random.Random(seed)
    events = []
    for index in range(count):
        # A share of events sits exactly on hour and day boundaries, where an
        # off-by-one between rollup hours and bucket edges would show.
        if index % 9 == 0:
            moment = BASE + timedelta(hours=generator.randrange(days * 24))
        else:
            moment = BASE + timedelta(microseconds=generator.randrange(days * 86_400_000_000))
        protocol, event_type, severity = generator.choice(SHAPES)
        events.append(
            {
                "timestamp": moment.isoformat(),
                "honeypot_id": f"asset-{generator.randrange(3)}",
                "honeypot_type": protocol,
                "event_type": event_type,
                "severity": severity,
                "source_ip": f"198.51.100.{generator.randrange(40)}",
                "data": {
                    "username": generator.choice(["root", "admin", ""]),
                    "password": generator.choice(["toor", "123456", "", None]),
                },
            }
        )
    return events


@pytest.fixture(scope="module")
def filled(tmp_path_factory):
    bus = EventBus(db_path=str(tmp_path_factory.mktemp("rollups") / "events.db"))
    events = _events()
    for event in events:
        bus.publish(event)
    yield bus, events
    bus.close()


def _expected_activity(events, start, end, interval):
    buckets = Counter()
    sources = set()
    for event in events:
        moment = datetime.fromisoformat(event["timestamp"])
        if not start <= moment <= end:
            continue
        index = (moment - start) // timedelta(seconds=interval)
        buckets[index] += 1
        sources.add(event["source_ip"])
    return buckets, len(sources)


@pytest.mark.parametrize(
    "start_offset,duration,interval",
    [
        (timedelta(days=2), timedelta(days=7), 6 * 3600),
        (timedelta(days=1, hours=5, minutes=17, seconds=3, microseconds=11), timedelta(days=7), 6 * 3600),
        (timedelta(hours=3, minutes=59, seconds=59, microseconds=999_999), timedelta(days=16), 24 * 3600),
        (timedelta(days=4, minutes=30), timedelta(days=3), 3600),
        (timedelta(days=-2), timedelta(days=30), 24 * 3600),
        (timedelta(days=5, hours=1), timedelta(days=2, microseconds=1), 3600),
    ],
)
def test_long_range_activity_equals_a_direct_count(filled, start_offset, duration, interval):
    bus, events = filled
    start = BASE + start_offset
    end = start + duration

    result = bus.query_dashboard_activity(start.isoformat(), end.isoformat(), interval)

    expected, expected_sources = _expected_activity(events, start, end, interval)
    measured = {index: bucket["total"] for index, bucket in enumerate(result["buckets"]) if bucket["total"]}
    last = len(result["buckets"]) - 1
    folded = Counter()
    for index, count in expected.items():
        folded[min(index, last)] += count
    assert measured == dict(folded)
    assert result["total_events"] == sum(expected.values())
    assert result["unique_sources"] == expected_sources


def test_rollup_and_direct_paths_agree_on_every_breakdown(filled):
    bus, _ = filled
    start = BASE + timedelta(days=3, hours=7, minutes=13)
    end = start + timedelta(days=9)

    from_rollup = bus.query_dashboard_activity(start.isoformat(), end.isoformat(), 6 * 3600)
    bus._ROLLUP_MIN_RANGE_SECONDS = 10**12
    try:
        direct = bus.query_dashboard_activity(start.isoformat(), end.isoformat(), 6 * 3600)
    finally:
        del bus._ROLLUP_MIN_RANGE_SECONDS

    for key in ("total_events", "unique_sources", "severity_counts", "protocol_counts", "event_type_counts", "buckets"):
        assert from_rollup[key] == direct[key], key


def _expected_credentials(events, start=None, end=None):
    counts = Counter()
    for event in events:
        moment = datetime.fromisoformat(event["timestamp"])
        if (start and moment < start) or (end and moment > end):
            continue
        if "auth" not in event["event_type"] and "login" not in event["event_type"]:
            continue
        username = event["data"]["username"] or ""
        password = event["data"]["password"] or ""
        if username or password:
            counts[(username, password)] += 1
    return counts


@pytest.mark.parametrize(
    "start_offset,duration",
    [
        (None, None),
        (timedelta(days=3, hours=4, minutes=5, microseconds=6), None),
        (timedelta(days=3), timedelta(days=6)),
        (timedelta(days=2, hours=23, minutes=59), timedelta(days=5, hours=3)),
        (None, timedelta(days=11, hours=13)),
        (timedelta(days=8, hours=2), timedelta(hours=30)),
        (timedelta(days=8, hours=2), timedelta(days=2, seconds=1)),
    ],
)
def test_credential_counts_equal_a_direct_count(filled, start_offset, duration):
    bus, events = filled
    start = BASE + start_offset if start_offset is not None else None
    end = (start or BASE) + duration if duration is not None else None

    result = bus.query_credentials(
        limit=100, time_from=start.isoformat() if start else None, time_to=end.isoformat() if end else None
    )

    expected = _expected_credentials(events, start, end)
    assert {(row["username"], row["password"]): row["count"] for row in result} == dict(expected)
    assert [row["count"] for row in result] == sorted((row["count"] for row in result), reverse=True)
    for row in result:
        assert row["first_seen"] <= row["last_seen"]
        assert set(row["protocols"]) <= {"ssh", "telnet"}


def _rollup_snapshot(bus):
    bus.flush()
    connection = bus._conn
    return (
        connection.execute("SELECT * FROM activity_rollup ORDER BY 1, 2, 3, 4").fetchall(),
        connection.execute("SELECT * FROM credential_rollup ORDER BY 1, 2, 3, 4").fetchall(),
    )


def test_rollups_stay_exact_after_pruning(tmp_path):
    bus = EventBus(db_path=str(tmp_path / "events.db"))
    try:
        for event in _events(seed=3, count=400, days=6):
            bus.publish(event)

        # The bus adds its own brute-force events, so the stored total is read back.
        bus.flush()
        stored = bus._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        removed = bus.prune(max_rows=150)
        after_prune = _rollup_snapshot(bus)
        bus.rebuild_rollups()

        assert removed == stored - 150
        assert after_prune == _rollup_snapshot(bus)
        assert sum(row[4] for row in after_prune[0]) == 150
    finally:
        bus.close()


def test_retention_prune_refreshes_rollups(tmp_path):
    bus = EventBus(db_path=str(tmp_path / "events.db"))
    try:
        now = datetime.now(timezone.utc)
        for age_hours in (1, 2, 30, 31, 80):
            bus.publish(
                {
                    "timestamp": (now - timedelta(hours=age_hours)).isoformat(),
                    "honeypot_type": "ssh",
                    "event_type": "ssh_auth_attempt",
                    "data": {"username": "root", "password": "toor"},
                }
            )

        assert bus.prune(retention_days=1) == 3
        after_prune = _rollup_snapshot(bus)
        bus.rebuild_rollups()

        assert after_prune == _rollup_snapshot(bus)
        assert sum(row[4] for row in after_prune[0]) == 2
        assert bus.query_credentials()[0]["count"] == 2
    finally:
        bus.close()


def test_existing_event_store_is_backfilled_on_upgrade(tmp_path):
    path = str(tmp_path / "events.db")
    bus = EventBus(db_path=path)
    for event in _events(seed=5, count=120, days=4):
        bus.publish(event)
    expected = _rollup_snapshot(bus)
    bus.close()

    # Recreate the state of a store written before the rollups existed.
    connection = sqlite3.connect(path)
    connection.execute("DROP TABLE activity_rollup")
    connection.execute("DROP TABLE credential_rollup")
    connection.execute("PRAGMA user_version = 1")
    connection.commit()
    connection.close()

    upgraded = EventBus(db_path=path)
    try:
        assert _rollup_snapshot(upgraded) == expected
        assert upgraded._conn.execute("PRAGMA user_version").fetchone()[0] == EventBus._SCHEMA_VERSION
    finally:
        upgraded.close()


def test_reopening_a_current_store_does_not_double_count(tmp_path):
    path = str(tmp_path / "events.db")
    bus = EventBus(db_path=path)
    for event in _events(seed=9, count=60, days=2):
        bus.publish(event)
    expected = _rollup_snapshot(bus)
    bus.close()

    reopened = EventBus(db_path=path)
    try:
        assert _rollup_snapshot(reopened) == expected
    finally:
        reopened.close()
