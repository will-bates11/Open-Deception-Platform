"""Event identifiers and listings must be consistent across storage paths and restarts."""

from fastapi.testclient import TestClient

from api.app import app, orchestrator
from core.event_bus import EventBus


def _publish(bus, count, **fields):
    return [
        bus.publish({"honeypot_id": "hp-1", "honeypot_type": "http", "event_type": "http_request", **fields})
        for _ in range(count)
    ]


def test_event_id_matches_between_filtered_and_unfiltered_listings(tmp_path):
    bus = EventBus(db_path=str(tmp_path / "events.db"))
    try:
        published = _publish(bus, 3)

        unfiltered = bus.get_events(limit=1)[0]
        filtered = bus.get_events(limit=1, honeypot_id="hp-1")[0]
        by_type = bus.get_events(limit=1, event_type="http_request")[0]

        assert unfiltered["id"] == filtered["id"] == by_type["id"] == published[-1]["id"]
    finally:
        bus.close()


def test_persisted_history_is_listed_after_restart_with_stable_ids(tmp_path):
    db_path = str(tmp_path / "events.db")
    first = EventBus(db_path=db_path)
    before = [event["id"] for event in _publish(first, 5)]
    first.close()

    second = EventBus(db_path=db_path)
    try:
        listed = second.get_events(limit=50)
        assert [event["id"] for event in listed] == list(reversed(before))
        assert second.count_events() == 5

        newest = second.publish({"honeypot_id": "hp-1", "honeypot_type": "http", "event_type": "http_request"})
        assert newest["id"] == max(before) + 1
        assert newest["id"] not in before
    finally:
        second.close()


def test_unfiltered_pagination_reaches_events_beyond_memory_buffer(tmp_path):
    bus = EventBus(db_path=str(tmp_path / "events.db"))
    try:
        total = EventBus.MAX_EVENTS + 25
        _publish(bus, total)

        assert bus.count_events() == total
        oldest_page = bus.get_events(limit=50, offset=total - 10)
        assert len(oldest_page) == 10
        assert oldest_page[-1]["id"] == 1
        assert len(bus.get_events(limit=500, severity="low", offset=EventBus.MAX_EVENTS)) == 25
    finally:
        bus.close()


def test_memory_only_mode_assigns_sequential_ids():
    bus = EventBus()

    ids = [event["id"] for event in _publish(bus, 3)]

    assert ids == [1, 2, 3]
    assert [event["id"] for event in bus.get_events()] == [3, 2, 1]


def test_alerts_endpoint_reports_consistent_count_total_and_ids():
    marker = "identity-check"

    with TestClient(app) as client:
        for _ in range(3):
            orchestrator.event_bus.publish(
                {"honeypot_id": marker, "honeypot_type": "http", "event_type": "http_request"}
            )
        filtered = client.get("/alerts", params={"honeypot_id": marker, "limit": 2}).json()["data"]
        unfiltered = client.get("/alerts", params={"limit": 500}).json()["data"]

    assert filtered["count"] == 2
    assert filtered["total"] == 3
    unfiltered_ids = {event["id"] for event in unfiltered["alerts"] if event["honeypot_id"] == marker}
    assert {event["id"] for event in filtered["alerts"]} <= unfiltered_ids
    assert unfiltered["total"] >= unfiltered["count"]
