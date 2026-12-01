"""Searching, ordering, and whole-match totals for event listings."""

import pytest
from fastapi.testclient import TestClient

from api.app import app, orchestrator
from core.event_bus import EventBus

EVENTS = [
    # (seconds, type, severity, source, session, asset)
    (1, "ssh_auth_attempt", "medium", "192.0.2.1", "sess-alpha", "asset-ssh"),
    (2, "attack_detected", "high", "192.0.2.2", "sess-beta", "asset-http"),
    (3, "http_request", "low", "192.0.2.2", "sess-beta", "asset-http"),
    (4, "ssh_auth_attempt", "medium", "198.51.100.7", "sess-gamma", "asset-ssh"),
    (5, "scanner_detected", "high", "198.51.100.7", "sess-gamma", "asset_100%"),
    (6, "connection_started", "low", "", "", "asset-ssh"),
]


def _fill(bus):
    for seconds, event_type, severity, source, session, asset in EVENTS:
        bus.publish(
            {
                "timestamp": f"2026-05-01T10:00:0{seconds}+00:00",
                "honeypot_id": asset,
                "honeypot_type": "ssh" if "ssh" in asset else "http",
                "event_type": event_type,
                "severity": severity,
                "source_ip": source,
                "session_id": session,
            }
        )


@pytest.fixture(params=["sqlite", "memory"])
def bus(request, tmp_path):
    instance = EventBus(db_path=str(tmp_path / "events.db")) if request.param == "sqlite" else EventBus()
    _fill(instance)
    yield instance
    instance.close()


def _types(result):
    return [event["event_type"] for event in result["events"]]


def test_totals_describe_the_whole_match_not_the_page(bus):
    result = bus.search_events(limit=2, offset=0)

    assert len(result["events"]) == 2
    assert result["total"] == 6
    assert result["high_priority"] == 2
    assert result["unique_sources"] == 3


def test_pagination_reaches_every_matching_event(bus):
    seen = []
    for offset in range(0, 6, 2):
        seen.extend(event["event_type"] for event in bus.search_events(limit=2, offset=offset)["events"])

    assert sorted(seen) == sorted(event_type for _, event_type, *_ in EVENTS)
    assert bus.search_events(limit=2, offset=6)["events"] == []


@pytest.mark.parametrize(
    "text,expected",
    [
        ("auth", ["ssh_auth_attempt", "ssh_auth_attempt"]),
        ("AUTH ATTEMPT", ["ssh_auth_attempt", "ssh_auth_attempt"]),
        ("198.51.100", ["scanner_detected", "ssh_auth_attempt"]),
        ("sess-beta", ["http_request", "attack_detected"]),
        ("asset-http", ["http_request", "attack_detected"]),
        ("nothing-matches", []),
        ("  ", None),
    ],
)
def test_text_search_matches_type_source_session_and_asset(bus, text, expected):
    result = bus.search_events(search=text)

    if expected is None:
        assert result["total"] == 6
    else:
        assert _types(result) == expected
        assert result["total"] == len(expected)


def test_search_treats_wildcard_characters_literally(bus):
    assert _types(bus.search_events(search="100%")) == ["scanner_detected"]
    assert bus.search_events(search="%")["total"] == 1
    assert bus.search_events(search="asset_1")["total"] == 1


def test_ordering(bus):
    assert _types(bus.search_events(order="oldest"))[0] == "ssh_auth_attempt"
    assert _types(bus.search_events(order="newest"))[0] == "connection_started"
    by_severity = [event["severity"] for event in bus.search_events(order="severity")["events"]]
    assert by_severity == ["high", "high", "medium", "medium", "low", "low"]
    assert _types(bus.search_events(order="severity"))[:2] == ["scanner_detected", "attack_detected"]


def test_search_combines_with_exact_and_time_filters(bus):
    result = bus.search_events(
        search="192.0.2", severity="high", time_from="2026-05-01T10:00:02Z", time_to="2026-05-01T10:00:03Z"
    )

    assert _types(result) == ["attack_detected"]
    assert (result["total"], result["high_priority"], result["unique_sources"]) == (1, 1, 1)


def test_invalid_source_or_time_filter_matches_nothing(bus):
    empty = {"events": [], "total": 0, "high_priority": 0, "unique_sources": 0}

    assert bus.search_events(source_ip="not-an-ip") == empty
    assert bus.search_events(time_from="garbage") == empty


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_alerts_endpoint_searches_sorts_and_summarizes(client):
    marker = "search-endpoint"
    for index, severity in enumerate(["low", "high", "medium", "high", "low"]):
        orchestrator.event_bus.publish(
            {
                "honeypot_id": marker,
                "honeypot_type": "http",
                "event_type": "attack_detected" if severity == "high" else "http_request",
                "severity": severity,
                "source_ip": f"203.0.113.{index % 2}",
            }
        )

    page = client.get("/alerts", params={"honeypot_id": marker, "limit": 2, "sort": "severity"}).json()["data"]
    searched = client.get("/alerts", params={"honeypot_id": marker, "q": "attack"}).json()["data"]

    assert page["count"] == 2
    assert page["total"] == 5
    assert page["summary"] == {"high_priority": 2, "unique_sources": 2}
    assert [event["severity"] for event in page["alerts"]] == ["high", "high"]
    assert searched["total"] == 2
    assert {event["event_type"] for event in searched["alerts"]} == {"attack_detected"}


@pytest.mark.parametrize("params", [{"sort": "random"}, {"q": "x" * 201}])
def test_alerts_endpoint_rejects_invalid_search_parameters(client, params):
    assert client.get("/alerts", params=params).status_code == 422
