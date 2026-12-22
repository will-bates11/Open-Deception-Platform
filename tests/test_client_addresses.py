"""Detection of a deployment that records its gateway in place of client addresses."""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from api.app import app, orchestrator
from core import client_addresses

HEADER = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"


def _route_table(tmp_path, *rows):
    table = tmp_path / "route"
    table.write_text(HEADER + "".join(row + "\n" for row in rows), encoding="ascii")
    return table


def test_default_gateway_reads_the_default_route(tmp_path):
    table = _route_table(
        tmp_path,
        "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0",
        "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0",
    )

    assert client_addresses.default_gateway(table) == "172.18.0.1"


@pytest.mark.parametrize(
    "rows",
    [
        (),
        ("eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0",),
        ("eth0\t00000000\t010012AC\t0001\t0\t0\t0\t00000000\t0\t0\t0",),
        ("eth0\t00000000\tnot-hex\t0003\t0\t0\t0\t00000000\t0\t0\t0",),
        ("truncated",),
    ],
)
def test_default_gateway_is_none_without_a_usable_default_route(tmp_path, rows):
    assert client_addresses.default_gateway(_route_table(tmp_path, *rows)) is None


def test_default_gateway_is_none_where_there_is_no_routing_table(tmp_path):
    assert client_addresses.default_gateway(tmp_path / "missing") is None


def test_only_the_gateway_as_a_source_is_degraded():
    state, detail = client_addresses.assess([{"ip": "172.18.0.1", "event_count": 40}], "172.18.0.1")

    assert state == "degraded"
    assert "172.18.0.1" in detail


@pytest.mark.parametrize(
    ("sources", "gateway"),
    [
        ([], "172.18.0.1"),
        ([{"ip": "172.18.0.1", "event_count": 9}], "172.18.0.1"),
        ([{"ip": "172.18.0.1", "event_count": 40}, {"ip": "203.0.113.7", "event_count": 1}], "172.18.0.1"),
        ([{"ip": "203.0.113.7", "event_count": 40}], "172.18.0.1"),
        ([{"ip": "172.18.0.1", "event_count": 40}], None),
    ],
)
def test_other_patterns_are_healthy(sources, gateway):
    assert client_addresses.assess(sources, gateway)[0] == "healthy"


def _client_address_status(sources, gateway="172.18.0.1", persistent=True, error=None):
    bus = orchestrator.event_bus
    with (
        patch.object(type(bus), "has_persistent_storage", persistent),
        patch.object(bus, "query_sources", side_effect=error, return_value=sources) as query,
        patch.object(bus, "storage_stats", return_value={"rows": 0, "bytes": 0}),
        patch.object(client_addresses, "default_gateway", return_value=gateway),
        TestClient(app) as client,
    ):
        entries = client.get("/system/status").json()["data"]["dependencies"]
    return next(entry for entry in entries if entry["name"] == "client_addresses"), query


def test_status_flags_a_deployment_that_only_records_its_gateway():
    entry, query = _client_address_status([{"ip": "172.18.0.1", "event_count": 25}])

    assert entry["status"] == "degraded"
    assert "172.18.0.1" in entry["detail"]
    assert query.call_args.kwargs["limit"] == 2
    assert query.call_args.kwargs["time_from"]


def test_status_is_healthy_when_clients_keep_their_addresses():
    entry, _ = _client_address_status([{"ip": "203.0.113.7", "event_count": 25}])

    assert entry["status"] == "healthy"


def test_status_does_not_assess_without_persistent_storage():
    entry, query = _client_address_status([], persistent=False)

    assert entry["status"] == "healthy"
    assert "Not assessed" in entry["detail"]
    query.assert_not_called()


def test_status_reports_a_failed_lookup_without_failing_the_request():
    entry, _ = _client_address_status([], error=RuntimeError("store closed"))

    assert entry["status"] == "unavailable"
    assert "store closed" not in entry["detail"]
