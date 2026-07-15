"""Tests for bounded Prometheus instrumentation."""

import uuid

from prometheus_client import REGISTRY

from core.monitoring import monitoring


def sample_total(name: str) -> float:
    return sum(sample.value for metric in REGISTRY.collect() for sample in metric.samples if sample.name == name)


def test_request_metrics_use_bounded_method_and_route_fallback():
    before = sample_total("http_requests_total")
    monitoring.record_http_request("TRACE", "raw-path", 999, 0.01)
    assert sample_total("http_requests_total") == before + 1


def test_events_update_connection_and_attack_metrics():
    session_id = str(uuid.uuid4())
    connections_before = sample_total("honeypot_connections_total")
    attacks_before = sample_total("honeypot_attack_attempts_total")
    event = {
        "honeypot_id": "test",
        "honeypot_type": "http",
        "event_type": "connection_started",
        "severity": "low",
        "session_id": session_id,
        "data": {},
    }
    monitoring.record_event(event)
    monitoring.record_event({**event, "event_type": "scanner_detected", "data": {"scanner_name": "sqlmap"}})
    monitoring.record_event({**event, "event_type": "connection_closed"})
    assert sample_total("honeypot_connections_total") == connections_before + 1
    assert sample_total("honeypot_attack_attempts_total") == attacks_before + 1


def test_asset_and_resource_gauges_are_exported():
    monitoring.update_assets({"one": {"type": "http", "status": "running"}})
    monitoring.update_resources()
    assert sample_total("active_honeypots") == 1
    assert sample_total("honeypot_process_memory_usage_bytes") > 0
    assert sample_total("honeypot_memory_limit_bytes") > 0
    assert sample_total("honeypot_disk_total_bytes") > 0
