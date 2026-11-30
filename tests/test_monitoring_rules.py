"""Alert rules and asset gauges must describe real platform failures."""

from pathlib import Path

import yaml
from prometheus_client import REGISTRY

from core.monitoring import monitoring

ROOT = Path(__file__).resolve().parents[1]


def _rules():
    document = yaml.safe_load((ROOT / "monitoring" / "rules" / "alerts.yml").read_text(encoding="utf-8"))
    return {rule["alert"]: rule for group in document["groups"] for rule in group["rules"]}


def test_scrape_health_alert_is_named_for_what_it_measures():
    rules = _rules()

    assert "AssetDown" not in rules
    assert rules["APIDown"]["expr"] == 'up{job="honeypot-api"} == 0'


def test_rules_cover_asset_health_persistence_and_plugin_delivery():
    rules = _rules()

    assert 'status=~"unhealthy|error"' in rules["UnhealthyAssets"]["expr"]
    assert "honeypot_event_persist_failures_total" in rules["EventPersistenceFailing"]["expr"]
    assert 'outcome=~"failed|dropped"' in rules["PluginDeliveryFailing"]["expr"]
    assert "honeypot_events_total" in rules["SilentSensors"]["expr"]
    for rule in rules.values():
        assert rule["labels"]["severity"] in {"warning", "critical"}
        assert rule["annotations"]["summary"]


def _asset_gauge(asset_type, status):
    return REGISTRY.get_sample_value("honeypot_assets", {"asset_type": asset_type, "status": status})


def test_unhealthy_and_error_assets_are_exported_under_their_own_status():
    try:
        monitoring.update_assets(
            {
                "a": {"type": "http", "status": "running"},
                "b": {"type": "http", "status": "unhealthy"},
                "c": {"type": "ssh", "status": "error"},
                "d": {"type": "ssh", "status": "stopped"},
            }
        )

        assert _asset_gauge("http", "running") == 1
        assert _asset_gauge("http", "unhealthy") == 1
        assert _asset_gauge("ssh", "error") == 1
        assert _asset_gauge("ssh", "stopped") == 1
        assert _asset_gauge("http", "other") == 0
        assert REGISTRY.get_sample_value("active_honeypots") == 1
    finally:
        monitoring.update_assets({})


def test_grafana_service_has_resource_limits_and_no_default_password():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    grafana = compose["services"]["grafana"]

    assert grafana["deploy"]["resources"]["limits"]["memory"]
    assert not any("GF_ADMIN_PASSWORD:-" in str(entry) for entry in grafana["environment"])
