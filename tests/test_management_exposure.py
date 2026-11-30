"""Exposure of metrics, API documentation, and baseline response headers."""

import importlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api import app as app_module
from api.app import app
from api.config import Environment, Settings


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_metrics_are_served_by_default(client):
    response = client.get("/metrics")

    assert response.status_code == 200
    assert "honeypot_events_total" in response.text


def test_metrics_can_be_disabled(client, monkeypatch):
    monkeypatch.setattr(app_module.settings, "ENABLE_METRICS", False)

    assert client.get("/metrics").status_code == 404


@pytest.mark.parametrize(
    "headers,expected",
    [
        ({}, 401),
        ({"Authorization": "Bearer wrong-token"}, 401),
        ({"Authorization": "Bearer scrape-token-value-x"}, 401),
        ({"Authorization": "Basic c2NyYXBlOnRva2Vu"}, 401),
        ({"Authorization": "Bearer scrape-token-value"}, 200),
    ],
)
def test_metrics_token_is_required_when_configured(client, monkeypatch, headers, expected):
    monkeypatch.setattr(app_module.settings, "METRICS_TOKEN", "scrape-token-value")

    response = client.get("/metrics", headers=headers)

    assert response.status_code == expected
    if expected == 401:
        assert "honeypot_events_total" not in response.text
        assert response.headers["www-authenticate"] == "Bearer"


def test_metrics_endpoint_is_rate_limited(client):
    statuses = {client.get("/metrics").status_code for _ in range(125)}

    assert statuses == {200, 429}


def test_metrics_report_plugin_queue_depth(client):
    assert "honeypot_plugin_queue_depth" in client.get("/metrics").text


@pytest.mark.parametrize("path", ["/health", "/", "/assets", "/alerts", "/metrics", "/does-not-exist"])
def test_responses_carry_baseline_security_headers(client, path):
    response = client.get(path)

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"


def test_documentation_is_served_outside_production_and_is_cacheable(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert "no-store" not in response.headers.get("cache-control", "")
        assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize(
    "environment,override,expected",
    [
        (Environment.DEVELOPMENT, None, True),
        (Environment.TESTING, None, True),
        (Environment.PRODUCTION, None, False),
        (Environment.PRODUCTION, True, True),
        (Environment.DEVELOPMENT, False, False),
    ],
)
def test_documentation_default_depends_on_environment(environment, override, expected):
    config = Settings(_env_file=None, API_ENVIRONMENT=environment, API_DOCS_ENABLED=override)

    assert config.docs_enabled is expected


def test_application_without_documentation_serves_no_schema(monkeypatch):
    """Build the application the way production does and check the routes are absent."""
    monkeypatch.setattr(app_module.settings, "API_DOCS_ENABLED", False)
    hardened = FastAPI(
        docs_url="/docs" if app_module.settings.docs_enabled else None,
        redoc_url="/redoc" if app_module.settings.docs_enabled else None,
        openapi_url="/openapi.json" if app_module.settings.docs_enabled else None,
    )

    with TestClient(hardened) as test_client:
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert test_client.get(path).status_code == 404


def test_application_wires_documentation_routes_to_the_setting():
    source = importlib.util.find_spec("api.app").loader.get_source("api.app")

    for route in ("docs_url", "redoc_url", "openapi_url"):
        assert f"{route}=" in source
    assert source.count("if settings.docs_enabled else None") == 3
