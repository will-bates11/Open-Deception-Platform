"""Tests for authoritative environment and startup security configuration."""

import os
from pathlib import Path
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from api.config import Environment, Settings, validate_startup_security


def production_settings(**overrides) -> Settings:
    values = {
        "API_ENVIRONMENT": Environment.PRODUCTION,
        "API_DEBUG": False,
        "JWT_SECRET_KEY": "a-production-jwt-secret-that-is-long-enough",
        "ADMIN_PASSWORD": "unique-admin-password",
        "VIEWER_PASSWORD": "unique-viewer-password",
        "CORS_ORIGINS": "https://dashboard.example.com",
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def test_development_defaults_remain_usable():
    config = Settings(
        _env_file=None,
        API_ENVIRONMENT=Environment.DEVELOPMENT,
        API_DEBUG=True,
        JWT_SECRET_KEY="CHANGE_ME_BEFORE_PRODUCTION",
        ADMIN_PASSWORD=None,
        VIEWER_PASSWORD=None,
        CORS_ORIGINS="http://localhost:3000",
    )

    validate_startup_security(config)
    assert config.expose_error_details is True
    assert config.is_production is False


def test_testing_does_not_expose_debug_details():
    config = Settings(_env_file=None, API_ENVIRONMENT=Environment.TESTING, API_DEBUG=True)

    validate_startup_security(config)
    assert config.expose_error_details is False


def test_invalid_environment_is_rejected():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, API_ENVIRONMENT="staging")


def test_valid_production_configuration_is_accepted():
    config = production_settings()

    validate_startup_security(config)
    assert config.is_production is True
    assert config.expose_error_details is False


def test_production_template_parses_and_rejects_placeholders():
    template = Path(__file__).parent.parent / ".env.template"
    with patch.dict(os.environ, {}, clear=True):
        config = Settings(_env_file=template)

    assert config.API_ENVIRONMENT == Environment.PRODUCTION
    assert config.ENABLED_PLUGINS == []
    assert config.CORS_ORIGINS == "https://dashboard.example.com"
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        validate_startup_security(config)


def test_application_startup_rejects_invalid_production_configuration():
    from fastapi.testclient import TestClient

    from api.app import app

    invalid = production_settings(JWT_SECRET_KEY="CHANGE_ME_BEFORE_PRODUCTION")
    with patch("api.app.settings", invalid):
        with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
            with TestClient(app):
                pass


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"API_DEBUG": True}, "API_DEBUG must be false"),
        ({"JWT_SECRET_KEY": "CHANGE_ME_BEFORE_PRODUCTION"}, "JWT_SECRET_KEY"),
        ({"JWT_SECRET_KEY": "CHANGE_ME_TO_A_RANDOM_SECRET_OF_AT_LEAST_32_CHARACTERS"}, "JWT_SECRET_KEY"),
        ({"JWT_SECRET_KEY": "too-short"}, "JWT_SECRET_KEY"),
        ({"ADMIN_PASSWORD": "admin123"}, "ADMIN_PASSWORD"),
        ({"VIEWER_PASSWORD": None}, "VIEWER_PASSWORD"),
        (
            {"ADMIN_PASSWORD": "same-secure-password", "VIEWER_PASSWORD": "same-secure-password"},
            "must be different",
        ),
        ({"CORS_ORIGINS": "*"}, "CORS_ORIGINS"),
        ({"CORS_ORIGINS": "http://dashboard.example.com"}, "CORS_ORIGINS"),
    ],
)
def test_invalid_production_configuration_is_rejected(overrides, expected):
    with pytest.raises(RuntimeError, match=expected):
        validate_startup_security(production_settings(**overrides))
