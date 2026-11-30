"""No start path may use a signing key or password published in the repository."""

import os
import stat
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from api import app as app_module
from api.auth import verify_password
from api.config import (
    INSECURE_JWT_SECRETS,
    Environment,
    Settings,
    data_directory,
    is_insecure_jwt_secret,
    resolve_jwt_secret,
    validate_startup_security,
)
from api.database import Base, User

PLACEHOLDERS = ["", "your-secret-key-here", "CHANGE_ME_BEFORE_PRODUCTION", "change_me_to_a_random_secret"]


def _settings(tmp_path, **overrides):
    values = {
        "API_ENVIRONMENT": Environment.DEVELOPMENT,
        "DATABASE_URL": f"sqlite:///{tmp_path / 'data' / 'odp.db'}",
        "JWT_SECRET_KEY": "your-secret-key-here",
        "ADMIN_PASSWORD": None,
        "VIEWER_PASSWORD": None,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


@pytest.mark.parametrize("placeholder", PLACEHOLDERS)
@pytest.mark.parametrize("environment", [Environment.DEVELOPMENT, Environment.TESTING])
def test_placeholder_signing_key_is_replaced_and_persisted(tmp_path, placeholder, environment):
    config = _settings(tmp_path, JWT_SECRET_KEY=placeholder, API_ENVIRONMENT=environment)

    first = resolve_jwt_secret(config)
    second = resolve_jwt_secret(config)

    assert not is_insecure_jwt_secret(first)
    assert first not in INSECURE_JWT_SECRETS
    assert len(first) >= 32
    assert first == second, "the generated key must survive a restart"
    secret_file = tmp_path / "data" / "jwt_secret"
    assert secret_file.read_text(encoding="utf-8").strip() == first
    if os.name == "posix":
        assert stat.S_IMODE(secret_file.stat().st_mode) == 0o600


def test_configured_signing_key_is_used_unchanged(tmp_path):
    config = _settings(tmp_path, JWT_SECRET_KEY="an-operator-chosen-signing-key-of-good-length")

    assert resolve_jwt_secret(config) == "an-operator-chosen-signing-key-of-good-length"
    assert not (tmp_path / "data" / "jwt_secret").exists()


def test_production_keeps_placeholder_so_startup_validation_rejects_it(tmp_path):
    config = _settings(
        tmp_path,
        API_ENVIRONMENT=Environment.PRODUCTION,
        JWT_SECRET_KEY="CHANGE_ME_BEFORE_PRODUCTION",
        ADMIN_PASSWORD="unique-admin-password",
        VIEWER_PASSWORD="unique-viewer-password",
        CORS_ORIGINS="https://dashboard.example.com",
    )

    assert resolve_jwt_secret(config) == "CHANGE_ME_BEFORE_PRODUCTION"
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        validate_startup_security(config)
    assert not (tmp_path / "data" / "jwt_secret").exists()


def test_unwritable_data_directory_falls_back_to_a_temporary_key(tmp_path):
    config = _settings(tmp_path)

    with patch("api.config.write_private_file", side_effect=OSError("read-only file system")):
        first = resolve_jwt_secret(config)
        second = resolve_jwt_secret(config)

    assert not is_insecure_jwt_secret(first)
    assert first != second


def test_truncated_stored_key_is_regenerated(tmp_path):
    config = _settings(tmp_path)
    secret_file = tmp_path / "data" / "jwt_secret"
    secret_file.parent.mkdir(parents=True)
    secret_file.write_text("short\n", encoding="utf-8")

    assert len(resolve_jwt_secret(config)) >= 32


def test_data_directory_follows_the_sqlite_database(tmp_path):
    assert data_directory(_settings(tmp_path)) == tmp_path / "data"
    assert str(data_directory(_settings(tmp_path, DATABASE_URL="postgresql://u:p@db/odp"))) == "data"


@pytest.fixture
def empty_user_db(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'users.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def test_seeding_without_passwords_generates_private_credentials(tmp_path, empty_user_db, caplog):
    config = _settings(tmp_path)

    with patch.object(app_module, "settings", config), caplog.at_level("WARNING"):
        app_module._seed_users(empty_user_db)

    credentials_file = tmp_path / "data" / "initial_credentials.txt"
    content = credentials_file.read_text(encoding="utf-8")
    passwords = dict(line.split(": ", 1) for line in content.splitlines() if ": " in line)
    assert set(passwords) == {"admin", "viewer"}
    assert passwords["admin"] != passwords["viewer"]
    for username, password in passwords.items():
        assert len(password) >= 20
        assert password not in {"admin123", "viewer123"}
        user = empty_user_db.query(User).filter(User.username == username).one()
        assert verify_password(password, user.password_hash)
        assert password not in caplog.text, "generated passwords must not be logged"
    assert str(credentials_file) in caplog.text
    if os.name == "posix":
        assert stat.S_IMODE(credentials_file.stat().st_mode) == 0o600


def test_seeding_never_accepts_the_former_default_passwords(tmp_path, empty_user_db):
    with patch.object(app_module, "settings", _settings(tmp_path)):
        app_module._seed_users(empty_user_db)

    for username, former_default in (("admin", "admin123"), ("viewer", "viewer123")):
        user = empty_user_db.query(User).filter(User.username == username).one()
        assert not verify_password(former_default, user.password_hash)


def test_seeding_with_configured_passwords_writes_no_credentials_file(tmp_path, empty_user_db):
    config = _settings(tmp_path, ADMIN_PASSWORD="configured-admin-pw", VIEWER_PASSWORD="configured-viewer-pw")

    with patch.object(app_module, "settings", config):
        app_module._seed_users(empty_user_db)

    assert not (tmp_path / "data" / "initial_credentials.txt").exists()
    admin = empty_user_db.query(User).filter(User.username == "admin").one()
    assert verify_password("configured-admin-pw", admin.password_hash)


def test_seeding_does_not_touch_an_existing_user_database(tmp_path, empty_user_db):
    config = _settings(tmp_path, ADMIN_PASSWORD="first-admin-password", VIEWER_PASSWORD="first-viewer-password")
    with patch.object(app_module, "settings", config):
        app_module._seed_users(empty_user_db)
    with patch.object(app_module, "settings", _settings(tmp_path)):
        app_module._seed_users(empty_user_db)

    assert empty_user_db.query(User).count() == 2
    assert not (tmp_path / "data" / "initial_credentials.txt").exists()


def test_compose_requires_generated_secrets():
    from pathlib import Path

    compose = (Path(__file__).resolve().parents[1] / "docker-compose.yml").read_text(encoding="utf-8")

    for name in ("JWT_SECRET_KEY", "ADMIN_PASSWORD", "VIEWER_PASSWORD", "GF_ADMIN_PASSWORD"):
        assert f"${{{name}:?" in compose, name
    assert "GF_ADMIN_PASSWORD:-admin" not in compose
