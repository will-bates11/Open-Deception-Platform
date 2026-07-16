"""Durable, shared token revocation storage tests."""

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import sessionmaker

from api.database import Base, get_engine
from api.session_store import is_token_revoked, revoke_token


def test_revocation_survives_engine_restart_and_is_shared(tmp_path):
    database_url = f"sqlite:///{tmp_path / 'sessions.db'}"
    first_engine = get_engine(database_url)
    Base.metadata.create_all(first_engine)
    first_factory = sessionmaker(bind=first_engine)

    with first_factory() as first_instance:
        revoke_token(
            first_instance,
            token_id="shared-revocation",
            username="admin",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
        )
    first_engine.dispose()

    restarted_engine = get_engine(database_url)
    restarted_factory = sessionmaker(bind=restarted_engine)
    try:
        with restarted_factory() as second_instance:
            assert is_token_revoked(second_instance, "shared-revocation")
    finally:
        restarted_engine.dispose()


def test_repeated_revocation_is_idempotent(tmp_path):
    database_url = f"sqlite:///{tmp_path / 'idempotent-sessions.db'}"
    engine = get_engine(database_url)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    expiry = datetime.now(timezone.utc) + timedelta(minutes=30)
    try:
        with factory() as first_instance:
            revoke_token(first_instance, "same-token", "admin", expiry)
        with factory() as second_instance:
            revoke_token(second_instance, "same-token", "admin", expiry)
            assert is_token_revoked(second_instance, "same-token")
    finally:
        engine.dispose()
