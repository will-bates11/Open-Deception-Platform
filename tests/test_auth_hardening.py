"""Authentication precedence, login failure handling, and account deactivation."""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from api import app as app_module
from api.app import app, get_current_user
from api.auth import create_access_token
from api.database import User, get_session_factory


@pytest.fixture
def client():
    # These tests exercise real token validation.
    app.dependency_overrides.pop(get_current_user, None)
    with TestClient(app) as test_client:
        yield test_client


def _token(username="admin", role="admin"):
    return create_access_token({"sub": username, "role": role})


def _session(client, *, bearer=None, cookie=None):
    headers = {"Authorization": f"Bearer {bearer}"} if bearer else {}
    client.cookies.clear()
    if cookie:
        client.cookies.set("access_token", cookie)
    try:
        return client.get("/auth/session", headers=headers)
    finally:
        client.cookies.clear()


@pytest.mark.parametrize(
    "bearer_valid,cookie_valid,expected",
    [(True, True, 200), (True, False, 200), (False, True, 401), (False, False, 401)],
)
def test_bearer_token_is_authoritative_over_the_cookie(client, bearer_valid, cookie_valid, expected):
    response = _session(
        client,
        bearer=_token() if bearer_valid else "garbage",
        cookie=_token() if cookie_valid else "garbage",
    )

    assert response.status_code == expected


def test_cookie_and_header_work_on_their_own(client):
    assert _session(client, bearer=_token()).status_code == 200
    assert _session(client, cookie=_token()).status_code == 200
    assert _session(client, cookie="garbage").status_code == 401
    assert _session(client).status_code == 401


def test_identity_comes_from_the_bearer_token_when_both_are_valid(client):
    response = _session(client, bearer=_token("viewer", "viewer"), cookie=_token("admin", "admin"))

    assert response.json()["username"] == "viewer"


def test_logout_revokes_the_credential_that_authenticated_the_request(client):
    bearer, cookie = _token(), _token()
    client.cookies.set("access_token", cookie)
    response = client.post("/auth/logout", headers={"Authorization": f"Bearer {bearer}"})
    client.cookies.clear()

    assert response.status_code == 200
    assert _session(client, bearer=bearer).status_code == 401
    assert _session(client, cookie=cookie).status_code == 200


@pytest.mark.parametrize("path", ["/auth/login", "/auth/token"])
@pytest.mark.parametrize("username", ["admin", "no-such-user"])
def test_failed_login_costs_one_password_verification_for_any_username(client, path, username):
    with patch.object(app_module, "verify_password", wraps=app_module.verify_password) as verify:
        response = client.post(path, json={"username": username, "password": "wrong-password"})

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid username or password"
    assert verify.call_count == 1


def test_failed_login_is_audited_without_the_password(client, caplog):
    with caplog.at_level("WARNING"):
        client.post("/auth/token", json={"username": "no-such-user", "password": "S3cret-Guess"})

    assert "audit login_failed user='no-such-user'" in caplog.text
    assert "S3cret-Guess" not in caplog.text


def test_successful_login_still_works_and_is_not_reported_as_failure(client, caplog):
    with caplog.at_level("INFO"):
        response = client.post("/auth/token", json={"username": "admin", "password": "admin123"})

    assert response.status_code == 200
    assert "login_failed" not in caplog.text


def test_deactivated_account_cannot_use_an_existing_token(client):
    database = get_session_factory()()
    try:
        database.add(User(username="temporary-user", password_hash="x", is_active=True, permissions={"role": "viewer"}))
        database.commit()
        token = _token("temporary-user", "viewer")
        assert _session(client, bearer=token).status_code == 200

        database.query(User).filter(User.username == "temporary-user").update({"is_active": False})
        database.commit()
        deactivated = _session(client, bearer=token)
    finally:
        database.query(User).filter(User.username == "temporary-user").delete()
        database.commit()
        database.close()

    assert deactivated.status_code == 401
    assert deactivated.json()["detail"] == "Account is not active"


def test_token_for_an_unknown_account_is_rejected(client):
    assert _session(client, bearer=_token("ghost", "admin")).status_code == 401
