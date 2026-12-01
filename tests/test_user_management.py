"""User management, password rotation, and session invalidation."""

import uuid

import pytest
from fastapi.testclient import TestClient

from api import app as app_module
from api.app import InsecureStoredPasswordError, _reject_default_passwords_in_production, app, get_current_user
from api.auth import get_password_hash, verify_password
from api.config import Environment
from api.database import User, get_session_factory
from scripts import reset_password as reset_script

STRONG = "correct-horse-battery-1"


@pytest.fixture
def client():
    app.dependency_overrides.pop(get_current_user, None)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def database():
    session = get_session_factory()()
    created = []
    yield session, created
    session.rollback()
    for username in created:
        session.query(User).filter(User.username == username).delete()
    session.commit()
    session.close()


def _make_user(database, role="viewer", password=STRONG, active=True):
    session, created = database
    username = f"user-{uuid.uuid4().hex[:10]}"
    session.add(
        User(username=username, password_hash=get_password_hash(password), is_active=active, permissions={"role": role})
    )
    session.commit()
    created.append(username)
    return username


def _login(client, username, password):
    response = client.post("/auth/token", json={"username": username, "password": password})
    return response.json().get("access_token") if response.status_code == 200 else None


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def admin(client, database):
    username = _make_user(database, role="admin")
    return username, _auth(_login(client, username, STRONG))


def test_admin_can_list_users_without_password_hashes(client, admin):
    response = client.get("/users", headers=admin[1])

    assert response.status_code == 200
    users = response.json()["data"]["users"]
    assert {"admin", "viewer", admin[0]} <= {user["username"] for user in users}
    assert all(set(user) == {"username", "role", "is_active", "created_at"} for user in users)
    assert "password" not in response.text.lower()


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("get", "/users", None),
        ("post", "/users", {"username": "x", "password": STRONG}),
        ("put", "/users/admin/password", {"password": STRONG}),
        ("post", "/users/admin/deactivate", None),
        ("post", "/users/admin/activate", None),
    ],
)
def test_viewers_and_anonymous_clients_cannot_manage_users(client, database, method, path, body):
    viewer = _make_user(database, role="viewer")
    token = _login(client, viewer, STRONG)

    assert client.request(method, path, json=body, headers=_auth(token)).status_code == 403
    assert client.request(method, path, json=body).status_code == 401


def test_create_user_and_sign_in(client, admin, database):
    username = f"new-{uuid.uuid4().hex[:8]}"
    database[1].append(username)

    created = client.post("/users", json={"username": username, "password": STRONG, "role": "viewer"}, headers=admin[1])

    assert created.status_code == 201
    assert created.json()["data"] == {
        **created.json()["data"],
        "username": username,
        "role": "viewer",
        "is_active": True,
    }
    token = _login(client, username, STRONG)
    assert client.get("/auth/session", headers=_auth(token)).json()["role"] == "viewer"
    duplicate = client.post("/users", json={"username": username, "password": STRONG}, headers=admin[1])
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"]["code"] == "user_exists"


@pytest.mark.parametrize(
    "payload",
    [
        {"username": "bad name", "password": STRONG},
        {"username": "", "password": STRONG},
        {"username": "ok-name", "password": STRONG, "role": "superuser"},
        {"username": "x" * 65, "password": STRONG},
    ],
)
def test_invalid_user_payloads_are_rejected(client, admin, payload):
    assert client.post("/users", json=payload, headers=admin[1]).status_code == 422


@pytest.mark.parametrize("password", ["short", "admin123", "changeme", "password", "weak-user-name"])
def test_weak_passwords_are_rejected_everywhere(client, admin, database, password):
    target = _make_user(database)

    create = client.post("/users", json={"username": "weak-user-name", "password": password}, headers=admin[1])
    reset = client.put(f"/users/{target}/password", json={"password": password}, headers=admin[1])

    assert create.status_code == 422
    assert create.json()["detail"]["code"] == "weak_password"
    # "weak-user-name" is only weak for the account of the same name.
    assert reset.status_code == (200 if password == "weak-user-name" else 422)


def test_admin_reset_ends_existing_sessions_and_changes_the_password(client, admin, database):
    target = _make_user(database)
    old_token = _login(client, target, STRONG)
    assert client.get("/auth/session", headers=_auth(old_token)).status_code == 200

    reset = client.put(f"/users/{target}/password", json={"password": "another-strong-pass-2"}, headers=admin[1])

    assert reset.status_code == 200
    ended = client.get("/auth/session", headers=_auth(old_token))
    assert ended.status_code == 401
    assert ended.json()["detail"] == "Session ended by a credential change"
    assert _login(client, target, STRONG) is None
    new_token = _login(client, target, "another-strong-pass-2")
    assert client.get("/auth/session", headers=_auth(new_token)).status_code == 200


def test_user_can_change_own_password_and_must_sign_in_again(client, database):
    username = _make_user(database)
    token = _login(client, username, STRONG)

    wrong = client.post(
        "/auth/password",
        json={"current_password": "not-it", "new_password": "fresh-strong-pass-3"},
        headers=_auth(token),
    )
    weak = client.post(
        "/auth/password", json={"current_password": STRONG, "new_password": "short"}, headers=_auth(token)
    )
    changed = client.post(
        "/auth/password", json={"current_password": STRONG, "new_password": "fresh-strong-pass-3"}, headers=_auth(token)
    )

    assert wrong.status_code == 403
    assert weak.status_code == 422
    assert changed.status_code == 200
    assert client.get("/auth/session", headers=_auth(token)).status_code == 401
    assert _login(client, username, "fresh-strong-pass-3") is not None
    assert client.post("/auth/password", json={"current_password": "a", "new_password": "b"}).status_code == 401


def test_deactivation_ends_sessions_and_reactivation_requires_a_new_login(client, admin, database):
    target = _make_user(database)
    token = _login(client, target, STRONG)

    assert client.post(f"/users/{target}/deactivate", headers=admin[1]).json()["data"]["is_active"] is False
    assert client.get("/auth/session", headers=_auth(token)).status_code == 401
    assert _login(client, target, STRONG) is None

    assert client.post(f"/users/{target}/activate", headers=admin[1]).status_code == 200
    assert client.get("/auth/session", headers=_auth(token)).status_code == 401, "old sessions stay ended"
    assert _login(client, target, STRONG) is not None


def test_admin_cannot_deactivate_self_or_the_last_administrator(client, admin, database, monkeypatch):
    own = client.post(f"/users/{admin[0]}/deactivate", headers=admin[1])
    assert own.status_code == 409
    assert own.json()["detail"]["code"] == "cannot_deactivate_self"

    other_admin = _make_user(database, role="admin")
    monkeypatch.setattr(app_module, "_active_admin_count", lambda db: 1)
    last = client.post(f"/users/{other_admin}/deactivate", headers=admin[1])
    assert last.status_code == 409
    assert last.json()["detail"]["code"] == "last_admin"

    monkeypatch.undo()
    assert client.post(f"/users/{other_admin}/deactivate", headers=admin[1]).status_code == 200


def test_active_admin_count_ignores_viewers_and_inactive_accounts(database):
    session, _ = database
    before = app_module._active_admin_count(session)

    _make_user(database, role="admin")
    _make_user(database, role="admin", active=False)
    _make_user(database, role="viewer")

    assert app_module._active_admin_count(session) == before + 1


def test_unknown_user_returns_404(client, admin):
    assert client.put("/users/no-such-user/password", json={"password": STRONG}, headers=admin[1]).status_code == 404
    assert client.post("/users/no-such-user/deactivate", headers=admin[1]).status_code == 404
    assert client.post("/users/admin/explode", headers=admin[1]).status_code == 422


def test_user_management_actions_are_audited_without_passwords(client, admin, database, caplog):
    target = _make_user(database)

    with caplog.at_level("INFO"):
        client.put(f"/users/{target}/password", json={"password": "audited-strong-pass-4"}, headers=admin[1])
        client.post(f"/users/{target}/deactivate", headers=admin[1])

    assert f"action=user_password_reset target={target}" in caplog.text
    assert f"action=user_deactivate target={target}" in caplog.text
    assert "audited-strong-pass-4" not in caplog.text


@pytest.fixture
def isolated_users(tmp_path):
    """A private user database, so stored-password checks see only these accounts."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from api.database import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'users.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()

    def add(username, password, active=True):
        session.add(
            User(username=username, password_hash=get_password_hash(password), is_active=active, permissions={})
        )
        session.commit()

    yield session, add
    session.close()


@pytest.mark.parametrize("default_password", ["admin123", "viewer123", "password", "changeme"])
def test_production_refuses_to_start_with_a_stored_default_password(isolated_users, monkeypatch, default_password):
    session, add = isolated_users
    add("safe-account", STRONG)
    add("weak-account", default_password)
    monkeypatch.setattr(app_module.settings, "API_ENVIRONMENT", Environment.PRODUCTION)

    with pytest.raises(InsecureStoredPasswordError, match="weak-account"):
        _reject_default_passwords_in_production(session)


def test_production_starts_when_no_active_account_has_a_default_password(isolated_users, monkeypatch):
    session, add = isolated_users
    add("safe-account", STRONG)
    add("disabled-account", "admin123", active=False)
    monkeypatch.setattr(app_module.settings, "API_ENVIRONMENT", Environment.PRODUCTION)

    _reject_default_passwords_in_production(session)


def test_stored_default_passwords_are_tolerated_outside_production(isolated_users):
    session, add = isolated_users
    add("weak-account", "admin123")

    _reject_default_passwords_in_production(session)


def test_offline_reset_changes_the_password_and_ends_sessions(client, database, capsys):
    username = _make_user(database, active=False)
    session, _ = database

    assert reset_script.main([username, "--generate", "--activate"]) == 0

    output = capsys.readouterr().out
    generated = output.split(f"New password for {username}: ", 1)[1].splitlines()[0]
    session.expire_all()
    account = session.query(User).filter(User.username == username).one()
    assert account.is_active is True
    assert verify_password(generated, account.password_hash)
    assert account.permissions["token_generation"] == 1
    assert account.permissions["role"] == "viewer"
    assert _login(client, username, generated) is not None


def test_offline_reset_rejects_unknown_users_and_weak_passwords(database, capsys):
    username = _make_user(database)

    assert reset_script.main(["no-such-user", "--generate"]) == 1
    with pytest.raises(ValueError):
        reset_script.reset_password(username, "short")
    with pytest.raises(ValueError):
        reset_script.reset_password(username, "changeme")
    assert "does not exist" in capsys.readouterr().err
