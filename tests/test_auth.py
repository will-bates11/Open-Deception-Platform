"""Tests for authentication and security features."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

# Add the parent directory to the path so we can import modules
sys.path.append(str(Path(__file__).parent.parent))

try:
    from fastapi.testclient import TestClient

    from api.app import app, get_current_user

    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False


async def _mock_admin_user():
    from datetime import datetime, timedelta, timezone

    return {
        "username": "admin",
        "role": "admin",
        "_token": "mock-token",
        "_expires_at": datetime.now(timezone.utc) + timedelta(minutes=30),
    }


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestAuthLogin(unittest.TestCase):
    """Test cases for the POST /auth/login endpoint."""

    def setUp(self):
        self._client_ctx = TestClient(app)
        self.client = self._client_ctx.__enter__()
        # Override auth dependency so non-login tests don't need a running DB
        app.dependency_overrides[get_current_user] = _mock_admin_user

    def tearDown(self):
        app.dependency_overrides.clear()
        self._client_ctx.__exit__(None, None, None)

    def test_login_invalid_password(self):
        """Test login with wrong password returns 401."""
        response = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "wrongpassword"},
        )
        self.assertEqual(response.status_code, 401)
        data = response.json()
        self.assertIn("detail", data)

    def test_login_empty_body(self):
        """Test login with empty body returns 422 (validation error)."""
        response = self.client.post("/auth/login", json={})
        self.assertIn(response.status_code, [400, 422])

    def test_login_missing_password(self):
        """Test login with missing password returns 422."""
        response = self.client.post(
            "/auth/login",
            json={"username": "admin"},
        )
        self.assertIn(response.status_code, [400, 422])

    def test_login_missing_username(self):
        """Test login with missing username returns 422."""
        response = self.client.post(
            "/auth/login",
            json={"password": "admin123"},
        )
        self.assertIn(response.status_code, [400, 422])

    def test_development_login_cookie_is_http_only_without_secure_flag(self):
        """Development login cookies work over localhost HTTP."""
        from api.config import Environment, settings

        with patch.object(settings, "API_ENVIRONMENT", Environment.DEVELOPMENT):
            response = self.client.post(
                "/auth/login",
                json={"username": "admin", "password": "admin123"},
            )

        self.assertEqual(response.status_code, 200)
        cookie = response.headers["set-cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertNotIn("Secure", cookie)

    def test_production_login_cookie_is_secure_behind_tls_proxy(self):
        """Production login cookies always carry the Secure attribute."""
        from api.config import Environment, settings

        with patch.object(settings, "API_ENVIRONMENT", Environment.PRODUCTION):
            response = self.client.post(
                "/auth/login",
                json={"username": "admin", "password": "admin123"},
            )

        self.assertEqual(response.status_code, 200)
        cookie = response.headers["set-cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("Secure", cookie)

    def test_browser_login_does_not_expose_access_token(self):
        """Browser JavaScript receives role metadata but never the session JWT."""
        response = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin123"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"role": "admin"})

    def test_api_token_endpoint_explicitly_issues_bearer_token(self):
        """Supported non-browser clients can explicitly request a bearer token."""
        response = self.client.post(
            "/auth/token",
            json={"username": "admin", "password": "admin123"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["token_type"], "bearer")
        self.assertTrue(response.json()["access_token"])
        self.assertNotIn("set-cookie", response.headers)

    def test_session_endpoint_returns_safe_authoritative_metadata(self):
        """Browser clients can restore role context without reading the cookie."""
        response = self.client.get("/auth/session")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["username"], "admin")
        self.assertEqual(response.json()["role"], "admin")
        self.assertIn("expires_at", response.json())
        self.assertNotIn("access_token", response.json())


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestJWTAuth(unittest.TestCase):
    """Test cases for JWT token validation in protected endpoints."""

    def setUp(self):
        app.dependency_overrides.clear()
        self.client = TestClient(app)

    def test_invalid_jwt_token_rejected(self):
        """Test that an invalid JWT token is rejected."""
        response = self.client.get(
            "/assets",
            headers={"Authorization": "Bearer invalid-token-here"},
        )
        self.assertEqual(response.status_code, 401)

    def test_expired_token_rejected(self):
        """Test that an expired token is rejected."""
        from datetime import datetime, timedelta, timezone

        import jwt

        from api.auth import ALGORITHM, SECRET_KEY

        expired_payload = {
            "sub": "admin",
            "exp": datetime.now(timezone.utc) - timedelta(hours=1),
        }
        expired_token = jwt.encode(expired_payload, SECRET_KEY, algorithm=ALGORITHM)

        response = self.client.get(
            "/assets",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
        self.assertEqual(response.status_code, 401)

    def test_token_without_subject_rejected(self):
        """Test that a token without 'sub' claim is rejected."""
        from datetime import datetime, timedelta, timezone

        import jwt

        from api.auth import ALGORITHM, SECRET_KEY

        no_sub_payload = {
            "exp": datetime.now(timezone.utc) + timedelta(hours=1),
        }
        no_sub_token = jwt.encode(no_sub_payload, SECRET_KEY, algorithm=ALGORITHM)

        response = self.client.get(
            "/assets",
            headers={"Authorization": f"Bearer {no_sub_token}"},
        )
        self.assertEqual(response.status_code, 401)

    def test_unauthenticated_access_rejected(self):
        """Test that requests without any token are rejected."""
        response = self.client.get("/assets")
        self.assertEqual(response.status_code, 401)

    def test_valid_jwt_accepted(self):
        """Test that a valid JWT (not expired, correct secret) is accepted."""
        from datetime import datetime, timedelta, timezone

        import jwt

        from api.auth import ALGORITHM, SECRET_KEY

        payload = {
            "sub": "admin",
            "role": "admin",
            "jti": "valid-jwt-test",
            "exp": datetime.now(timezone.utc) + timedelta(hours=1),
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

        response = self.client.get(
            "/assets",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200)


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestTokenRevocation(unittest.TestCase):
    """Test that logout revokes tokens through durable shared storage."""

    def setUp(self):
        app.dependency_overrides.clear()
        self.client = TestClient(app)
        from api.database import RevokedToken, get_session_factory

        db = get_session_factory()()
        try:
            db.query(RevokedToken).delete()
            db.commit()
        finally:
            db.close()

    def test_logout_revokes_token(self):
        """Test that a token is unusable after logout."""
        from datetime import datetime, timedelta, timezone

        import jwt

        from api.auth import ALGORITHM, SECRET_KEY

        payload = {
            "sub": "admin",
            "role": "admin",
            "jti": "logout-replay-test",
            "exp": datetime.now(timezone.utc) + timedelta(hours=1),
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        auth_headers = {"Authorization": f"Bearer {token}"}

        # Token works before logout
        resp = self.client.get("/assets", headers=auth_headers)
        self.assertEqual(resp.status_code, 200)

        # Logout
        resp = self.client.post("/auth/logout", headers=auth_headers)
        self.assertEqual(resp.status_code, 200)

        # Token is rejected after logout
        resp = self.client.get("/assets", headers=auth_headers)
        self.assertEqual(resp.status_code, 401)

    def test_revocation_is_visible_to_new_clients(self):
        """A new API client observes logout state from the shared database."""
        from datetime import datetime, timedelta, timezone

        import jwt

        from api.auth import ALGORITHM, SECRET_KEY

        payload = {
            "sub": "admin",
            "role": "admin",
            "jti": "shared-instance-test",
            "exp": datetime.now(timezone.utc) + timedelta(hours=1),
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        headers = {"Authorization": f"Bearer {token}"}

        self.assertEqual(self.client.post("/auth/logout", headers=headers).status_code, 200)
        second_client = TestClient(app)
        self.assertEqual(second_client.get("/assets", headers=headers).status_code, 401)

    def test_expired_revocations_are_removed(self):
        """Expired records are purged so revocation storage remains bounded."""
        from datetime import datetime, timedelta, timezone

        from api.database import RevokedToken, get_session_factory
        from api.session_store import purge_expired_revocations

        db = get_session_factory()()
        try:
            db.add(
                RevokedToken(
                    token_id="expired-revocation",
                    username="admin",
                    expires_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=1),
                )
            )
            db.commit()

            self.assertEqual(purge_expired_revocations(db), 1)
            self.assertIsNone(db.get(RevokedToken, "expired-revocation"))
        finally:
            db.close()

    def test_parallel_authenticated_requests_remain_read_only(self):
        """Concurrent dashboard reads do not compete for a revocation-store write lock."""
        from concurrent.futures import ThreadPoolExecutor
        from datetime import datetime, timedelta, timezone

        import jwt

        from api.auth import ALGORITHM, SECRET_KEY

        payload = {
            "sub": "admin",
            "role": "admin",
            "jti": "parallel-read-test",
            "exp": datetime.now(timezone.utc) + timedelta(hours=1),
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        headers = {"Authorization": f"Bearer {token}"}

        def request_assets(_index):
            return TestClient(app).get("/assets", headers=headers).status_code

        with ThreadPoolExecutor(max_workers=8) as pool:
            statuses = list(pool.map(request_assets, range(16)))

        self.assertEqual(statuses, [200] * 16)


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestPublicEndpoints(unittest.TestCase):
    """Test that public endpoints don't require authentication."""

    def setUp(self):
        self.client = TestClient(app)

    def test_root_no_auth(self):
        """Test root endpoint works without auth."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)

    def test_health_no_auth(self):
        """Test health endpoint works without auth."""
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)

    def test_docs_no_auth(self):
        """Test docs endpoint works without auth."""
        response = self.client.get("/docs")
        self.assertEqual(response.status_code, 200)


if __name__ == "__main__":
    unittest.main()
