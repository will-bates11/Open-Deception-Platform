"""Tests for authentication and security features (Slice 2)."""

import sys
import unittest
from pathlib import Path

# Add the parent directory to the path so we can import modules
sys.path.append(str(Path(__file__).parent.parent))

try:
    from fastapi.testclient import TestClient

    from api.app import USER_STORE, app

    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestAuthLogin(unittest.TestCase):
    """Test cases for the POST /auth/login endpoint."""

    def setUp(self):
        self.client = TestClient(app)

    def test_login_valid_admin(self):
        """Test login with valid admin credentials returns a JWT token."""
        response = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin123"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("access_token", data)
        self.assertEqual(data["token_type"], "bearer")
        # Token should be a non-empty string
        self.assertTrue(len(data["access_token"]) > 0)

    def test_login_valid_viewer(self):
        """Test login with valid viewer credentials returns a JWT token."""
        response = self.client.post(
            "/auth/login",
            json={"username": "viewer", "password": "viewer123"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("access_token", data)
        self.assertEqual(data["token_type"], "bearer")

    def test_login_invalid_password(self):
        """Test login with wrong password returns 401."""
        response = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "wrongpassword"},
        )
        self.assertEqual(response.status_code, 401)
        data = response.json()
        self.assertIn("detail", data)

    def test_login_invalid_username(self):
        """Test login with nonexistent username returns 401."""
        response = self.client.post(
            "/auth/login",
            json={"username": "nonexistent", "password": "password"},
        )
        self.assertEqual(response.status_code, 401)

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


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestJWTAuth(unittest.TestCase):
    """Test cases for JWT token validation in protected endpoints."""

    def setUp(self):
        self.client = TestClient(app)

    def test_valid_jwt_token_accepted(self):
        """Test that a valid JWT token is accepted for protected endpoints."""
        # Get a token via login
        login_resp = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin123"},
        )
        token = login_resp.json()["access_token"]

        # Use the token to access a protected endpoint
        response = self.client.get(
            "/assets",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200)

    def test_invalid_jwt_token_rejected(self):
        """Test that an invalid JWT token is rejected."""
        response = self.client.get(
            "/assets",
            headers={"Authorization": "Bearer invalid-token-here"},
        )
        self.assertEqual(response.status_code, 401)

    def test_expired_token_rejected(self):
        """Test that an expired token is rejected."""
        # Create a token with negative expiry (already expired)
        from datetime import datetime, timedelta, timezone

        from jose import jwt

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

        from jose import jwt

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


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestDevModeAuth(unittest.TestCase):
    """Test cases for dev mode authentication behavior."""

    def setUp(self):
        self.client = TestClient(app)

    def test_unauthenticated_access_allowed_in_dev_mode(self):
        """Test that unauthenticated access is allowed when DEV_MODE is true (default)."""
        # DEV_MODE defaults to true, so this should work
        response = self.client.get("/assets")
        self.assertEqual(response.status_code, 200)

    def test_dev_token_accepted_in_dev_mode(self):
        """Test that 'dev-token' is accepted when DEV_MODE is true."""
        response = self.client.get(
            "/assets",
            headers={"Authorization": "Bearer dev-token"},
        )
        self.assertEqual(response.status_code, 200)

    def test_endpoints_work_without_auth_in_dev_mode(self):
        """Test that all major endpoints work without auth in dev mode."""
        # These should all succeed without authentication in dev mode
        endpoints = [
            ("/", "GET"),
            ("/health", "GET"),
            ("/assets", "GET"),
            ("/alerts", "GET"),
            ("/plugins", "GET"),
        ]
        for path, method in endpoints:
            if method == "GET":
                response = self.client.get(path)
            self.assertEqual(
                response.status_code,
                200,
                f"Endpoint {method} {path} failed with status {response.status_code}",
            )


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestLoginResponseModel(unittest.TestCase):
    """Test the LoginResponse Pydantic model shape."""

    def setUp(self):
        self.client = TestClient(app)

    def test_login_response_shape(self):
        """Test that login response matches LoginResponse model."""
        response = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin123"},
        )
        data = response.json()
        # Should have exactly access_token and token_type
        self.assertIn("access_token", data)
        self.assertIn("token_type", data)
        self.assertEqual(data["token_type"], "bearer")
        # access_token should be a string
        self.assertIsInstance(data["access_token"], str)


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestUserStore(unittest.TestCase):
    """Test that the user store is properly configured."""

    def test_user_store_has_admin(self):
        """Test that the user store contains the admin user."""
        self.assertIn("admin", USER_STORE)
        self.assertEqual(USER_STORE["admin"]["role"], "admin")

    def test_user_store_has_viewer(self):
        """Test that the user store contains the viewer user."""
        self.assertIn("viewer", USER_STORE)
        self.assertEqual(USER_STORE["viewer"]["role"], "viewer")

    def test_passwords_are_hashed(self):
        """Test that passwords in the user store are bcrypt hashes, not plain text."""
        for username, user_data in USER_STORE.items():
            password_hash = user_data["password_hash"]
            self.assertTrue(
                password_hash.startswith("$2b$") or password_hash.startswith("$2a$"),
                f"Password for {username} does not appear to be a bcrypt hash",
            )


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestEndToEndAuthFlow(unittest.TestCase):
    """Test the full authentication flow: login -> use token -> access resources."""

    def setUp(self):
        self.client = TestClient(app)

    def test_full_auth_flow(self):
        """Test: login -> get token -> access protected endpoint."""
        # Step 1: Login
        login_resp = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin123"},
        )
        self.assertEqual(login_resp.status_code, 200)
        token = login_resp.json()["access_token"]

        # Step 2: Use token to access protected endpoints
        headers = {"Authorization": f"Bearer {token}"}

        # Test /assets
        resp = self.client.get("/assets", headers=headers)
        self.assertEqual(resp.status_code, 200)

        # Test /alerts
        resp = self.client.get("/alerts", headers=headers)
        self.assertEqual(resp.status_code, 200)

        # Test /plugins
        resp = self.client.get("/plugins", headers=headers)
        self.assertEqual(resp.status_code, 200)

    def test_login_returns_token_with_correct_claims(self):
        """Test that the JWT token from login contains expected claims."""
        from jose import jwt

        from api.auth import ALGORITHM, SECRET_KEY

        login_resp = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin123"},
        )
        token = login_resp.json()["access_token"]

        # Decode and verify claims
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        self.assertEqual(payload["sub"], "admin")
        self.assertEqual(payload["role"], "admin")
        self.assertIn("exp", payload)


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
