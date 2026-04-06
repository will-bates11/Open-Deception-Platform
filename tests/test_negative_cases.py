"""Negative test cases for the Open Deception Platform.

Covers:
- Invalid asset type deployment
- Deploy with port 0 or negative port
- Deploy duplicate port (port conflict detection)
- Remove non-existent asset
- API: POST /assets/deploy with invalid JSON body (missing type field)
- API: POST /assets/deploy with empty type string
- API: GET /assets/nonexistent-id (should return error)
- Auth: POST /auth/login with wrong password (should return 401)
- Auth: POST /auth/login with non-existent user (should return 401)
- API: Access protected endpoint with invalid JWT token (when DEV_MODE=false)
"""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.orchestrator import DeploymentError, Orchestrator

try:
    from fastapi.testclient import TestClient

    from api.app import app, get_current_user

    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False


async def _mock_admin_user():
    return {"username": "admin", "role": "admin", "_token": "mock-token"}


# ---------------------------------------------------------------------------
# Orchestrator negative cases
# ---------------------------------------------------------------------------


class TestInvalidAssetTypeDeployment(unittest.TestCase):
    """Test that deploying an invalid asset type raises DeploymentError."""

    def setUp(self):
        self.orchestrator = Orchestrator()

    def tearDown(self):
        self.orchestrator.shutdown()

    def test_invalid_type_raises_deployment_error(self):
        """Deploying a completely invalid type should raise DeploymentError."""
        with self.assertRaises(DeploymentError) as ctx:
            self.orchestrator.deploy_asset("nonexistent_type")
        self.assertIn("Invalid asset type", str(ctx.exception))

    def test_empty_type_raises_deployment_error(self):
        """Deploying with an empty string type should raise DeploymentError."""
        with self.assertRaises(DeploymentError) as ctx:
            self.orchestrator.deploy_asset("")
        self.assertIn("Invalid asset type", str(ctx.exception))

    def test_numeric_type_raises_deployment_error(self):
        """Deploying with a type that does not match any registered type should fail."""
        with self.assertRaises(DeploymentError):
            self.orchestrator.deploy_asset("12345")


class TestInvalidPortDeployment(unittest.TestCase):
    """Test deploying with invalid ports."""

    def setUp(self):
        self.orchestrator = Orchestrator()

    def tearDown(self):
        self.orchestrator.shutdown()

    def test_negative_port_fails(self):
        """Deploying with a negative port should fail."""
        with self.assertRaises((DeploymentError, OverflowError, OSError)):
            self.orchestrator.deploy_asset("http", {"port": -1, "host": "127.0.0.1"})

    def test_port_out_of_range_fails(self):
        """Deploying with a port above 65535 should fail."""
        with self.assertRaises((DeploymentError, OverflowError, OSError)):
            self.orchestrator.deploy_asset("http", {"port": 99999, "host": "127.0.0.1"})


class TestDuplicatePortDeployment(unittest.TestCase):
    """Test that deploying on a port already used by another asset raises DeploymentError."""

    def setUp(self):
        self.orchestrator = Orchestrator()

    def tearDown(self):
        self.orchestrator.shutdown()

    def test_duplicate_port_raises_deployment_error(self):
        """Two assets on the same port should raise DeploymentError."""
        # Register a fake asset occupying port 19800
        fake_id = "existing-neg-test"
        self.orchestrator.asset_manager.assets[fake_id] = {
            "id": fake_id,
            "type": "http",
            "status": "running",
            "config": {"port": 19800},
        }

        with self.assertRaises(DeploymentError) as ctx:
            self.orchestrator.deploy_asset("http", {"port": 19800, "host": "127.0.0.1"})

        self.assertIn("19800", str(ctx.exception))


class TestRemoveNonExistentAsset(unittest.TestCase):
    """Test removing an asset that does not exist."""

    def setUp(self):
        self.orchestrator = Orchestrator()

    def tearDown(self):
        self.orchestrator.shutdown()

    def test_remove_nonexistent_returns_not_found(self):
        """Removing a non-existent asset should return not_found status."""
        result = self.orchestrator.remove_asset("does-not-exist-999")
        self.assertEqual(result["status"], "not_found")
        self.assertEqual(result["id"], "does-not-exist-999")


# ---------------------------------------------------------------------------
# API negative cases
# ---------------------------------------------------------------------------


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestAPIDeployInvalidBody(unittest.TestCase):
    """Test API deploy endpoint with invalid request bodies."""

    def setUp(self):
        app.dependency_overrides[get_current_user] = _mock_admin_user
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()

    def test_deploy_missing_type_field(self):
        """POST /assets/deploy with missing 'type' field should return 422."""
        response = self.client.post("/assets/deploy", json={"config": {"port": 8080}})
        self.assertIn(response.status_code, [400, 422])

    def test_deploy_empty_type_string(self):
        """POST /assets/deploy with empty type string should return 400 or 422."""
        response = self.client.post("/assets/deploy", json={"type": ""})
        self.assertIn(response.status_code, [400, 422])

    def test_deploy_type_too_short(self):
        """POST /assets/deploy with a single-character type should return 422."""
        response = self.client.post("/assets/deploy", json={"type": "x"})
        self.assertIn(response.status_code, [400, 422])

    def test_deploy_type_with_special_chars(self):
        """POST /assets/deploy with special characters in type should return 422."""
        response = self.client.post("/assets/deploy", json={"type": "http!@#"})
        self.assertIn(response.status_code, [400, 422])

    def test_deploy_no_json_body(self):
        """POST /assets/deploy with no body at all should return 422."""
        response = self.client.post("/assets/deploy")
        self.assertIn(response.status_code, [400, 422])

    def test_deploy_empty_json_body(self):
        """POST /assets/deploy with empty JSON object should return 422."""
        response = self.client.post("/assets/deploy", json={})
        self.assertIn(response.status_code, [400, 422])


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestAPIGetNonExistentAsset(unittest.TestCase):
    """Test getting status of a non-existent asset via API."""

    def setUp(self):
        app.dependency_overrides[get_current_user] = _mock_admin_user
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()

    def test_get_nonexistent_asset_returns_error(self):
        """GET /assets/nonexistent-id should return a 500 (OrchestratorError)."""
        response = self.client.get("/assets/nonexistent-id-12345")
        # The endpoint catches OrchestratorError and returns 500
        self.assertEqual(response.status_code, 500)


# ---------------------------------------------------------------------------
# Auth negative cases
# ---------------------------------------------------------------------------


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestAuthNegativeCases(unittest.TestCase):
    """Test authentication failure scenarios."""

    def setUp(self):
        self.client = TestClient(app)

    def test_login_wrong_password_returns_401(self):
        """POST /auth/login with wrong password should return 401."""
        response = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "wrong_password_here"},
        )
        self.assertEqual(response.status_code, 401)
        data = response.json()
        self.assertIn("detail", data)

    def test_login_nonexistent_user_returns_401(self):
        """POST /auth/login with non-existent user should return 401."""
        response = self.client.post(
            "/auth/login",
            json={"username": "totally_fake_user", "password": "whatever"},
        )
        self.assertEqual(response.status_code, 401)

    def test_login_empty_username(self):
        """POST /auth/login with empty username should return 422."""
        response = self.client.post(
            "/auth/login",
            json={"username": "", "password": "admin123"},
        )
        self.assertIn(response.status_code, [400, 422])

    def test_login_empty_password(self):
        """POST /auth/login with empty password should return 422."""
        response = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": ""},
        )
        self.assertIn(response.status_code, [400, 422])


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestInvalidJWTTokenWhenDevModeOff(unittest.TestCase):
    """Test that invalid JWT tokens are rejected when DEV_MODE is false."""

    def setUp(self):
        app.dependency_overrides.clear()
        self.client = TestClient(app)

    def test_invalid_token_rejected_when_dev_mode_off(self):
        """With DEV_MODE=false, an invalid Bearer token should return 401."""
        with patch("api.app.DEV_MODE", False):
            response = self.client.get(
                "/assets",
                headers={"Authorization": "Bearer totally-invalid-token"},
            )
            self.assertEqual(response.status_code, 401)

    def test_no_token_rejected_when_dev_mode_off(self):
        """With DEV_MODE=false, no Bearer token should return 401."""
        with patch("api.app.DEV_MODE", False):
            response = self.client.get("/assets")
            self.assertEqual(response.status_code, 401)

    def test_dev_token_rejected_when_dev_mode_off(self):
        """With DEV_MODE=false, the dev-token should be rejected."""
        with patch("api.app.DEV_MODE", False):
            response = self.client.get(
                "/assets",
                headers={"Authorization": "Bearer dev-token"},
            )
            self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
