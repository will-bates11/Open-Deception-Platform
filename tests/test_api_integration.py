"""API integration tests with real orchestrator (not mocked).

Tests the full deploy -> list -> status -> remove lifecycle, alerts
after deployment, and authentication flow using actual FastAPI TestClient
and the real orchestrator instance.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from fastapi.testclient import TestClient

    from api.app import app, orchestrator

    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestFullDeployLifecycle(unittest.TestCase):
    """Test full deploy -> list -> status -> remove lifecycle via API."""

    def setUp(self):
        self._client_ctx = TestClient(app)
        self.client = self._client_ctx.__enter__()
        login_resp = self.client.post("/auth/login", json={"username": "admin", "password": "admin123"})
        self.auth_headers = {"Authorization": f"Bearer {login_resp.json().get('access_token', '')}"}
        self._deployed_ids = []

    def tearDown(self):
        """Clean up any deployed assets after each test."""
        for asset_id in self._deployed_ids:
            try:
                self.client.post("/assets/remove", json={"id": asset_id}, headers=self.auth_headers)
            except Exception:
                pass
        # Also clean up via orchestrator directly
        try:
            assets = orchestrator.list_assets()
            if isinstance(assets, dict):
                for asset_id in list(assets.keys()):
                    try:
                        orchestrator.remove_asset(asset_id)
                    except Exception:
                        pass
        except Exception:
            pass
        self._client_ctx.__exit__(None, None, None)

    def test_deploy_list_status_remove_lifecycle(self):
        """Test the complete lifecycle: deploy -> list -> status -> remove."""
        # Step 1: Deploy an HTTP honeypot on a unique high port
        deploy_resp = self.client.post(
            "/assets/deploy",
            json={"type": "http", "config": {"port": 19200, "host": "127.0.0.1"}},
            headers=self.auth_headers,
        )
        self.assertEqual(deploy_resp.status_code, 200, deploy_resp.text)
        deploy_data = deploy_resp.json()
        self.assertTrue(deploy_data["success"])
        asset_id = deploy_data["data"]["id"]
        self._deployed_ids.append(asset_id)
        self.assertEqual(deploy_data["data"]["status"], "running")

        # Step 2: List assets, the deployed asset should appear
        list_resp = self.client.get("/assets", headers=self.auth_headers)
        self.assertEqual(list_resp.status_code, 200)
        list_data = list_resp.json()
        self.assertTrue(list_data["success"])
        self.assertGreaterEqual(list_data["data"]["count"], 1)

        asset_ids = [a["id"] for a in list_data["data"]["assets"]]
        self.assertIn(asset_id, asset_ids)

        # Step 3: Get status of the specific asset
        status_resp = self.client.get(f"/assets/{asset_id}", headers=self.auth_headers)
        self.assertEqual(status_resp.status_code, 200)
        status_data = status_resp.json()
        self.assertTrue(status_data["success"])
        self.assertEqual(status_data["data"]["type"], "http")

        # Step 4: Remove the asset
        remove_resp = self.client.post("/assets/remove", json={"id": asset_id}, headers=self.auth_headers)
        self.assertEqual(remove_resp.status_code, 200)
        remove_data = remove_resp.json()
        self.assertTrue(remove_data["success"])
        self.assertEqual(remove_data["data"]["status"], "removed")

        # Step 5: Verify asset is gone from list
        list_resp2 = self.client.get("/assets", headers=self.auth_headers)
        list_data2 = list_resp2.json()
        asset_ids2 = [a["id"] for a in list_data2["data"]["assets"]]
        self.assertNotIn(asset_id, asset_ids2)

    def test_deploy_ssh_lifecycle(self):
        """Test deploy/remove lifecycle for SSH honeypot."""
        deploy_resp = self.client.post(
            "/assets/deploy",
            json={"type": "ssh", "config": {"port": 19201, "host": "127.0.0.1"}},
            headers=self.auth_headers,
        )
        self.assertEqual(deploy_resp.status_code, 200, deploy_resp.text)
        asset_id = deploy_resp.json()["data"]["id"]
        self._deployed_ids.append(asset_id)

        # Verify it's listed
        list_resp = self.client.get("/assets", headers=self.auth_headers)
        asset_ids = [a["id"] for a in list_resp.json()["data"]["assets"]]
        self.assertIn(asset_id, asset_ids)

        # Remove it
        remove_resp = self.client.post("/assets/remove", json={"id": asset_id}, headers=self.auth_headers)
        self.assertEqual(remove_resp.status_code, 200)


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestAlertsAfterDeployment(unittest.TestCase):
    """Test that /alerts returns events after a honeypot is deployed."""

    def setUp(self):
        self._client_ctx = TestClient(app)
        self.client = self._client_ctx.__enter__()
        login_resp = self.client.post("/auth/login", json={"username": "admin", "password": "admin123"})
        self.auth_headers = {"Authorization": f"Bearer {login_resp.json().get('access_token', '')}"}
        self._deployed_ids = []

    def tearDown(self):
        for asset_id in self._deployed_ids:
            try:
                self.client.post("/assets/remove", json={"id": asset_id}, headers=self.auth_headers)
            except Exception:
                pass
        try:
            assets = orchestrator.list_assets()
            if isinstance(assets, dict):
                for asset_id in list(assets.keys()):
                    try:
                        orchestrator.remove_asset(asset_id)
                    except Exception:
                        pass
        except Exception:
            pass
        self._client_ctx.__exit__(None, None, None)

    def test_alerts_endpoint_after_deploy(self):
        """Deploying a honeypot should produce events visible in /alerts."""
        # Deploy a honeypot (its start will emit events via log_event -> EventBus)
        deploy_resp = self.client.post(
            "/assets/deploy",
            json={"type": "http", "config": {"port": 19210, "host": "127.0.0.1"}},
            headers=self.auth_headers,
        )
        self.assertEqual(deploy_resp.status_code, 200, deploy_resp.text)
        asset_id = deploy_resp.json()["data"]["id"]
        self._deployed_ids.append(asset_id)

        # Query the alerts endpoint
        alerts_resp = self.client.get("/alerts", headers=self.auth_headers)
        self.assertEqual(alerts_resp.status_code, 200)
        alerts_data = alerts_resp.json()
        self.assertTrue(alerts_data["success"])

        # The event bus should have at least one event from the honeypot starting
        # (honeypot_started event is emitted by HTTPHoneypot.start())
        self.assertGreaterEqual(alerts_data["data"]["total"], 1)

    def test_alerts_endpoint_returns_correct_shape(self):
        """The /alerts response should contain alerts, count, and total."""
        alerts_resp = self.client.get("/alerts", headers=self.auth_headers)
        self.assertEqual(alerts_resp.status_code, 200)
        data = alerts_resp.json()
        self.assertIn("alerts", data["data"])
        self.assertIn("count", data["data"])
        self.assertIn("total", data["data"])


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestAuthFlowIntegration(unittest.TestCase):
    """Test end-to-end authentication flow with real orchestrator."""

    def setUp(self):
        self._client_ctx = TestClient(app)
        self.client = self._client_ctx.__enter__()

    def tearDown(self):
        self._client_ctx.__exit__(None, None, None)

    def test_login_returns_valid_jwt_for_subsequent_requests(self):
        """Login should return a JWT token usable for protected endpoints."""
        # Step 1: Login as admin
        login_resp = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin123"},
        )
        self.assertEqual(login_resp.status_code, 200)
        token = login_resp.json()["access_token"]
        self.assertTrue(len(token) > 0)

        # Step 2: Use the token for /assets
        headers = {"Authorization": f"Bearer {token}"}
        assets_resp = self.client.get("/assets", headers=headers)
        self.assertEqual(assets_resp.status_code, 200)

        # Step 3: Use the token for /alerts
        alerts_resp = self.client.get("/alerts", headers=headers)
        self.assertEqual(alerts_resp.status_code, 200)

        # Step 4: Use the token for /plugins
        plugins_resp = self.client.get("/plugins", headers=headers)
        self.assertEqual(plugins_resp.status_code, 200)

    def test_viewer_login_and_access(self):
        """Viewer role should also be able to log in and access endpoints."""
        login_resp = self.client.post(
            "/auth/login",
            json={"username": "viewer", "password": "viewer123"},
        )
        self.assertEqual(login_resp.status_code, 200)
        token = login_resp.json()["access_token"]

        headers = {"Authorization": f"Bearer {token}"}
        resp = self.client.get("/assets", headers=headers)
        self.assertEqual(resp.status_code, 200)

    def test_jwt_token_has_correct_claims(self):
        """The JWT returned by login should contain sub, role, and exp claims."""
        from jose import jwt

        from api.auth import ALGORITHM, SECRET_KEY

        login_resp = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin123"},
        )
        token = login_resp.json()["access_token"]
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

        self.assertEqual(payload["sub"], "admin")
        self.assertEqual(payload["role"], "admin")
        self.assertIn("exp", payload)


if __name__ == "__main__":
    unittest.main()
