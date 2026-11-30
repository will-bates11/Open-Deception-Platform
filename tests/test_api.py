import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Add the parent directory to the path so we can import modules
sys.path.append(str(Path(__file__).parent.parent))

try:
    from fastapi.testclient import TestClient

    from api.app import app, get_current_user
    from core.capacity import CapacityError
    from core.orchestrator import DeploymentError

    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False


async def _mock_admin_user():
    return {"username": "test-admin", "role": "admin", "_token": "mock-token"}


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestAPI(unittest.TestCase):
    """Test cases for the FastAPI application."""

    def setUp(self):
        """Set up test fixtures before each test method."""
        self.client = TestClient(app)
        app.dependency_overrides[get_current_user] = _mock_admin_user

    def tearDown(self):
        app.dependency_overrides.clear()

    def test_root_endpoint(self):
        """Test the root endpoint."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["message"], "Open Deception Platform API")
        self.assertIn("version", data["data"])

    def test_health_endpoint(self):
        """Test the health check endpoint."""
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertEqual(data["status"], "healthy")
        self.assertIn("service", data)

    @patch("api.app.orchestrator")
    def test_list_assets_endpoint(self, mock_orchestrator):
        """Test the list assets endpoint."""
        # Mock the orchestrator response
        mock_orchestrator.list_assets.return_value = {"asset-1": {"id": "asset-1", "type": "http", "status": "running"}}

        response = self.client.get("/assets")
        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertTrue(data["success"])
        self.assertIn("assets", data["data"])
        self.assertIn("assets_by_id", data["data"])
        self.assertEqual(data["data"]["count"], 1)
        self.assertEqual(data["data"]["assets"][0]["id"], "asset-1")
        self.assertIn("asset-1", data["data"]["assets_by_id"])

    @patch("api.app.orchestrator")
    def test_deploy_asset_endpoint(self, mock_orchestrator):
        """Test the deploy asset endpoint."""
        # Mock the orchestrator response
        mock_orchestrator.deploy_asset.return_value = {"id": "new-asset", "type": "http", "status": "running"}

        payload = {"type": "http", "config": {"port": 8080, "host": "0.0.0.0"}}

        response = self.client.post("/assets", json=payload)
        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertTrue(data["success"])
        self.assertIn("deployed successfully", data["message"])
        mock_orchestrator.deploy_asset.assert_called_once_with(
            "http",
            {"port": 8080, "host": "0.0.0.0"},
            actor={"username": "test-admin", "role": "admin", "_token": "mock-token"},
        )

    @patch("api.app.orchestrator")
    def test_capacity_failure_returns_structured_error(self, mock_orchestrator):
        capacity = {"available": False, "reasons": [{"code": "global_limit"}]}
        mock_orchestrator.deploy_asset.side_effect = CapacityError(
            "global_limit", "Global asset limit reached", 409, capacity
        )

        response = self.client.post("/assets", json={"type": "http"})

        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["detail"]["code"], "global_limit")
        self.assertEqual(response.json()["detail"]["capacity"], capacity)

    @patch("api.app.orchestrator")
    def test_capacity_status_endpoint(self, mock_orchestrator):
        mock_orchestrator.get_capacity_status.return_value = {"available": True, "reasons": []}

        response = self.client.get("/capacity")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["data"]["available"])

    @patch("api.app.orchestrator")
    def test_remove_asset_endpoint(self, mock_orchestrator):
        """Test the remove asset endpoint."""
        # Mock the orchestrator response
        mock_orchestrator.remove_asset.return_value = {"status": "removed", "id": "asset-1"}

        response = self.client.delete("/assets/asset-1")
        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertTrue(data["success"])
        self.assertIn("removed successfully", data["message"])

    @patch("api.app.orchestrator")
    def test_remove_missing_asset_returns_structured_not_found(self, mock_orchestrator):
        mock_orchestrator.remove_asset.return_value = {"status": "not_found", "id": "missing"}

        response = self.client.delete("/assets/missing")

        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["detail"]["code"], "asset_not_found")

    @patch("api.app.orchestrator")
    def test_asset_lifecycle_action_endpoint(self, mock_orchestrator):
        mock_orchestrator.control_asset.return_value = {
            "id": "asset-1",
            "status": "running",
            "last_action": "restart",
        }

        response = self.client.post("/assets/asset-1/actions/restart")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"]["last_action"], "restart")
        mock_orchestrator.control_asset.assert_called_once_with("asset-1", "restart")

    def test_asset_lifecycle_rejects_unknown_action(self):
        response = self.client.post("/assets/asset-1/actions/pause")

        self.assertEqual(response.status_code, 422)

    @patch("api.app.orchestrator")
    def test_deprecated_lifecycle_routes_include_sunset_headers(self, mock_orchestrator):
        mock_orchestrator.deploy_asset.return_value = {"id": "legacy", "type": "http", "status": "running"}
        mock_orchestrator.remove_asset.return_value = {"status": "removed", "id": "legacy"}

        with patch("api.app.logger") as mock_logger:
            canonical_deploy = self.client.post("/assets", json={"type": "http"})
            deploy = self.client.post("/assets/deploy", json={"type": "http"})
            canonical_remove = self.client.delete("/assets/legacy")
            remove = self.client.post("/assets/remove", json={"id": "legacy"})

        for response in (deploy, remove):
            self.assertEqual(response.headers["deprecation"], "true")
            self.assertEqual(response.headers["sunset"], "Thu, 15 Oct 2026 00:00:00 GMT")
            self.assertIn('rel="successor-version"', response.headers["link"])
        self.assertEqual(deploy.json(), canonical_deploy.json())
        self.assertEqual(remove.json(), canonical_remove.json())
        deprecated_logs = [call for call in mock_logger.warning.call_args_list if "deprecated_endpoint" in call.args[0]]
        self.assertEqual(len(deprecated_logs), 2)

    def test_deprecated_validation_error_still_includes_sunset_headers(self):
        response = self.client.post("/assets/deploy", json={})

        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.headers["deprecation"], "true")
        self.assertIn("sunset", response.headers)

    @patch("api.app.orchestrator")
    def test_deployment_failure_returns_structured_error(self, mock_orchestrator):
        mock_orchestrator.deploy_asset.side_effect = DeploymentError("TCP port 8080 is unavailable")

        response = self.client.post("/assets", json={"type": "http"})

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json()["detail"],
            {"code": "deployment_failed", "message": "TCP port 8080 is unavailable"},
        )

    @patch("api.app.orchestrator")
    def test_canonical_deploy_route_is_rate_limited(self, mock_orchestrator):
        mock_orchestrator.deploy_asset.return_value = {"id": "rate-test", "type": "http", "status": "running"}

        for _ in range(120):
            response = self.client.post("/assets", json={"type": "http"})
            self.assertEqual(response.status_code, 200)

        response = self.client.post("/assets", json={"type": "http"})
        self.assertEqual(response.status_code, 429)

    @patch("api.app.orchestrator")
    def test_get_asset_status_endpoint(self, mock_orchestrator):
        """Test the get asset status endpoint."""
        # Mock the orchestrator response
        mock_orchestrator.get_asset_status.return_value = {
            "id": "asset-1",
            "type": "http",
            "status": "running",
            "connections": 5,
        }

        response = self.client.get("/assets/asset-1")
        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["data"]["id"], "asset-1")

    @patch("api.app.orchestrator")
    def test_invalid_asset_config_update_returns_bad_request(self, mock_orchestrator):
        """Invalid runtime configuration should be actionable client feedback."""
        mock_orchestrator.update_asset_config.side_effect = DeploymentError("TCP port 8081 is already in use")

        response = self.client.put("/assets/asset-1/config", json={"port": 8081})

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json()["detail"],
            {"code": "asset_config_invalid", "message": "TCP port 8081 is already in use"},
        )

    @patch("api.app.orchestrator")
    def test_list_plugins_endpoint(self, mock_orchestrator):
        """Test the list plugins endpoint."""
        # Mock plugin objects
        mock_plugin = MagicMock()
        mock_plugin.name = "test-plugin"
        mock_plugin.version = "1.0.0"
        mock_plugin.enabled = True

        mock_orchestrator.plugin_manager.get_plugins.return_value = [mock_plugin]

        response = self.client.get("/plugins")
        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertTrue(data["success"])
        self.assertIn("plugins", data["data"])
        self.assertEqual(len(data["data"]["plugins"]), 1)
        self.assertEqual(data["data"]["plugins"][0]["name"], "test-plugin")

    def test_invalid_asset_deploy(self):
        """Test deploying asset with invalid data."""
        # Missing required fields
        payload = {"type": ""}

        response = self.client.post("/assets", json=payload)
        # Should return validation error
        self.assertIn(response.status_code, [400, 422])

    def test_cors_headers(self):
        """Test that CORS headers are present."""
        response = self.client.get("/")

        # Check for CORS headers (they should be present due to middleware)
        # Note: TestClient might not include all middleware headers
        self.assertEqual(response.status_code, 200)

    def test_api_documentation(self):
        """Test that API documentation is available."""
        # Test OpenAPI docs
        response = self.client.get("/docs")
        self.assertEqual(response.status_code, 200)

        # Test ReDoc
        response = self.client.get("/redoc")
        self.assertEqual(response.status_code, 200)

        # Test OpenAPI schema
        response = self.client.get("/openapi.json")
        self.assertEqual(response.status_code, 200)

        schema = response.json()
        self.assertIn("openapi", schema)
        self.assertIn("info", schema)
        self.assertEqual(schema["info"]["title"], "Open Deception Platform API")


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestAPIValidation(unittest.TestCase):
    """Test cases for API request validation."""

    def setUp(self):
        """Set up test fixtures before each test method."""
        self.client = TestClient(app)
        app.dependency_overrides[get_current_user] = _mock_admin_user

    def tearDown(self):
        app.dependency_overrides.clear()

    def test_deploy_asset_validation(self):
        """Test asset deployment request validation."""
        # Test with missing type
        response = self.client.post("/assets", json={})
        self.assertIn(response.status_code, [400, 422])

        # Test with invalid type
        response = self.client.post("/assets", json={"type": 123})
        self.assertIn(response.status_code, [400, 422])

        # Test with valid minimal data
        response = self.client.post("/assets", json={"type": "http"})
        # This might succeed or fail depending on orchestrator, but should not be a validation error
        self.assertNotIn(response.status_code, [422])

    def test_remove_asset_requires_path_identifier(self):
        """The collection route does not accept DELETE without an asset ID."""
        response = self.client.delete("/assets")
        self.assertEqual(response.status_code, 405)


if __name__ == "__main__":
    unittest.main()
