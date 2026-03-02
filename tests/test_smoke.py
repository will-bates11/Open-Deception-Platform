"""Smoke tests that exercise the main entrypoints without external services."""

import sys
import unittest
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent))

from core.orchestrator import Orchestrator
from honeypots.factory import HoneypotFactory


class TestSmoke(unittest.TestCase):
    """Smoke tests for core platform functionality."""

    def test_orchestrator_full_lifecycle(self):
        """Deploy an HTTP honeypot, check status, then remove it."""
        orch = Orchestrator()

        # Deploy
        result = orch.deploy_asset("http", {"port": 19999, "host": "127.0.0.1"})
        asset_id = result["id"]
        self.assertEqual(result["status"], "running")

        # Verify it appears in listings
        assets = orch.list_assets()
        self.assertIn(asset_id, assets)

        # Get status
        status = orch.get_asset_status(asset_id)
        self.assertEqual(status["type"], "http")

        # Remove
        removal = orch.remove_asset(asset_id)
        self.assertEqual(removal["status"], "removed")

        # Verify gone
        assets = orch.list_assets()
        self.assertNotIn(asset_id, assets)

    def test_factory_creates_and_cleans_up_all_types(self):
        """Ensure every registered honeypot type can be instantiated and cleaned up."""
        factory = HoneypotFactory()
        created_ids = []

        for htype in factory._honeypot_classes:
            config = {
                "id": f"smoke-{htype}",
                "type": htype,
                "port": 29000 + len(created_ids),
                "host": "127.0.0.1",
            }
            hp = factory.create_honeypot(config)
            self.assertIsNotNone(hp, f"Factory returned None for {htype}")
            created_ids.append(config["id"])

        self.assertEqual(len(created_ids), len(factory._honeypot_classes))

        # Cleanup all
        factory.cleanup()
        self.assertEqual(len(factory.get_all_honeypots()), 0)

    def test_api_root_returns_version(self):
        """Smoke test: API root endpoint returns version info."""
        try:
            from fastapi.testclient import TestClient

            from api.app import app
        except ImportError:
            self.skipTest("FastAPI not available")

        client = TestClient(app)
        resp = client.get("/")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertTrue(data["success"])
        self.assertIn("version", data["data"])

    def test_api_health(self):
        """Smoke test: health endpoint returns healthy."""
        try:
            from fastapi.testclient import TestClient

            from api.app import app
        except ImportError:
            self.skipTest("FastAPI not available")

        client = TestClient(app)
        resp = client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "healthy")


if __name__ == "__main__":
    unittest.main()
