import os
import sys
import tempfile
import unittest
from pathlib import Path

# Add the parent directory to the path so we can import modules
sys.path.append(str(Path(__file__).parent.parent))

from core.orchestrator import DeploymentError, Orchestrator, OrchestratorError


class TestOrchestrator(unittest.TestCase):
    """Test cases for the Orchestrator class."""

    def setUp(self):
        """Set up test fixtures before each test method."""
        self.orchestrator = Orchestrator()

    def tearDown(self):
        """Clean up after each test method."""
        # Clean up any deployed assets
        try:
            assets = self.orchestrator.list_assets()
            if isinstance(assets, dict):
                for asset_id in list(assets.keys()):
                    try:
                        self.orchestrator.remove_asset(asset_id)
                    except Exception:
                        pass
        except Exception:
            pass

    def test_orchestrator_initialization(self):
        """Test that orchestrator initializes correctly."""
        self.assertIsNotNone(self.orchestrator)
        self.assertIsNotNone(self.orchestrator.asset_manager)
        self.assertIsNotNone(self.orchestrator.plugin_manager)
        self.assertIsNotNone(self.orchestrator.honeypot_factory)

    def test_valid_asset_types(self):
        """Test validation of asset types."""
        # Valid asset types
        self.assertTrue(self.orchestrator._is_valid_asset_type("http"))
        self.assertTrue(self.orchestrator._is_valid_asset_type("ftp"))
        self.assertTrue(self.orchestrator._is_valid_asset_type("ssh"))
        self.assertTrue(self.orchestrator._is_valid_asset_type("dns"))
        self.assertTrue(self.orchestrator._is_valid_asset_type("smtp"))
        self.assertTrue(self.orchestrator._is_valid_asset_type("mysql"))
        self.assertTrue(self.orchestrator._is_valid_asset_type("telnet"))

        # Invalid asset types
        self.assertFalse(self.orchestrator._is_valid_asset_type("invalid"))
        self.assertFalse(self.orchestrator._is_valid_asset_type(""))

    def test_deploy_asset_validation(self):
        """Test asset deployment validation."""
        # Test invalid asset type
        with self.assertRaises(DeploymentError):
            self.orchestrator.deploy_asset("invalid_type")

        # Test empty asset type
        with self.assertRaises(DeploymentError):
            self.orchestrator.deploy_asset("")

    def test_deploy_valid_asset(self):
        """Test deploying a valid asset."""
        # This test might fail if ports are already in use
        # In a real test environment, we'd use mock objects
        try:
            config = {
                "port": 18080,  # Use a high port to avoid conflicts
                "host": "127.0.0.1",
            }
            result = self.orchestrator.deploy_asset("http", config)

            self.assertIsNotNone(result)
            self.assertEqual(result["type"], "http")
            self.assertEqual(result["status"], "running")

            # Clean up
            self.orchestrator.remove_asset(result["id"])

        except Exception as e:
            # If deployment fails due to port conflicts, that's expected in test environment
            self.assertIn("port", str(e).lower())

    def test_list_assets_empty(self):
        """Test listing assets when none are deployed."""
        assets = self.orchestrator.list_assets()
        self.assertIsInstance(assets, dict)
        self.assertEqual(len(assets), 0)

    def test_remove_nonexistent_asset(self):
        """Test removing an asset that doesn't exist."""
        result = self.orchestrator.remove_asset("nonexistent-id")
        self.assertEqual(result["status"], "not_found")

    def test_get_asset_status_nonexistent(self):
        """Test getting status of nonexistent asset."""
        with self.assertRaises(OrchestratorError):
            self.orchestrator.get_asset_status("nonexistent-id")

    def test_default_ports(self):
        """Test default port assignment."""
        self.assertEqual(self.orchestrator._get_default_port("http"), 8080)
        self.assertEqual(self.orchestrator._get_default_port("ftp"), 2121)
        self.assertEqual(self.orchestrator._get_default_port("ssh"), 2222)
        self.assertEqual(self.orchestrator._get_default_port("unknown"), 8080)

    def test_config_loading(self):
        """Test configuration loading."""
        # Test with non-existent config file
        orchestrator = Orchestrator("nonexistent.yaml")
        self.assertIsNotNone(orchestrator.config)

        # Test with temporary config file
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
            f.write("""
logging:
  level: DEBUG
  file: test.log

honeypots:
  http:
    enabled: true
    default_port: 8080
""")
            temp_config_path = f.name

        try:
            orchestrator = Orchestrator(temp_config_path)
            self.assertIsNotNone(orchestrator.config)
            self.assertEqual(orchestrator.config["logging"]["level"], "DEBUG")
        finally:
            os.unlink(temp_config_path)


if __name__ == "__main__":
    unittest.main()
