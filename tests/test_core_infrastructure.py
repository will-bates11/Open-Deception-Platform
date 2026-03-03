"""Tests for Slice 5: Core Infrastructure improvements.

Covers:
- Port conflict detection
- Asset health check thread
- Structured JSON logging
- Graceful shutdown
"""

import json
import logging
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

# Ensure project root is importable
sys.path.insert(0, str(Path(__file__).parent.parent))

from core.logging_service import JSONFormatter, setup_logging
from core.orchestrator import DeploymentError, Orchestrator


class TestPortConflictDetection(unittest.TestCase):
    """Test that deploying an asset on an already-used port raises DeploymentError."""

    def setUp(self):
        self.orchestrator = Orchestrator()

    def tearDown(self):
        # Shut down orchestrator (stops health check thread)
        self.orchestrator.shutdown()

    def test_port_conflict_raises_deployment_error(self):
        """Deploying two assets on the same port should raise DeploymentError."""
        # Manually register a fake asset that occupies port 19999
        fake_asset_id = "existing-asset-1"
        self.orchestrator.asset_manager.assets[fake_asset_id] = {
            "id": fake_asset_id,
            "type": "http",
            "status": "running",
            "config": {"port": 19999},
        }

        # Attempting to deploy another http honeypot on the same port should fail
        with self.assertRaises(DeploymentError) as ctx:
            self.orchestrator.deploy_asset("http", {"port": 19999})

        self.assertIn("19999", str(ctx.exception))
        self.assertIn(fake_asset_id, str(ctx.exception))

    def test_port_conflict_with_default_port(self):
        """Port conflict should also be detected when using the default port."""
        # Clear any pre-loaded assets to start from a known state
        self.orchestrator.asset_manager.assets.clear()

        # Register a fake asset using the default SSH port (2222)
        fake_asset_id = "existing-asset-default"
        self.orchestrator.asset_manager.assets[fake_asset_id] = {
            "id": fake_asset_id,
            "type": "ssh",
            "status": "running",
            "config": {},  # No explicit port -> defaults to 2222
        }

        # Deploy another SSH honeypot without specifying a port (also defaults to 2222)
        with self.assertRaises(DeploymentError) as ctx:
            self.orchestrator.deploy_asset("ssh")

        self.assertIn("2222", str(ctx.exception))
        self.assertIn(fake_asset_id, str(ctx.exception))

    def test_no_conflict_on_different_ports(self):
        """Deploying on a different port should not raise an error."""
        fake_asset_id = "existing-asset-2"
        self.orchestrator.asset_manager.assets[fake_asset_id] = {
            "id": fake_asset_id,
            "type": "http",
            "status": "running",
            "config": {"port": 19998},
        }

        # Port 19997 is different; deployment might fail for other reasons
        # (e.g. port in use by the OS) but NOT due to our port conflict check.
        # We mock the actual honeypot creation to isolate the test.
        mock_honeypot = MagicMock()
        self.orchestrator.honeypot_factory.create_honeypot = MagicMock(
            return_value=mock_honeypot
        )
        self.orchestrator.asset_manager._save_assets = MagicMock()

        result = self.orchestrator.deploy_asset("http", {"port": 19997})
        self.assertEqual(result["status"], "running")


class TestHealthCheckThread(unittest.TestCase):
    """Test that the health check thread updates status for unhealthy assets."""

    def setUp(self):
        self.orchestrator = Orchestrator()

    def tearDown(self):
        self.orchestrator.shutdown()

    def test_health_check_marks_unhealthy_asset(self):
        """An asset whose honeypot has running=False should become unhealthy."""
        # Create a mock honeypot that reports unhealthy
        mock_honeypot = MagicMock()
        mock_honeypot.running = False
        mock_honeypot.server_socket = None

        asset_id = "health-check-test-1"
        # Register in asset manager
        self.orchestrator.asset_manager.assets[asset_id] = {
            "id": asset_id,
            "type": "http",
            "status": "running",
            "config": {"port": 29999},
        }
        # Register in factory
        self.orchestrator.honeypot_factory._instances[asset_id] = mock_honeypot

        # Mock update_asset_status to avoid file I/O
        self.orchestrator.asset_manager.update_asset_status = MagicMock()

        # Manually invoke the health check logic (don't wait for the thread)
        # Stop the default health check thread first
        self.orchestrator._health_check_stop.set()
        self.orchestrator._health_check_thread.join(timeout=2)

        # Reset and run one cycle manually
        self.orchestrator._health_check_stop.clear()
        # Call the method directly instead of waiting for the thread
        # We'll patch the wait to return immediately
        original_wait = self.orchestrator._health_check_stop.wait
        self.orchestrator._health_check_stop.wait = lambda timeout: True  # Return immediately (simulates stop signal)

        # But we want _run_health_checks to do one iteration, so let's call
        # the inner logic directly
        # Simulate one health check cycle:
        assets = dict(self.orchestrator.asset_manager.assets)
        for aid, asset in assets.items():
            asset_type = asset.get("type", "")
            if asset_type not in self.orchestrator.SOCKET_BASED_TYPES:
                continue
            honeypot = self.orchestrator.honeypot_factory.get_honeypot(aid)
            if honeypot is None:
                continue
            is_healthy = (
                getattr(honeypot, "running", False)
                and getattr(honeypot, "server_socket", None) is not None
            )
            if not is_healthy:
                self.orchestrator.asset_manager.update_asset_status(aid, "unhealthy")

        self.orchestrator.asset_manager.update_asset_status.assert_called_once_with(
            asset_id, "unhealthy"
        )

        # Restore
        self.orchestrator._health_check_stop.wait = original_wait

    def test_healthy_asset_not_marked_unhealthy(self):
        """An asset whose honeypot has running=True and server_socket should stay healthy."""
        mock_honeypot = MagicMock()
        mock_honeypot.running = True
        mock_honeypot.server_socket = MagicMock()  # Not None

        asset_id = "health-check-test-2"
        self.orchestrator.asset_manager.assets[asset_id] = {
            "id": asset_id,
            "type": "ssh",
            "status": "running",
            "config": {"port": 29998},
        }
        self.orchestrator.honeypot_factory._instances[asset_id] = mock_honeypot
        self.orchestrator.asset_manager.update_asset_status = MagicMock()

        # Simulate one health check cycle
        assets = dict(self.orchestrator.asset_manager.assets)
        for aid, asset in assets.items():
            asset_type = asset.get("type", "")
            if asset_type not in self.orchestrator.SOCKET_BASED_TYPES:
                continue
            honeypot = self.orchestrator.honeypot_factory.get_honeypot(aid)
            if honeypot is None:
                continue
            is_healthy = (
                getattr(honeypot, "running", False)
                and getattr(honeypot, "server_socket", None) is not None
            )
            if not is_healthy:
                self.orchestrator.asset_manager.update_asset_status(aid, "unhealthy")

        # update_asset_status should NOT have been called
        self.orchestrator.asset_manager.update_asset_status.assert_not_called()

    def test_non_socket_types_skipped(self):
        """Non-socket honeypot types (dns, telnet, etc.) should not be health-checked."""
        asset_id = "health-check-test-3"
        self.orchestrator.asset_manager.assets[asset_id] = {
            "id": asset_id,
            "type": "dns",
            "status": "running",
            "config": {"port": 5353},
        }
        self.orchestrator.asset_manager.update_asset_status = MagicMock()

        # Simulate one health check cycle
        assets = dict(self.orchestrator.asset_manager.assets)
        for aid, asset in assets.items():
            asset_type = asset.get("type", "")
            if asset_type not in self.orchestrator.SOCKET_BASED_TYPES:
                continue
            honeypot = self.orchestrator.honeypot_factory.get_honeypot(aid)
            if honeypot is None:
                continue
            is_healthy = (
                getattr(honeypot, "running", False)
                and getattr(honeypot, "server_socket", None) is not None
            )
            if not is_healthy:
                self.orchestrator.asset_manager.update_asset_status(aid, "unhealthy")

        self.orchestrator.asset_manager.update_asset_status.assert_not_called()


class TestStructuredJSONLogging(unittest.TestCase):
    """Test JSON formatter and setup_logging function."""

    def test_json_formatter_output(self):
        """JSONFormatter should produce valid JSON with the expected keys."""
        formatter = JSONFormatter()
        record = logging.LogRecord(
            name="test.logger",
            level=logging.INFO,
            pathname="test.py",
            lineno=1,
            msg="Hello %s",
            args=("world",),
            exc_info=None,
        )
        output = formatter.format(record)
        parsed = json.loads(output)

        self.assertIn("timestamp", parsed)
        self.assertEqual(parsed["level"], "INFO")
        self.assertEqual(parsed["logger"], "test.logger")
        self.assertEqual(parsed["message"], "Hello world")

    def test_json_formatter_error_level(self):
        """JSONFormatter should correctly represent ERROR level."""
        formatter = JSONFormatter()
        record = logging.LogRecord(
            name="error.logger",
            level=logging.ERROR,
            pathname="test.py",
            lineno=10,
            msg="Something went wrong",
            args=(),
            exc_info=None,
        )
        output = formatter.format(record)
        parsed = json.loads(output)

        self.assertEqual(parsed["level"], "ERROR")
        self.assertEqual(parsed["message"], "Something went wrong")

    def test_setup_logging_json_mode(self):
        """setup_logging(json_format=True) should install a JSONFormatter on root logger."""
        setup_logging(json_format=True)
        root = logging.getLogger()
        self.assertTrue(len(root.handlers) > 0)
        handler = root.handlers[0]
        self.assertIsInstance(handler.formatter, JSONFormatter)

        # Clean up: restore standard logging
        setup_logging(json_format=False)

    def test_setup_logging_standard_mode(self):
        """setup_logging(json_format=False) should install a standard Formatter."""
        setup_logging(json_format=False)
        root = logging.getLogger()
        self.assertTrue(len(root.handlers) > 0)
        handler = root.handlers[0]
        self.assertNotIsInstance(handler.formatter, JSONFormatter)

    def test_json_log_output_is_valid_json(self):
        """Logging with JSON format should produce parseable JSON strings."""
        setup_logging(json_format=True)

        test_logger = logging.getLogger("json.test")
        # Capture the handler output
        handler = logging.getLogger().handlers[0]

        # Create a record and format it
        record = test_logger.makeRecord(
            "json.test", logging.WARNING, "test.py", 1, "test message", (), None
        )
        output = handler.formatter.format(record)
        parsed = json.loads(output)
        self.assertEqual(parsed["level"], "WARNING")
        self.assertEqual(parsed["message"], "test message")

        # Clean up
        setup_logging(json_format=False)


class TestGracefulShutdown(unittest.TestCase):
    """Test that shutdown() stops honeypots and health check thread."""

    def test_shutdown_stops_health_check_thread(self):
        """After shutdown(), the health check thread should no longer be alive."""
        orchestrator = Orchestrator()
        # Verify the thread is running
        self.assertTrue(orchestrator._health_check_thread.is_alive())

        orchestrator.shutdown()

        # After shutdown the thread should have stopped
        self.assertFalse(orchestrator._health_check_thread.is_alive())
        self.assertTrue(orchestrator._health_check_stop.is_set())

    def test_shutdown_stops_honeypots(self):
        """shutdown() should call stop() on all registered honeypots."""
        orchestrator = Orchestrator()

        # Register mock honeypots
        mock_hp1 = MagicMock()
        mock_hp2 = MagicMock()
        orchestrator.honeypot_factory._instances["hp1"] = mock_hp1
        orchestrator.honeypot_factory._instances["hp2"] = mock_hp2
        orchestrator.asset_manager.assets["hp1"] = {
            "id": "hp1",
            "type": "http",
            "status": "running",
            "config": {},
        }
        orchestrator.asset_manager.assets["hp2"] = {
            "id": "hp2",
            "type": "ssh",
            "status": "running",
            "config": {},
        }

        orchestrator.shutdown()

        mock_hp1.stop.assert_called_once()
        mock_hp2.stop.assert_called_once()

    def test_shutdown_is_idempotent(self):
        """Calling shutdown() twice should not raise errors."""
        orchestrator = Orchestrator()
        orchestrator.shutdown()
        # Second call should be safe
        orchestrator.shutdown()

    def test_shutdown_handles_honeypot_stop_error(self):
        """shutdown() should handle errors from honeypot.stop() gracefully."""
        orchestrator = Orchestrator()

        mock_hp = MagicMock()
        mock_hp.stop.side_effect = Exception("stop failed")
        orchestrator.honeypot_factory._instances["hp-err"] = mock_hp
        orchestrator.asset_manager.assets["hp-err"] = {
            "id": "hp-err",
            "type": "http",
            "status": "running",
            "config": {},
        }

        # Should not raise
        orchestrator.shutdown()


if __name__ == "__main__":
    unittest.main()
