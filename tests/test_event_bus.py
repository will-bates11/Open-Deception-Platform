import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Add the parent directory to the path so we can import modules
sys.path.append(str(Path(__file__).parent.parent))

from core.event_bus import EventBus
from core.plugin_manager import Plugin, PluginManager


class TestEventBus(unittest.TestCase):
    """Test cases for the EventBus class."""

    def setUp(self):
        """Set up test fixtures."""
        self.event_bus = EventBus()

    def _make_event(self, **overrides):
        """Helper to create a test event dict."""
        event = {
            "honeypot_id": "test-hp-1",
            "honeypot_type": "ssh",
            "event_type": "connection_started",
            "severity": "low",
            "source_ip": "192.168.1.100",
            "data": {"client_info": {"ip": "192.168.1.100"}},
        }
        event.update(overrides)
        return event

    def test_publish_returns_enriched_event(self):
        """Test that publish returns an event with id and timestamp."""
        event = self._make_event()
        result = self.event_bus.publish(event)

        self.assertEqual(result["id"], 1)
        self.assertIn("timestamp", result)
        self.assertEqual(result["honeypot_id"], "test-hp-1")
        self.assertEqual(result["honeypot_type"], "ssh")
        self.assertEqual(result["event_type"], "connection_started")
        self.assertEqual(result["severity"], "low")
        self.assertEqual(result["source_ip"], "192.168.1.100")

    def test_auto_incrementing_ids(self):
        """Test that event IDs auto-increment."""
        e1 = self.event_bus.publish(self._make_event())
        e2 = self.event_bus.publish(self._make_event())
        e3 = self.event_bus.publish(self._make_event())

        self.assertEqual(e1["id"], 1)
        self.assertEqual(e2["id"], 2)
        self.assertEqual(e3["id"], 3)

    def test_event_count(self):
        """Test event_count property."""
        self.assertEqual(self.event_bus.event_count, 0)

        self.event_bus.publish(self._make_event())
        self.assertEqual(self.event_bus.event_count, 1)

        self.event_bus.publish(self._make_event())
        self.assertEqual(self.event_bus.event_count, 2)

    def test_ring_buffer_max_size(self):
        """Test that the ring buffer enforces max size of 1000."""
        for i in range(1100):
            self.event_bus.publish(self._make_event(source_ip=f"10.0.0.{i % 256}"))

        self.assertEqual(self.event_bus.event_count, 1000)

        # The oldest events should have been evicted
        events = self.event_bus.get_events(limit=1000)
        # Newest first, so the first event should have the highest ID
        self.assertEqual(events[0]["id"], 1100)
        # The last event should be ID 101 (events 1-100 evicted)
        self.assertEqual(events[-1]["id"], 101)

    def test_get_events_default(self):
        """Test get_events returns newest first, default limit 50."""
        for _ in range(100):
            self.event_bus.publish(self._make_event())

        events = self.event_bus.get_events()
        self.assertEqual(len(events), 50)
        # Newest first
        self.assertEqual(events[0]["id"], 100)
        self.assertEqual(events[-1]["id"], 51)

    def test_get_events_with_limit(self):
        """Test get_events with custom limit."""
        for _ in range(10):
            self.event_bus.publish(self._make_event())

        events = self.event_bus.get_events(limit=5)
        self.assertEqual(len(events), 5)
        self.assertEqual(events[0]["id"], 10)

    def test_get_events_with_offset(self):
        """Test get_events with offset for pagination."""
        for _ in range(20):
            self.event_bus.publish(self._make_event())

        events = self.event_bus.get_events(limit=5, offset=5)
        self.assertEqual(len(events), 5)
        # Skip the 5 newest, so first should be ID 15
        self.assertEqual(events[0]["id"], 15)
        self.assertEqual(events[-1]["id"], 11)

    def test_get_events_filter_by_event_type(self):
        """Test filtering events by event_type."""
        self.event_bus.publish(self._make_event(event_type="connection_started"))
        self.event_bus.publish(self._make_event(event_type="auth_attempt"))
        self.event_bus.publish(self._make_event(event_type="connection_started"))
        self.event_bus.publish(self._make_event(event_type="attack_detected"))

        events = self.event_bus.get_events(event_type="connection_started")
        self.assertEqual(len(events), 2)
        for e in events:
            self.assertEqual(e["event_type"], "connection_started")

    def test_get_events_filter_by_honeypot_type(self):
        """Test filtering events by honeypot_type."""
        self.event_bus.publish(self._make_event(honeypot_type="ssh"))
        self.event_bus.publish(self._make_event(honeypot_type="http"))
        self.event_bus.publish(self._make_event(honeypot_type="ssh"))

        events = self.event_bus.get_events(honeypot_type="http")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["honeypot_type"], "http")

    def test_get_events_filter_by_severity(self):
        """Test filtering events by severity."""
        self.event_bus.publish(self._make_event(severity="low"))
        self.event_bus.publish(self._make_event(severity="medium"))
        self.event_bus.publish(self._make_event(severity="high"))
        self.event_bus.publish(self._make_event(severity="high"))

        events = self.event_bus.get_events(severity="high")
        self.assertEqual(len(events), 2)
        for e in events:
            self.assertEqual(e["severity"], "high")

    def test_get_events_combined_filters(self):
        """Test filtering with multiple criteria."""
        self.event_bus.publish(self._make_event(honeypot_type="ssh", severity="high"))
        self.event_bus.publish(self._make_event(honeypot_type="http", severity="high"))
        self.event_bus.publish(self._make_event(honeypot_type="ssh", severity="low"))

        events = self.event_bus.get_events(honeypot_type="ssh", severity="high")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["honeypot_type"], "ssh")
        self.assertEqual(events[0]["severity"], "high")

    def test_get_events_empty(self):
        """Test get_events on empty bus."""
        events = self.event_bus.get_events()
        self.assertEqual(events, [])

    def test_subscribe_receives_events(self):
        """Test that subscribers receive published events."""
        received = []

        def callback(event):
            received.append(event)

        self.event_bus.subscribe(callback)
        self.event_bus.publish(self._make_event())
        self.event_bus.publish(self._make_event())

        self.assertEqual(len(received), 2)
        self.assertEqual(received[0]["id"], 1)
        self.assertEqual(received[1]["id"], 2)

    def test_unsubscribe_stops_events(self):
        """Test that unsubscribed callbacks no longer receive events."""
        received = []

        def callback(event):
            received.append(event)

        self.event_bus.subscribe(callback)
        self.event_bus.publish(self._make_event())
        self.assertEqual(len(received), 1)

        self.event_bus.unsubscribe(callback)
        self.event_bus.publish(self._make_event())
        self.assertEqual(len(received), 1)  # Still 1, not notified

    def test_unsubscribe_nonexistent_callback(self):
        """Test that unsubscribing a non-registered callback doesn't crash."""

        def callback(event):
            pass

        # Should not raise
        self.event_bus.unsubscribe(callback)

    def test_subscriber_error_does_not_crash_publish(self):
        """Test that a subscriber error doesn't prevent publishing."""
        good_received = []

        def bad_callback(event):
            raise RuntimeError("subscriber error")

        def good_callback(event):
            good_received.append(event)

        self.event_bus.subscribe(bad_callback)
        self.event_bus.subscribe(good_callback)

        # Should not raise
        result = self.event_bus.publish(self._make_event())
        self.assertIsNotNone(result)
        self.assertEqual(len(good_received), 1)

    def test_plugin_manager_integration(self):
        """Test that events are forwarded to the plugin manager."""
        mock_pm = MagicMock()
        bus = EventBus(plugin_manager=mock_pm)

        event = self._make_event()
        bus.publish(event)

        mock_pm.notify_event.assert_called_once()
        call_args = mock_pm.notify_event.call_args[0][0]
        self.assertEqual(call_args["honeypot_id"], "test-hp-1")

    def test_plugin_manager_error_does_not_crash_publish(self):
        """Test that plugin manager errors don't prevent publishing."""
        mock_pm = MagicMock()
        mock_pm.notify_event.side_effect = RuntimeError("plugin error")
        bus = EventBus(plugin_manager=mock_pm)

        # Should not raise
        result = bus.publish(self._make_event())
        self.assertIsNotNone(result)
        self.assertEqual(result["id"], 1)

    def test_thread_safety(self):
        """Test that concurrent publishes don't cause data corruption."""
        num_threads = 10
        events_per_thread = 100
        total_expected = num_threads * events_per_thread

        def publish_events():
            for _ in range(events_per_thread):
                self.event_bus.publish(self._make_event())

        threads = [threading.Thread(target=publish_events) for _ in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(self.event_bus.event_count, total_expected)

        # All IDs should be unique
        events = self.event_bus.get_events(limit=total_expected)
        ids = [e["id"] for e in events]
        self.assertEqual(len(set(ids)), total_expected)

    def test_publish_preserves_existing_timestamp(self):
        """Test that publish preserves a timestamp if already present."""
        event = self._make_event(timestamp="2024-01-01T00:00:00+00:00")
        result = self.event_bus.publish(event)
        self.assertEqual(result["timestamp"], "2024-01-01T00:00:00+00:00")

    def test_publish_generates_timestamp_if_missing(self):
        """Test that publish generates a timestamp if not present."""
        event = self._make_event()
        # Remove timestamp if present
        event.pop("timestamp", None)
        result = self.event_bus.publish(event)
        self.assertIn("timestamp", result)
        self.assertIsNotNone(result["timestamp"])

    def test_source_ip_from_data_fallback(self):
        """Test source_ip extraction from data dict as fallback."""
        event = {
            "honeypot_id": "test-1",
            "honeypot_type": "http",
            "event_type": "connection_started",
            "severity": "low",
            "data": {"source_ip": "10.0.0.1"},
        }
        result = self.event_bus.publish(event)
        self.assertEqual(result["source_ip"], "10.0.0.1")


class TestEventBusWithAlerts(unittest.TestCase):
    """Test the alerts API endpoints using the EventBus."""

    @classmethod
    def setUpClass(cls):
        """Check if FastAPI is available."""
        try:
            from fastapi.testclient import TestClient  # noqa: F401

            from api.app import app  # noqa: F401

            cls.fastapi_available = True
        except ImportError:
            cls.fastapi_available = False

    def setUp(self):
        """Set up test fixtures."""
        if not self.fastapi_available:
            self.skipTest("FastAPI not available")
        from fastapi.testclient import TestClient

        from api.app import app

        self.client = TestClient(app)

    @patch("api.app.orchestrator")
    def test_get_alerts_endpoint(self, mock_orchestrator):
        """Test GET /alerts returns events."""
        mock_event_bus = MagicMock()
        mock_event_bus.get_events.return_value = [
            {
                "id": 1,
                "timestamp": "2024-01-01T00:00:00+00:00",
                "honeypot_id": "ssh-1",
                "honeypot_type": "ssh",
                "event_type": "connection_started",
                "severity": "low",
                "source_ip": "192.168.1.1",
                "data": {},
            }
        ]
        mock_event_bus.event_count = 1
        mock_orchestrator.event_bus = mock_event_bus

        response = self.client.get("/alerts")
        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["data"]["count"], 1)
        self.assertEqual(len(data["data"]["alerts"]), 1)
        self.assertEqual(data["data"]["alerts"][0]["honeypot_type"], "ssh")

    @patch("api.app.orchestrator")
    def test_get_alerts_with_filters(self, mock_orchestrator):
        """Test GET /alerts passes query params to get_events."""
        mock_event_bus = MagicMock()
        mock_event_bus.get_events.return_value = []
        mock_event_bus.event_count = 0
        mock_orchestrator.event_bus = mock_event_bus

        response = self.client.get("/alerts?limit=10&offset=5&event_type=auth_attempt&honeypot_type=ssh&severity=high")
        self.assertEqual(response.status_code, 200)

        mock_event_bus.get_events.assert_called_once_with(
            limit=10,
            offset=5,
            event_type="auth_attempt",
            honeypot_type="ssh",
            severity="high",
            time_from=None,
            time_to=None,
            source_ip=None,
        )

    @patch("api.app.orchestrator")
    def test_get_alerts_empty(self, mock_orchestrator):
        """Test GET /alerts with no events."""
        mock_event_bus = MagicMock()
        mock_event_bus.get_events.return_value = []
        mock_event_bus.event_count = 0
        mock_orchestrator.event_bus = mock_event_bus

        response = self.client.get("/alerts")
        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["data"]["count"], 0)
        self.assertEqual(data["data"]["alerts"], [])


class TestPluginManagerOnEvent(unittest.TestCase):
    """Test the on_event hook in PluginManager."""

    def test_notify_event_calls_plugin_on_event(self):
        """Test that notify_event calls on_event on enabled plugins."""
        pm = PluginManager(plugin_dir="nonexistent_dir_for_test")

        mock_plugin = MagicMock(spec=Plugin)
        mock_plugin.name = "test-plugin"
        mock_plugin.version = "1.0.0"
        mock_plugin.enabled = True
        pm.plugins["test-plugin"] = mock_plugin

        event = {"id": 1, "event_type": "connection_started"}
        pm.notify_event(event)

        mock_plugin.on_event.assert_called_once_with(event)

    def test_notify_event_skips_disabled_plugins(self):
        """Test that notify_event skips disabled plugins."""
        pm = PluginManager(plugin_dir="nonexistent_dir_for_test")

        mock_plugin = MagicMock(spec=Plugin)
        mock_plugin.name = "disabled-plugin"
        mock_plugin.version = "1.0.0"
        mock_plugin.enabled = False
        pm.plugins["disabled-plugin"] = mock_plugin

        pm.notify_event({"id": 1})
        mock_plugin.on_event.assert_not_called()

    def test_notify_event_handles_plugin_error(self):
        """Test that plugin errors in on_event don't crash notify_event."""
        pm = PluginManager(plugin_dir="nonexistent_dir_for_test")

        mock_plugin = MagicMock(spec=Plugin)
        mock_plugin.name = "broken-plugin"
        mock_plugin.version = "1.0.0"
        mock_plugin.enabled = True
        mock_plugin.on_event.side_effect = RuntimeError("plugin crashed")
        pm.plugins["broken-plugin"] = mock_plugin

        # Should not raise
        pm.notify_event({"id": 1})


class TestBaseHoneypotEventCallback(unittest.TestCase):
    """Test BaseHoneypot event_callback integration."""

    def test_log_event_calls_callback(self):
        """Test that log_event calls the event_callback."""
        from honeypots.base import BaseHoneypot

        callback = MagicMock()

        # Create a concrete subclass for testing
        class TestHoneypot(BaseHoneypot):
            def start(self):
                pass

            def stop(self):
                pass

            def handle_connection(self, client_info):
                pass

        hp = TestHoneypot({"id": "test-1", "type": "ssh", "port": 2222}, event_callback=callback)
        hp.log_event("connection_started", {"source_ip": "10.0.0.1"})

        callback.assert_called_once()
        event = callback.call_args[0][0]
        self.assertEqual(event["honeypot_id"], "test-1")
        self.assertEqual(event["honeypot_type"], "ssh")
        self.assertEqual(event["event_type"], "connection_started")
        self.assertEqual(event["severity"], "low")
        self.assertEqual(event["source_ip"], "10.0.0.1")

    def test_log_event_severity_mapping(self):
        """Test that severity is correctly mapped from event_type."""
        from honeypots.base import BaseHoneypot

        callback = MagicMock()

        class TestHoneypot(BaseHoneypot):
            def start(self):
                pass

            def stop(self):
                pass

            def handle_connection(self, client_info):
                pass

        hp = TestHoneypot({"id": "test-1", "type": "ssh", "port": 2222}, event_callback=callback)

        # Test various severity levels
        hp.log_event("connection_started", {})
        self.assertEqual(callback.call_args[0][0]["severity"], "low")

        hp.log_event("auth_attempt", {})
        self.assertEqual(callback.call_args[0][0]["severity"], "medium")

        hp.log_event("attack_detected", {})
        self.assertEqual(callback.call_args[0][0]["severity"], "high")

    def test_log_event_without_callback(self):
        """Test that log_event works fine without a callback."""
        from honeypots.base import BaseHoneypot

        class TestHoneypot(BaseHoneypot):
            def start(self):
                pass

            def stop(self):
                pass

            def handle_connection(self, client_info):
                pass

        hp = TestHoneypot({"id": "test-1", "type": "ssh", "port": 2222})
        # Should not raise
        hp.log_event("connection_started", {"source_ip": "10.0.0.1"})

    def test_log_event_callback_error_handled(self):
        """Test that callback errors don't crash log_event."""
        from honeypots.base import BaseHoneypot

        def bad_callback(event):
            raise RuntimeError("callback error")

        class TestHoneypot(BaseHoneypot):
            def start(self):
                pass

            def stop(self):
                pass

            def handle_connection(self, client_info):
                pass

        hp = TestHoneypot({"id": "test-1", "type": "ssh", "port": 2222}, event_callback=bad_callback)
        # Should not raise
        hp.log_event("connection_started", {"source_ip": "10.0.0.1"})


if __name__ == "__main__":
    unittest.main()
