import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Add the parent directory to the path so we can import modules
sys.path.append(str(Path(__file__).parent.parent))

from core.event_bus import EventBus
from core.plugin_manager import Plugin, PluginManager


async def _mock_admin_user():
    return {"username": "admin", "role": "admin", "_token": "mock-token"}


def _search_result(events):
    """Shape returned by EventBus.search_events."""
    return {"events": events, "total": len(events), "high_priority": 0, "unique_sources": 0}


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

    def test_filter_and_count_events_by_honeypot_id(self):
        self.event_bus.publish(self._make_event(honeypot_id="asset-1"))
        self.event_bus.publish(self._make_event(honeypot_id="asset-2"))
        self.event_bus.publish(self._make_event(honeypot_id="asset-1", event_type="ssh_login_attempt"))

        events = self.event_bus.get_events(limit=10, honeypot_id="asset-1")

        self.assertEqual(len(events), 2)
        self.assertTrue(all(event["honeypot_id"] == "asset-1" for event in events))
        self.assertEqual(self.event_bus.count_events(honeypot_id="asset-1"), 2)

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

        from api.app import app, get_current_user

        app.dependency_overrides[get_current_user] = _mock_admin_user
        self.client = TestClient(app)
        self._app = app
        self._get_current_user = get_current_user

    def tearDown(self):
        self._app.dependency_overrides.clear()

    @patch("api.app.orchestrator")
    def test_get_alerts_endpoint(self, mock_orchestrator):
        """Test GET /alerts returns events."""
        mock_event_bus = MagicMock()
        mock_event_bus.search_events.return_value = _search_result(
            [
                {
                    "id": 1,
                    "timestamp": "2024-01-01T00:00:00+00:00",
                    "honeypot_id": "ssh-1",
                    "honeypot_type": "ssh",
                    "protocol": "ssh",
                    "event_type": "connection_started",
                    "severity": "low",
                    "source_ip": "192.168.1.1",
                    "source_port": 2222,
                    "session_id": "session-1",
                    "data": {},
                }
            ]
        )
        mock_event_bus.event_count = 1
        mock_event_bus.count_events.return_value = 1
        mock_orchestrator.event_bus = mock_event_bus

        response = self.client.get("/alerts")
        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["data"]["count"], 1)
        self.assertEqual(len(data["data"]["alerts"]), 1)
        self.assertEqual(data["data"]["alerts"][0]["honeypot_type"], "ssh")
        self.assertEqual(data["data"]["alerts"][0]["protocol"], "ssh")
        self.assertEqual(data["data"]["alerts"][0]["source_ip"], "192.168.1.1")
        self.assertEqual(data["data"]["alerts"][0]["source_port"], 2222)
        self.assertEqual(data["data"]["alerts"][0]["session_id"], "session-1")

    @patch("api.app.orchestrator")
    def test_get_alerts_with_filters(self, mock_orchestrator):
        """Test GET /alerts passes query params to the event search."""
        mock_event_bus = MagicMock()
        mock_event_bus.search_events.return_value = _search_result([])
        mock_event_bus.event_count = 0
        mock_event_bus.count_events.return_value = 0
        mock_orchestrator.event_bus = mock_event_bus

        response = self.client.get("/alerts?limit=10&offset=5&event_type=auth_attempt&honeypot_type=ssh&severity=high")
        self.assertEqual(response.status_code, 200)

        mock_event_bus.search_events.assert_called_once_with(
            search=None,
            order="newest",
            limit=10,
            offset=5,
            event_type="auth_attempt",
            honeypot_type="ssh",
            protocol=None,
            severity="high",
            time_from=None,
            time_to=None,
            source_ip=None,
            source_port=None,
            session_id=None,
        )

    @patch("api.app.orchestrator")
    def test_get_alerts_empty(self, mock_orchestrator):
        """Test GET /alerts with no events."""
        mock_event_bus = MagicMock()
        mock_event_bus.search_events.return_value = _search_result([])
        mock_event_bus.event_count = 0
        mock_event_bus.count_events.return_value = 0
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

        self.assertTrue(pm.flush())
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
        self.assertTrue(pm.flush())
        self.assertEqual(pm.failed, 1)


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

        hp.log_event("ssh_auth_attempt", {})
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


class TestSessionTracking(unittest.TestCase):
    """Test session_id generation, propagation, and querying."""

    def _make_honeypot(self, event_callback=None):
        """Create a concrete test honeypot."""
        from honeypots.base import BaseHoneypot

        class TestHoneypot(BaseHoneypot):
            def start(self):
                pass

            def stop(self):
                pass

            def handle_connection(self, client_info):
                pass

        return TestHoneypot(
            {"id": "test-hp", "type": "ssh", "port": 2222},
            event_callback=event_callback,
        )

    def test_generate_session_id_is_uuid(self):
        """Test _generate_session_id returns a valid UUID string."""
        import uuid

        hp = self._make_honeypot()
        sid = hp._generate_session_id()
        # Should be a valid UUID (no exception raised)
        parsed = uuid.UUID(sid)
        self.assertEqual(str(parsed), sid)

    def test_generate_session_id_unique(self):
        """Test each call to _generate_session_id returns a unique value."""
        hp = self._make_honeypot()
        ids = {hp._generate_session_id() for _ in range(100)}
        self.assertEqual(len(ids), 100)

    def test_add_connection_generates_session_id(self):
        """Test that add_connection generates a session_id in client_info."""
        events = []
        hp = self._make_honeypot(event_callback=lambda e: events.append(e))

        client_info = {"ip": "10.0.0.1", "port": 12345}
        hp.add_connection(client_info)

        # session_id should be injected into client_info
        self.assertIn("session_id", client_info)
        self.assertTrue(len(client_info["session_id"]) > 0)

        # session_id should be set on the instance
        self.assertEqual(hp._current_session_id, client_info["session_id"])

        # The connection_started event should carry session_id at top level
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["session_id"], client_info["session_id"])

    def test_add_connection_stores_session_id_in_connection(self):
        """Test that add_connection stores session_id in the connection dict."""
        hp = self._make_honeypot()
        client_info = {"ip": "10.0.0.1", "port": 12345}
        hp.add_connection(client_info)

        connections = hp.get_connections()
        self.assertEqual(len(connections), 1)
        self.assertIn("session_id", connections[0])
        self.assertEqual(connections[0]["session_id"], client_info["session_id"])

    def test_log_event_extracts_session_id_from_data(self):
        """Test that log_event extracts session_id from the data dict."""
        events = []
        hp = self._make_honeypot(event_callback=lambda e: events.append(e))

        hp.log_event("auth_attempt", {"source_ip": "10.0.0.1", "session_id": "my-session-123"})

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["session_id"], "my-session-123")

    def test_log_event_falls_back_to_current_session_id(self):
        """Test that log_event uses _current_session_id when data has no session_id."""
        events = []
        hp = self._make_honeypot(event_callback=lambda e: events.append(e))
        hp._current_session_id = "fallback-session-456"

        hp.log_event("auth_attempt", {"source_ip": "10.0.0.1"})

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["session_id"], "fallback-session-456")

    def test_log_event_session_id_empty_when_not_set(self):
        """Test that session_id defaults to empty string when nothing is set."""
        events = []
        hp = self._make_honeypot(event_callback=lambda e: events.append(e))

        hp.log_event("config_updated", {"new_config": {}})

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["session_id"], "")

    def test_session_id_propagates_through_client_info_spread(self):
        """Test the real flow: add_connection injects session_id into client_info,
        then spreading **client_info in log_event carries it through."""
        events = []
        hp = self._make_honeypot(event_callback=lambda e: events.append(e))

        client_info = {"ip": "10.0.0.1", "port": 12345}
        hp.add_connection(client_info)
        session_id = client_info["session_id"]

        # Simulate what HTTP/SSH honeypots do: spread **client_info
        hp.log_event("auth_attempt", {**client_info, "username": "admin"})

        # Both the connection_started and auth_attempt events should have session_id
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["session_id"], session_id)
        self.assertEqual(events[1]["session_id"], session_id)

    def test_session_id_published_to_event_bus(self):
        """Test that session_id flows from BaseHoneypot through to EventBus."""
        bus = EventBus()
        hp = self._make_honeypot(event_callback=bus.publish)

        client_info = {"ip": "10.0.0.1", "port": 12345}
        hp.add_connection(client_info)
        session_id = client_info["session_id"]

        events = bus.get_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["session_id"], session_id)

    def test_get_events_filter_by_session_id_deque(self):
        """Test filtering events by session_id in the in-memory deque path."""
        bus = EventBus()

        bus.publish({"event_type": "conn", "session_id": "sess-aaa"})
        bus.publish({"event_type": "auth", "session_id": "sess-bbb"})
        bus.publish({"event_type": "data", "session_id": "sess-aaa"})

        events = bus.get_events(session_id="sess-aaa")
        self.assertEqual(len(events), 2)
        for e in events:
            self.assertEqual(e["session_id"], "sess-aaa")

    def test_get_events_filter_by_session_id_sqlite(self):
        """Test filtering events by session_id in the SQLite path."""
        import os
        import tempfile

        db_fd, db_path = tempfile.mkstemp(suffix=".db")
        os.close(db_fd)
        try:
            bus = EventBus(db_path=db_path)

            bus.publish({"event_type": "conn", "session_id": "sess-111", "source_ip": "1.2.3.4"})
            bus.publish({"event_type": "auth", "session_id": "sess-222", "source_ip": "1.2.3.4"})
            bus.publish({"event_type": "data", "session_id": "sess-111", "source_ip": "1.2.3.4"})

            # session_id filter triggers SQLite path
            events = bus.get_events(session_id="sess-111")
            self.assertEqual(len(events), 2)
            for e in events:
                self.assertEqual(e["session_id"], "sess-111")

            bus.close()
        finally:
            os.unlink(db_path)

    def test_multiple_connections_have_different_session_ids(self):
        """Test that each add_connection call generates a distinct session_id."""
        hp = self._make_honeypot()

        info1 = {"ip": "10.0.0.1", "port": 1111}
        info2 = {"ip": "10.0.0.2", "port": 2222}
        hp.add_connection(info1)
        hp.add_connection(info2)

        self.assertNotEqual(info1["session_id"], info2["session_id"])


class TestAlertsSessionIdFilter(unittest.TestCase):
    """Test the /alerts endpoint with session_id filter."""

    @classmethod
    def setUpClass(cls):
        try:
            from fastapi.testclient import TestClient  # noqa: F401

            from api.app import app  # noqa: F401

            cls.fastapi_available = True
        except ImportError:
            cls.fastapi_available = False

    def setUp(self):
        if not self.fastapi_available:
            self.skipTest("FastAPI not available")
        from fastapi.testclient import TestClient

        from api.app import app, get_current_user

        app.dependency_overrides[get_current_user] = _mock_admin_user
        self.client = TestClient(app)
        self._app = app
        self._get_current_user = get_current_user

    def tearDown(self):
        self._app.dependency_overrides.clear()

    @patch("api.app.orchestrator")
    def test_get_alerts_with_session_id_filter(self, mock_orchestrator):
        """Test GET /alerts passes session_id query param to the event search."""
        mock_event_bus = MagicMock()
        mock_event_bus.search_events.return_value = _search_result([])
        mock_event_bus.event_count = 0
        mock_event_bus.count_events.return_value = 0
        mock_orchestrator.event_bus = mock_event_bus

        response = self.client.get("/alerts?session_id=abc-123")
        self.assertEqual(response.status_code, 200)

        mock_event_bus.search_events.assert_called_once_with(
            search=None,
            order="newest",
            limit=50,
            offset=0,
            event_type=None,
            honeypot_type=None,
            protocol=None,
            severity=None,
            time_from=None,
            time_to=None,
            source_ip=None,
            source_port=None,
            session_id="abc-123",
        )

    @patch("api.app.orchestrator")
    def test_get_alerts_with_canonical_protocol_and_source_port_filters(self, mock_orchestrator):
        mock_event_bus = MagicMock()
        mock_event_bus.search_events.return_value = _search_result([])
        mock_event_bus.count_events.return_value = 0
        mock_orchestrator.event_bus = mock_event_bus

        response = self.client.get("/alerts?protocol=http&source_port=54321")
        self.assertEqual(response.status_code, 200)
        mock_event_bus.search_events.assert_called_once_with(
            search=None,
            order="newest",
            limit=50,
            offset=0,
            event_type=None,
            honeypot_type=None,
            protocol="http",
            severity=None,
            time_from=None,
            time_to=None,
            source_ip=None,
            source_port=54321,
            session_id=None,
        )


if __name__ == "__main__":
    unittest.main()
