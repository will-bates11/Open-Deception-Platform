"""Tests for the credential analytics API endpoints.

Tests cover:
- GET /analytics/credentials, top username/password combos
- GET /analytics/sources, top source IPs by event count
- GET /analytics/sessions, recent session summaries
- Behaviour when SQLite is not configured (empty results with message)
- Behaviour with actual SQLite data populated via EventBus.publish()
"""

import sys
import tempfile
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
class TestAnalyticsWithoutSQLite(unittest.TestCase):
    """Test analytics endpoints when SQLite is not configured."""

    def setUp(self):
        self._client_ctx = TestClient(app)
        self.client = self._client_ctx.__enter__()
        login_resp = self.client.post("/auth/login", json={"username": "admin", "password": "admin123"})
        self.auth_headers = {"Authorization": f"Bearer {login_resp.json().get('access_token', '')}"}

    def tearDown(self):
        self._client_ctx.__exit__(None, None, None)

    def test_credentials_without_sqlite(self):
        """Should return empty credentials with a message when no SQLite."""
        # Temporarily set _conn to None
        original_conn = orchestrator.event_bus._conn
        orchestrator.event_bus._conn = None
        try:
            response = self.client.get("/analytics/credentials", headers=self.auth_headers)
            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertTrue(data["success"])
            self.assertEqual(data["data"]["credentials"], [])
            self.assertIn("SQLite", data.get("message", ""))
        finally:
            orchestrator.event_bus._conn = original_conn

    def test_sources_without_sqlite(self):
        """Should return empty sources with a message when no SQLite."""
        original_conn = orchestrator.event_bus._conn
        orchestrator.event_bus._conn = None
        try:
            response = self.client.get("/analytics/sources", headers=self.auth_headers)
            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertTrue(data["success"])
            self.assertEqual(data["data"]["sources"], [])
            self.assertIn("SQLite", data.get("message", ""))
        finally:
            orchestrator.event_bus._conn = original_conn

    def test_sessions_without_sqlite(self):
        """Should return empty sessions with a message when no SQLite."""
        original_conn = orchestrator.event_bus._conn
        orchestrator.event_bus._conn = None
        try:
            response = self.client.get("/analytics/sessions", headers=self.auth_headers)
            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertTrue(data["success"])
            self.assertEqual(data["data"]["sessions"], [])
            self.assertIn("SQLite", data.get("message", ""))
        finally:
            orchestrator.event_bus._conn = original_conn


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestAnalyticsWithSQLiteData(unittest.TestCase):
    """Test analytics endpoints with actual SQLite data."""

    def setUp(self):
        self._client_ctx = TestClient(app)
        self.client = self._client_ctx.__enter__()
        login_resp = self.client.post("/auth/login", json={"username": "admin", "password": "admin123"})
        self.auth_headers = {"Authorization": f"Bearer {login_resp.json().get('access_token', '')}"}

        # Store original state
        self._original_conn = orchestrator.event_bus._conn
        self._original_db_path = orchestrator.event_bus._db_path

        # Set up a temporary SQLite database
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        orchestrator.event_bus._init_db(self._tmp.name)

        # Seed test data
        self._seed_test_events()

    def tearDown(self):
        # Close and restore
        if orchestrator.event_bus._conn is not None:
            try:
                orchestrator.event_bus._conn.close()
            except Exception:
                pass
        orchestrator.event_bus._conn = self._original_conn
        orchestrator.event_bus._db_path = self._original_db_path

        # Clean up temp file
        try:
            Path(self._tmp.name).unlink(missing_ok=True)
        except Exception:
            pass
        self._client_ctx.__exit__(None, None, None)

    def _seed_test_events(self):
        """Publish test events via the event bus to populate SQLite."""
        # Auth events with username/password
        for _i in range(5):
            orchestrator.event_bus.publish(
                {
                    "honeypot_type": "ssh",
                    "event_type": "auth_attempt",
                    "severity": "medium",
                    "source_ip": "10.0.0.1",
                    "session_id": "session-001",
                    "data": {"username": "root", "password": "toor", "success": False},
                }
            )

        for _i in range(3):
            orchestrator.event_bus.publish(
                {
                    "honeypot_type": "ssh",
                    "event_type": "login_attempt",
                    "severity": "medium",
                    "source_ip": "10.0.0.2",
                    "session_id": "session-002",
                    "data": {"username": "admin", "password": "admin123", "success": False},
                }
            )

        # A different credential pair
        orchestrator.event_bus.publish(
            {
                "honeypot_type": "telnet",
                "event_type": "auth_attempt",
                "severity": "medium",
                "source_ip": "10.0.0.1",
                "session_id": "session-003",
                "data": {"username": "root", "password": "password123", "success": False},
            }
        )

        # Non-auth events (connection events)
        for _i in range(2):
            orchestrator.event_bus.publish(
                {
                    "honeypot_type": "http",
                    "event_type": "connection_started",
                    "severity": "low",
                    "source_ip": "10.0.0.3",
                    "session_id": "session-004",
                    "data": {"method": "GET", "path": "/"},
                }
            )

    # -- /analytics/credentials tests --

    def test_credentials_response_format(self):
        """Response should have the expected structure."""
        response = self.client.get("/analytics/credentials", headers=self.auth_headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertIn("credentials", data["data"])
        self.assertIsInstance(data["data"]["credentials"], list)

    def test_credentials_top_combo(self):
        """The most frequent credential combo should be first."""
        response = self.client.get("/analytics/credentials", headers=self.auth_headers)
        data = response.json()
        creds = data["data"]["credentials"]
        self.assertGreaterEqual(len(creds), 2)

        # root/toor was used 5 times, should be first
        top = creds[0]
        self.assertEqual(top["username"], "root")
        self.assertEqual(top["password"], "toor")
        self.assertEqual(top["count"], 5)

    def test_credentials_item_fields(self):
        """Each credential item should have all required fields."""
        response = self.client.get("/analytics/credentials", headers=self.auth_headers)
        creds = response.json()["data"]["credentials"]
        self.assertGreaterEqual(len(creds), 1)

        for cred in creds:
            self.assertIn("username", cred)
            self.assertIn("password", cred)
            self.assertIn("count", cred)
            self.assertIn("first_seen", cred)
            self.assertIn("last_seen", cred)
            self.assertIn("protocols", cred)
            self.assertIsInstance(cred["protocols"], list)
            self.assertIsInstance(cred["count"], int)

    def test_credentials_limit_parameter(self):
        """The limit query parameter should cap results."""
        response = self.client.get("/analytics/credentials?limit=1", headers=self.auth_headers)
        creds = response.json()["data"]["credentials"]
        self.assertEqual(len(creds), 1)

    def test_credentials_protocols_populated(self):
        """The protocols field should contain the honeypot types that saw the credentials."""
        response = self.client.get("/analytics/credentials", headers=self.auth_headers)
        creds = response.json()["data"]["credentials"]

        # root/toor was only from ssh
        root_toor = [c for c in creds if c["username"] == "root" and c["password"] == "toor"]
        self.assertEqual(len(root_toor), 1)
        self.assertIn("ssh", root_toor[0]["protocols"])

    # -- /analytics/sources tests --

    def test_sources_response_format(self):
        """Response should have the expected structure."""
        response = self.client.get("/analytics/sources", headers=self.auth_headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertIn("sources", data["data"])
        self.assertIsInstance(data["data"]["sources"], list)

    def test_sources_top_ip(self):
        """The IP with most events should be first."""
        response = self.client.get("/analytics/sources", headers=self.auth_headers)
        sources = response.json()["data"]["sources"]
        self.assertGreaterEqual(len(sources), 1)

        # 10.0.0.1 had 5 (ssh auth) + 1 (telnet auth) = 6 events
        top = sources[0]
        self.assertEqual(top["ip"], "10.0.0.1")
        self.assertEqual(top["event_count"], 6)

    def test_sources_item_fields(self):
        """Each source item should have all required fields."""
        response = self.client.get("/analytics/sources", headers=self.auth_headers)
        sources = response.json()["data"]["sources"]

        for src in sources:
            self.assertIn("ip", src)
            self.assertIn("event_count", src)
            self.assertIn("protocols", src)
            self.assertIn("first_seen", src)
            self.assertIn("last_seen", src)
            self.assertIsInstance(src["protocols"], list)
            self.assertIsInstance(src["event_count"], int)

    def test_sources_limit_parameter(self):
        """The limit query parameter should cap results."""
        response = self.client.get("/analytics/sources?limit=2", headers=self.auth_headers)
        sources = response.json()["data"]["sources"]
        self.assertLessEqual(len(sources), 2)

    # -- /analytics/sessions tests --

    def test_sessions_response_format(self):
        """Response should have the expected structure."""
        response = self.client.get("/analytics/sessions", headers=self.auth_headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertIn("sessions", data["data"])
        self.assertIsInstance(data["data"]["sessions"], list)

    def test_sessions_item_fields(self):
        """Each session item should have all required fields."""
        response = self.client.get("/analytics/sessions", headers=self.auth_headers)
        sessions = response.json()["data"]["sessions"]
        self.assertGreaterEqual(len(sessions), 1)

        for sess in sessions:
            self.assertIn("session_id", sess)
            self.assertIn("source_ip", sess)
            self.assertIn("honeypot_type", sess)
            self.assertIn("event_count", sess)
            self.assertIn("first_event", sess)
            self.assertIn("last_event", sess)
            self.assertIn("duration_seconds", sess)
            self.assertIn("event_types", sess)
            self.assertIsInstance(sess["event_types"], list)
            self.assertIsInstance(sess["duration_seconds"], float)

    def test_sessions_includes_seeded_sessions(self):
        """The seeded sessions should appear in results."""
        response = self.client.get("/analytics/sessions", headers=self.auth_headers)
        sessions = response.json()["data"]["sessions"]
        session_ids = [s["session_id"] for s in sessions]

        self.assertIn("session-001", session_ids)
        self.assertIn("session-002", session_ids)
        self.assertIn("session-003", session_ids)
        self.assertIn("session-004", session_ids)

    def test_sessions_event_count(self):
        """Session event counts should match the number of published events."""
        response = self.client.get("/analytics/sessions", headers=self.auth_headers)
        sessions = response.json()["data"]["sessions"]
        session_map = {s["session_id"]: s for s in sessions}

        self.assertEqual(session_map["session-001"]["event_count"], 5)
        self.assertEqual(session_map["session-002"]["event_count"], 3)
        self.assertEqual(session_map["session-003"]["event_count"], 1)
        self.assertEqual(session_map["session-004"]["event_count"], 2)

    def test_sessions_limit_parameter(self):
        """The limit query parameter should cap results."""
        response = self.client.get("/analytics/sessions?limit=2", headers=self.auth_headers)
        sessions = response.json()["data"]["sessions"]
        self.assertLessEqual(len(sessions), 2)


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestAnalyticsAuth(unittest.TestCase):
    """Test that analytics endpoints respect authentication in non-dev mode."""

    def setUp(self):
        self._client_ctx = TestClient(app)
        self.client = self._client_ctx.__enter__()

    def tearDown(self):
        self._client_ctx.__exit__(None, None, None)

    def test_credentials_accessible_with_valid_token(self):
        """Analytics endpoints should accept valid JWT tokens."""
        # Login first
        login_resp = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin123"},
        )
        self.assertEqual(login_resp.status_code, 200)
        token = login_resp.json()["access_token"]

        headers = {"Authorization": f"Bearer {token}"}
        response = self.client.get("/analytics/credentials", headers=headers)
        self.assertEqual(response.status_code, 200)

    def test_sources_accessible_with_valid_token(self):
        """Sources endpoint should accept valid JWT tokens."""
        login_resp = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin123"},
        )
        token = login_resp.json()["access_token"]

        headers = {"Authorization": f"Bearer {token}"}
        response = self.client.get("/analytics/sources", headers=headers)
        self.assertEqual(response.status_code, 200)

    def test_sessions_accessible_with_valid_token(self):
        """Sessions endpoint should accept valid JWT tokens."""
        login_resp = self.client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin123"},
        )
        token = login_resp.json()["access_token"]

        headers = {"Authorization": f"Bearer {token}"}
        response = self.client.get("/analytics/sessions", headers=headers)
        self.assertEqual(response.status_code, 200)


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI not available")
class TestEventBusAnalyticsMethods(unittest.TestCase):
    """Unit tests for EventBus analytics query methods."""

    def test_query_credentials_no_sqlite(self):
        """query_credentials should return empty list when _conn is None."""
        from core.event_bus import EventBus

        bus = EventBus()
        self.assertIsNone(bus._conn)
        result = bus.query_credentials()
        self.assertEqual(result, [])

    def test_query_sources_no_sqlite(self):
        """query_sources should return empty list when _conn is None."""
        from core.event_bus import EventBus

        bus = EventBus()
        result = bus.query_sources()
        self.assertEqual(result, [])

    def test_query_sessions_no_sqlite(self):
        """query_sessions should return empty list when _conn is None."""
        from core.event_bus import EventBus

        bus = EventBus()
        result = bus.query_sessions()
        self.assertEqual(result, [])

    def test_query_credentials_with_data(self):
        """query_credentials should aggregate credentials from SQLite data."""
        from core.event_bus import EventBus

        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
            tmp_path = tmp.name

        try:
            bus = EventBus(db_path=tmp_path)
            bus.publish(
                {
                    "honeypot_type": "ssh",
                    "event_type": "auth_attempt",
                    "source_ip": "1.2.3.4",
                    "data": {"username": "test", "password": "pass"},
                }
            )
            bus.publish(
                {
                    "honeypot_type": "ssh",
                    "event_type": "auth_attempt",
                    "source_ip": "1.2.3.4",
                    "data": {"username": "test", "password": "pass"},
                }
            )

            result = bus.query_credentials()
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]["username"], "test")
            self.assertEqual(result[0]["password"], "pass")
            self.assertEqual(result[0]["count"], 2)
            bus.close()
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    def test_query_sources_with_data(self):
        """query_sources should return IPs grouped by event count."""
        from core.event_bus import EventBus

        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
            tmp_path = tmp.name

        try:
            bus = EventBus(db_path=tmp_path)
            bus.publish(
                {
                    "honeypot_type": "ssh",
                    "event_type": "connection",
                    "source_ip": "5.6.7.8",
                    "data": {},
                }
            )
            bus.publish(
                {
                    "honeypot_type": "http",
                    "event_type": "connection",
                    "source_ip": "5.6.7.8",
                    "data": {},
                }
            )

            result = bus.query_sources()
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]["ip"], "5.6.7.8")
            self.assertEqual(result[0]["event_count"], 2)
            self.assertIn("ssh", result[0]["protocols"])
            self.assertIn("http", result[0]["protocols"])
            bus.close()
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    def test_query_sessions_with_data(self):
        """query_sessions should return session summaries."""
        from core.event_bus import EventBus

        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
            tmp_path = tmp.name

        try:
            bus = EventBus(db_path=tmp_path)
            bus.publish(
                {
                    "honeypot_type": "ssh",
                    "event_type": "connection_started",
                    "source_ip": "1.2.3.4",
                    "session_id": "sess-abc",
                    "data": {},
                }
            )
            bus.publish(
                {
                    "honeypot_type": "ssh",
                    "event_type": "auth_attempt",
                    "source_ip": "1.2.3.4",
                    "session_id": "sess-abc",
                    "data": {"username": "root", "password": "x"},
                }
            )

            result = bus.query_sessions()
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]["session_id"], "sess-abc")
            self.assertEqual(result[0]["event_count"], 2)
            self.assertEqual(result[0]["source_ip"], "1.2.3.4")
            self.assertIsInstance(result[0]["duration_seconds"], float)
            self.assertIsInstance(result[0]["event_types"], list)
            bus.close()
        finally:
            Path(tmp_path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
