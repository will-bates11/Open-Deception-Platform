"""Tests for SQLite-backed event persistence in EventBus."""

import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent))

from core.event_bus import EventBus


class TestEventBusSQLitePersistence(unittest.TestCase):
    """Test EventBus with SQLite persistence enabled."""

    def setUp(self):
        """Create a temporary database for each test."""
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = self._tmp.name
        self._tmp.close()
        # Remove the file so EventBus creates it fresh
        os.unlink(self.db_path)
        self.event_bus = EventBus(db_path=self.db_path)

    def tearDown(self):
        """Close EventBus and remove temp file."""
        self.event_bus.close()
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)
        # WAL and SHM companion files
        for ext in ("-wal", "-shm"):
            wal = self.db_path + ext
            if os.path.exists(wal):
                os.unlink(wal)

    def _make_event(self, **overrides):
        event = {
            "honeypot_id": "hp-1",
            "honeypot_type": "ssh",
            "event_type": "connection_started",
            "severity": "low",
            "source_ip": "192.168.1.100",
            "data": {"info": "test"},
        }
        event.update(overrides)
        return event

    # -- Database initialisation tests ---

    def test_db_file_created(self):
        """SQLite file should exist after EventBus init."""
        self.assertTrue(os.path.exists(self.db_path))

    def test_events_table_exists(self):
        """The events table should be created on init."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='events'")
        self.assertIsNotNone(cursor.fetchone())
        conn.close()

    def test_indexes_created(self):
        """Expected indexes should be created on the events table."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'")
        index_names = {row[0] for row in cursor.fetchall()}
        conn.close()

        expected = {
            "idx_events_timestamp",
            "idx_events_source_ip",
            "idx_events_source_port",
            "idx_events_event_type",
            "idx_events_honeypot_type",
            "idx_events_protocol",
            "idx_events_severity",
            "idx_events_session_id",
        }
        self.assertTrue(expected.issubset(index_names))

    def test_wal_mode_enabled(self):
        """WAL journal mode should be active."""
        conn = sqlite3.connect(self.db_path)
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        conn.close()
        self.assertEqual(mode, "wal")

    # -- Publish / Persist tests ---

    def test_publish_persists_to_sqlite(self):
        """Published event should be stored in the events table."""
        self.event_bus.publish(self._make_event())
        self.event_bus.flush()

        conn = sqlite3.connect(self.db_path)
        rows = conn.execute("SELECT * FROM events").fetchall()
        conn.close()

        self.assertEqual(len(rows), 1)

    def test_publish_serialises_data_as_json(self):
        """The data column should contain JSON-serialised data."""
        self.event_bus.publish(self._make_event(data={"key": "value", "num": 42}))
        self.event_bus.flush()

        conn = sqlite3.connect(self.db_path)
        row = conn.execute("SELECT data FROM events").fetchone()
        conn.close()

        parsed = json.loads(row[0])
        self.assertEqual(parsed["key"], "value")
        self.assertEqual(parsed["num"], 42)

    def test_publish_stores_all_fields(self):
        """All enriched fields should be stored in the database."""
        self.event_bus.publish(
            self._make_event(
                honeypot_id="hp-99",
                honeypot_type="http",
                event_type="auth_attempt",
                severity="high",
                source_ip="10.0.0.1",
                source_port=4567,
                session_id="sess-abc",
            )
        )
        self.event_bus.flush()

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM events").fetchone()
        conn.close()

        self.assertEqual(row["honeypot_id"], "hp-99")
        self.assertEqual(row["honeypot_type"], "http")
        self.assertEqual(row["protocol"], "http")
        self.assertEqual(row["event_type"], "auth_attempt")
        self.assertEqual(row["severity"], "high")
        self.assertEqual(row["source_ip"], "10.0.0.1")
        self.assertEqual(row["source_port"], 4567)
        self.assertEqual(row["session_id"], "sess-abc")

    def test_publish_still_populates_deque(self):
        """In-memory deque should still be populated alongside SQLite."""
        self.event_bus.publish(self._make_event())
        self.assertEqual(self.event_bus.event_count, 1)

    # -- Query / filter tests ---

    def test_get_events_time_from(self):
        """time_from filter should return only events at or after the timestamp."""
        self.event_bus.publish(self._make_event(timestamp="2024-01-01T00:00:00Z"))
        self.event_bus.publish(self._make_event(timestamp="2024-06-01T00:00:00Z"))
        self.event_bus.publish(self._make_event(timestamp="2024-12-01T00:00:00Z"))

        events = self.event_bus.get_events(time_from="2024-06-01T00:00:00Z")
        self.assertEqual(len(events), 2)
        # Newest first
        self.assertEqual(events[0]["timestamp"], "2024-12-01T00:00:00+00:00")
        self.assertEqual(events[1]["timestamp"], "2024-06-01T00:00:00+00:00")

    def test_get_events_time_to(self):
        """time_to filter should return only events at or before the timestamp."""
        self.event_bus.publish(self._make_event(timestamp="2024-01-01T00:00:00Z"))
        self.event_bus.publish(self._make_event(timestamp="2024-06-01T00:00:00Z"))
        self.event_bus.publish(self._make_event(timestamp="2024-12-01T00:00:00Z"))

        events = self.event_bus.get_events(time_to="2024-06-01T00:00:00Z")
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["timestamp"], "2024-06-01T00:00:00+00:00")
        self.assertEqual(events[1]["timestamp"], "2024-01-01T00:00:00+00:00")

    def test_get_events_time_range(self):
        """Combined time_from + time_to should return events in the range."""
        self.event_bus.publish(self._make_event(timestamp="2024-01-01T00:00:00Z"))
        self.event_bus.publish(self._make_event(timestamp="2024-06-01T00:00:00Z"))
        self.event_bus.publish(self._make_event(timestamp="2024-12-01T00:00:00Z"))

        events = self.event_bus.get_events(
            time_from="2024-03-01T00:00:00Z",
            time_to="2024-09-01T00:00:00Z",
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["timestamp"], "2024-06-01T00:00:00+00:00")

    def test_get_events_source_ip_filter(self):
        """source_ip filter should query SQLite and return matching events."""
        self.event_bus.publish(self._make_event(source_ip="10.0.0.1"))
        self.event_bus.publish(self._make_event(source_ip="10.0.0.2"))
        self.event_bus.publish(self._make_event(source_ip="10.0.0.1"))

        events = self.event_bus.get_events(source_ip="10.0.0.1")
        self.assertEqual(len(events), 2)
        for e in events:
            self.assertEqual(e["source_ip"], "10.0.0.1")

    def test_get_events_combined_sqlite_filters(self):
        """Combining time_from with event_type should intersect filters."""
        self.event_bus.publish(
            self._make_event(
                timestamp="2024-01-01T00:00:00Z",
                event_type="connection_started",
            )
        )
        self.event_bus.publish(
            self._make_event(
                timestamp="2024-06-01T00:00:00Z",
                event_type="auth_attempt",
            )
        )
        self.event_bus.publish(
            self._make_event(
                timestamp="2024-06-02T00:00:00Z",
                event_type="connection_started",
            )
        )

        events = self.event_bus.get_events(
            time_from="2024-05-01T00:00:00Z",
            event_type="connection_started",
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], "connection_started")
        self.assertEqual(events[0]["timestamp"], "2024-06-02T00:00:00+00:00")

    def test_get_events_sqlite_pagination(self):
        """limit and offset should work correctly with SQLite queries."""
        for _ in range(10):
            self.event_bus.publish(self._make_event(source_ip="1.2.3.4"))

        events = self.event_bus.get_events(source_ip="1.2.3.4", limit=3, offset=2)
        self.assertEqual(len(events), 3)

    def test_get_events_sqlite_data_deserialised(self):
        """data column should be deserialised from JSON when reading."""
        self.event_bus.publish(
            self._make_event(
                source_ip="5.5.5.5",
                data={"attack": True, "payload": "test"},
            )
        )

        events = self.event_bus.get_events(source_ip="5.5.5.5")
        self.assertEqual(len(events), 1)
        self.assertIsInstance(events[0]["data"], dict)
        self.assertTrue(events[0]["data"]["attack"])
        self.assertEqual(events[0]["data"]["payload"], "test")

    def test_get_events_without_sqlite_filters_uses_deque(self):
        """When no time/source_ip filters are given, the deque fast-path is used."""
        self.event_bus.publish(self._make_event())
        self.event_bus.publish(self._make_event())

        # This exercises the in-memory path even when SQLite is available
        events = self.event_bus.get_events(limit=10)
        self.assertEqual(len(events), 2)

    # -- total_events_all_time ---

    def test_total_events_all_time_with_sqlite(self):
        """total_events_all_time should reflect the SQLite count."""
        for _ in range(5):
            self.event_bus.publish(self._make_event())

        self.assertEqual(self.event_bus.total_events_all_time, 5)

    def test_total_events_all_time_exceeds_ring_buffer(self):
        """total_events_all_time should count beyond the deque max."""
        bus = EventBus(db_path=self.db_path)
        # Publish more than MAX_EVENTS
        for i in range(EventBus.MAX_EVENTS + 50):
            bus.publish(self._make_event(source_ip=f"10.0.{i // 256}.{i % 256}"))

        self.assertEqual(bus.event_count, EventBus.MAX_EVENTS)
        self.assertEqual(bus.total_events_all_time, EventBus.MAX_EVENTS + 50)
        bus.close()

    def test_count_events_uses_authoritative_sqlite_filters(self):
        """Filtered counts should use persisted events and include exact boundaries."""
        self.event_bus.publish(
            self._make_event(
                timestamp="2026-07-14T08:00:00-04:00",
                event_type="connection_started",
                source_ip="10.0.0.1",
            )
        )
        self.event_bus.publish(
            self._make_event(
                timestamp="2026-07-15T12:00:00+00:00",
                event_type="connection_started",
                source_ip="10.0.0.2",
            )
        )
        self.event_bus.publish(
            self._make_event(
                timestamp="2026-07-15T12:01:00+00:00",
                event_type="auth_attempt",
                severity="high",
                source_ip="10.0.0.2",
            )
        )

        self.assertEqual(self.event_bus.count_events(event_type="connection_started"), 2)
        self.assertEqual(
            self.event_bus.count_events(
                time_from="2026-07-14T12:00:00+00:00",
                time_to="2026-07-14T12:00:00Z",
            ),
            1,
        )
        self.assertEqual(
            self.event_bus.count_events(
                time_from="2026-07-15T12:00:00+00:00",
                time_to="2026-07-15T12:01:00+00:00",
            ),
            2,
        )
        self.assertEqual(self.event_bus.count_events(source_ip="10.0.0.2", severity="high"), 1)

    # -- Backward compatibility ---

    def test_close_idempotent(self):
        """Calling close() multiple times should not raise."""
        self.event_bus.close()
        self.event_bus.close()  # second call should be safe

    # -- Thread safety ---

    def test_concurrent_publish_to_sqlite(self):
        """Concurrent publishes should all persist without errors."""
        num_threads = 5
        events_per_thread = 50

        def publish_events():
            for _ in range(events_per_thread):
                self.event_bus.publish(self._make_event())

        threads = [threading.Thread(target=publish_events) for _ in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(self.event_bus.total_events_all_time, num_threads * events_per_thread)


class TestEventBusMemoryOnly(unittest.TestCase):
    """Test EventBus without SQLite (db_path=None) for backward compatibility."""

    def setUp(self):
        self.event_bus = EventBus()

    def _make_event(self, **overrides):
        event = {
            "honeypot_id": "hp-1",
            "honeypot_type": "ssh",
            "event_type": "connection_started",
            "severity": "low",
            "source_ip": "192.168.1.100",
            "data": {"info": "test"},
        }
        event.update(overrides)
        return event

    def test_no_db_connection(self):
        """Without db_path, _conn should be None."""
        self.assertIsNone(self.event_bus._conn)

    def test_publish_works_without_db(self):
        """Publishing should still work in memory-only mode."""
        result = self.event_bus.publish(self._make_event())
        self.assertEqual(result["id"], 1)
        self.assertEqual(self.event_bus.event_count, 1)

    def test_get_events_with_new_params_returns_empty(self):
        """When SQLite is not available, time filters should fall through to deque path."""
        self.event_bus.publish(self._make_event())

        # source_ip filter triggers SQLite path, but _conn is None so falls to deque
        events = self.event_bus.get_events(source_ip="192.168.1.100")
        # The deque path doesn't apply source_ip, so it returns all events
        self.assertEqual(len(events), 1)

    def test_total_events_all_time_falls_back(self):
        """total_events_all_time should fall back to event_count without db."""
        self.event_bus.publish(self._make_event())
        self.event_bus.publish(self._make_event())
        self.assertEqual(self.event_bus.total_events_all_time, 2)

    def test_count_events_applies_filters_without_persistence(self):
        """Memory-only counts should use the same filters as persisted counts."""
        self.event_bus.publish(self._make_event(timestamp="2026-07-14T08:00:00-04:00", source_ip="10.0.0.1"))
        self.event_bus.publish(
            self._make_event(
                timestamp="2026-07-15T12:00:00+00:00",
                event_type="auth_attempt",
                severity="high",
                source_ip="10.0.0.2",
            )
        )

        self.assertEqual(self.event_bus.count_events(), 2)
        self.assertEqual(self.event_bus.count_events(event_type="connection_started"), 1)
        self.assertEqual(
            len(
                self.event_bus.get_events(
                    time_from="2026-07-14T12:00:00Z",
                    time_to="2026-07-14T12:00:00+00:00",
                )
            ),
            1,
        )
        self.assertEqual(
            self.event_bus.count_events(
                time_from="2026-07-15T00:00:00+00:00",
                source_ip="10.0.0.2",
            ),
            1,
        )

    def test_get_events_existing_filters_still_work(self):
        """Existing event_type, honeypot_type, severity filters should work."""
        self.event_bus.publish(self._make_event(severity="high"))
        self.event_bus.publish(self._make_event(severity="low"))

        events = self.event_bus.get_events(severity="high")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["severity"], "high")

    def test_session_id_in_enriched_event(self):
        """session_id should be included in the enriched event."""
        result = self.event_bus.publish(self._make_event(session_id="sess-123"))
        self.assertEqual(result["session_id"], "sess-123")

    def test_session_id_defaults_to_empty(self):
        """session_id should default to empty string when not provided."""
        result = self.event_bus.publish(self._make_event())
        self.assertEqual(result["session_id"], "")


class TestOrchestratorEventsDbPath(unittest.TestCase):
    """Test Orchestrator._resolve_events_db_path static method."""

    def test_sqlite_url_returns_path(self):
        """A SQLite DATABASE_URL should produce a data/events.db path."""
        from core.orchestrator import Orchestrator

        result = Orchestrator._resolve_events_db_path("sqlite:///data/app.db")
        self.assertIsNotNone(result)
        self.assertTrue(result.endswith("events.db"))
        self.assertIn("data", result)

    def test_none_url_returns_none(self):
        """When DATABASE_URL is None, events db path should be None."""
        from core.orchestrator import Orchestrator

        result = Orchestrator._resolve_events_db_path(None)
        self.assertIsNone(result)

    def test_postgres_url_returns_none(self):
        """A PostgreSQL DATABASE_URL should return None (not SQLite)."""
        from core.orchestrator import Orchestrator

        result = Orchestrator._resolve_events_db_path("postgresql://user:pass@host/db")
        self.assertIsNone(result)

    def test_sqlite_case_insensitive(self):
        """SQLite detection should be case-insensitive."""
        from core.orchestrator import Orchestrator

        result = Orchestrator._resolve_events_db_path("SQLite:///data/app.db")
        self.assertIsNotNone(result)


class TestEventBusSQLiteErrorHandling(unittest.TestCase):
    """Test that SQLite errors don't break the EventBus."""

    def test_publish_survives_sqlite_failure(self):
        """If the SQLite insert fails, publish still returns the event."""
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        os.unlink(db_path)

        bus = EventBus(db_path=db_path)

        # Force a SQLite error by closing the connection
        bus._conn.close()
        bus._conn = sqlite3.connect(db_path, check_same_thread=False)
        # Drop the table to cause an insert error
        bus._conn.execute("DROP TABLE events")
        bus._conn.commit()

        # Publish should still succeed (in-memory)
        result = bus.publish(
            {
                "honeypot_id": "hp-1",
                "event_type": "test",
                "data": {},
            }
        )
        self.assertIsNotNone(result)
        # The identifier is reserved before the write is attempted, so the
        # event keeps it for subscribers even though the write then fails.
        self.assertIsNotNone(result["id"])
        self.assertTrue(bus.flush())
        self.assertEqual(bus.event_count, 1)

        bus.close()
        os.unlink(db_path)
        for ext in ("-wal", "-shm"):
            wal = db_path + ext
            if os.path.exists(wal):
                os.unlink(wal)

    def test_init_with_bad_path_falls_back(self):
        """If the db path is truly invalid, EventBus should fall back to memory-only."""
        # Use a path that can't be created (empty string triggers no directory issue)
        bus = EventBus(db_path="")
        # Should still work in memory-only mode
        result = bus.publish(
            {
                "honeypot_id": "hp-1",
                "event_type": "test",
                "data": {},
            }
        )
        self.assertIsNotNone(result)
        self.assertEqual(result["id"], 1)

    def test_db_parent_directories_created(self):
        """EventBus should create parent directories for the db file."""
        tmp_dir = tempfile.mkdtemp()
        nested_path = os.path.join(tmp_dir, "a", "b", "c", "events.db")

        bus = EventBus(db_path=nested_path)
        self.assertTrue(os.path.exists(nested_path))

        bus.close()
        # Cleanup
        import shutil

        shutil.rmtree(tmp_dir)


if __name__ == "__main__":
    unittest.main()
