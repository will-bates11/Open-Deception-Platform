import json
import logging
import os
import queue
import sqlite3
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set

from core.brute_force_detector import BruteForceDetector
from core.event_schema import normalize_event, normalize_ip, parse_trusted_proxies
from core.monitoring import monitoring


class EventBusError(Exception):
    """Base exception for EventBus errors."""

    pass


class EventBus:
    """Thread-safe event bus with ring buffer storage and optional SQLite persistence.

    Keeps the most recent 1000 events in memory. When a db_path is provided,
    events are persisted to SQLite, which is then authoritative for queries.
    Supports publishing, querying with filters, and real-time subscriptions for
    SSE streaming.
    """

    MAX_EVENTS = 1000
    # Rows waiting to be written. When the queue is full, further events are
    # still delivered to subscribers and plugins but are not persisted.
    WRITE_QUEUE_SIZE = 20000
    # A batch is committed when it reaches this many rows or this many seconds
    # after its first row was queued, whichever comes first.
    WRITE_BATCH_SIZE = 1000
    WRITE_BATCH_SECONDS = 0.05
    # Event IDs are reserved in the database in blocks of this size, so an ID
    # that was handed out is never issued again, even after a crash.
    ID_RESERVATION_BLOCK = 1000

    def __init__(
        self,
        plugin_manager: Optional[Any] = None,
        db_path: Optional[str] = None,
        trusted_proxy_cidrs: Optional[List[str]] = None,
    ):
        self.logger = logging.getLogger(__name__)
        self._events: deque = deque(maxlen=self.MAX_EVENTS)
        self._lock = threading.Lock()
        self._counter = 0
        self._subscribers: List[Callable[[Dict[str, Any]], None]] = []
        self._subscribers_lock = threading.Lock()
        self._plugin_manager = plugin_manager
        self._db_path = db_path
        self._conn: Optional[sqlite3.Connection] = None
        self._db_lock = threading.Lock()
        # Reads use their own connection. In WAL mode a reader does not block
        # the writer, so slow analytics queries cannot delay event capture.
        self._read_conn: Optional[sqlite3.Connection] = None
        self._read_lock = threading.Lock()
        # Persistence is batched. ``publish`` reserves the event ID and queues
        # the row; one writer thread commits queued rows together, so a burst
        # of events costs one transaction instead of one per event.
        self._id_lock = threading.Lock()
        self._next_id = 1
        self._id_ceiling = 0
        self._pending: queue.Queue[Optional[tuple]] = queue.Queue(maxsize=self.WRITE_QUEUE_SIZE)
        self._write_state = threading.Condition()
        self._queued_count = 0
        self._written_count = 0
        self._flush_now = threading.Event()
        self._writer: Optional[threading.Thread] = None
        self._last_overflow_log = 0.0
        proxy_values = trusted_proxy_cidrs
        if proxy_values is None:
            proxy_values = os.getenv("EVENT_TRUSTED_PROXY_CIDRS", "").split(",")
        self._trusted_proxies = parse_trusted_proxies(proxy_values)

        # Brute force detection
        self.brute_force_detector = BruteForceDetector()
        self._brute_force_emitted: Set[str] = set()

        if db_path:
            self._init_db(db_path)

    def _init_db(self, db_path: str) -> None:
        """Initialize the SQLite database for event persistence.

        Creates parent directories, connects with WAL mode, and creates the
        events table and indexes if they don't exist.
        """
        # A store may be initialized again, for example on reopen. Rows queued
        # for the previous connection are written to it first.
        self._stop_writer()
        try:
            # Create parent directories if needed
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)

            self._conn = sqlite3.connect(db_path, check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL")
            # In WAL mode NORMAL stays consistent across crashes and only risks
            # the most recent transactions on power loss, while avoiding a
            # filesystem sync for every single event.
            self._conn.execute("PRAGMA synchronous=NORMAL")

            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    honeypot_id TEXT,
                    honeypot_type TEXT,
                    protocol TEXT,
                    event_type TEXT,
                    severity TEXT,
                    source_ip TEXT,
                    source_port INTEGER,
                    session_id TEXT,
                    data TEXT
                )
            """)

            columns = {row[1] for row in self._conn.execute("PRAGMA table_info(events)")}
            needs_backfill = False
            if "protocol" not in columns:
                self._conn.execute("ALTER TABLE events ADD COLUMN protocol TEXT")
                needs_backfill = True
            if "source_port" not in columns:
                self._conn.execute("ALTER TABLE events ADD COLUMN source_port INTEGER")
                needs_backfill = True
            if needs_backfill:
                self._backfill_canonical_fields()

            # Create indexes for common query patterns
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events (source_ip)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source_port ON events (source_port)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_event_type ON events (event_type)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_honeypot_type ON events (honeypot_type)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_protocol ON events (protocol)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON events (severity)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_session_id ON events (session_id)")
            # Composite indexes for the dashboard and analytics query shapes.
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_activity ON events "
                "(timestamp, protocol, honeypot_type, severity, event_type, source_ip)"
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_severity_time ON events (severity, timestamp)")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_source_time ON events (source_ip, timestamp, honeypot_type)"
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_session_time ON events (session_id, timestamp)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_asset_time ON events (honeypot_id, timestamp)")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_auth_time ON events (timestamp) WHERE " + self._AUTH_EVENT_FILTER
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS activity_rollup ("
                "hour TEXT NOT NULL, protocol TEXT NOT NULL, severity TEXT NOT NULL, event_type TEXT NOT NULL, "
                "count INTEGER NOT NULL, PRIMARY KEY (hour, protocol, severity, event_type)) WITHOUT ROWID"
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS credential_rollup ("
                "day TEXT NOT NULL, username TEXT NOT NULL, password TEXT NOT NULL, protocol TEXT NOT NULL, "
                "count INTEGER NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, "
                "PRIMARY KEY (username, password, day, protocol)) WITHOUT ROWID"
            )
            self._migrate()

            self._conn.commit()
            self._read_conn = sqlite3.connect(db_path, check_same_thread=False)
            self._start_writer()
            self.logger.info(f"SQLite event persistence initialized at {db_path}")
        except Exception as e:
            self.logger.error(f"Failed to initialize SQLite event persistence: {e}")
            self._conn = None
            self._read_conn = None

    _INSERT_EVENT = (
        "INSERT INTO events (id, timestamp, honeypot_id, honeypot_type, protocol, event_type, "
        "severity, source_ip, source_port, session_id, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )

    def _reserve_id_block(self, conn: sqlite3.Connection, first_free: int) -> None:
        """Record in the database that IDs up to a new ceiling may be in use.

        SQLite never issues an AUTOINCREMENT ID at or below the stored
        sequence value. Raising it ahead of use means that IDs handed to
        subscribers and plugins before a crash are skipped after a restart
        instead of being given to different events.
        """
        ceiling = first_free - 1 + self.ID_RESERVATION_BLOCK
        updated = conn.execute("UPDATE sqlite_sequence SET seq = ? WHERE name = 'events'", (ceiling,)).rowcount
        if not updated:
            conn.execute("INSERT INTO sqlite_sequence (name, seq) VALUES ('events', ?)", (ceiling,))
        conn.commit()
        self._id_ceiling = ceiling

    def _stop_writer(self) -> None:
        """Write everything queued so far and stop the writer thread."""
        with self._id_lock:
            writer = self._writer
            self._writer = None
            if writer is not None:
                # Queued under the ID lock, so no row can follow the stop
                # marker and a clean shutdown loses no event.
                self._pending.put(None)
        if writer is not None:
            writer.join(timeout=30)

    def _start_writer(self) -> None:
        """Seed the ID counter from the store and start the writer thread."""
        conn = self._conn
        if conn is None:
            return
        stored = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'events'").fetchone()
        highest = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
        with self._id_lock:
            self._next_id = max(stored[0] if stored else 0, highest) + 1
            self._reserve_id_block(conn, self._next_id)
        self._flush_now.clear()
        self._writer = threading.Thread(target=self._write_loop, name="event-writer", daemon=True)
        self._writer.start()

    def _write_loop(self) -> None:
        """Commit queued rows in batches until the stop marker arrives."""
        while True:
            row = self._pending.get()
            if row is None:
                return
            batch = [row]
            # Give a burst a moment to accumulate unless a reader is waiting.
            deadline = time.monotonic() + self.WRITE_BATCH_SECONDS
            stop = False
            while len(batch) < self.WRITE_BATCH_SIZE:
                remaining = deadline - time.monotonic()
                try:
                    if self._flush_now.is_set() or remaining <= 0:
                        row = self._pending.get_nowait()
                    else:
                        row = self._pending.get(timeout=min(remaining, 0.005))
                except queue.Empty:
                    if self._flush_now.is_set() or remaining <= 0:
                        break
                    continue
                if row is None:
                    stop = True
                    break
                batch.append(row)
            self._write_batch(batch)
            if stop:
                return

    def _write_batch(self, batch: List[tuple]) -> None:
        """Insert a batch of rows and update the rollups in one transaction."""
        try:
            with self._db_lock:
                conn = self._conn
                if conn is None:
                    raise EventBusError("event store is closed")
                try:
                    conn.executemany(self._INSERT_EVENT, batch)
                    # Rows are queued in ID order, so the batch covers one
                    # range of IDs that no other batch contains.
                    id_range = (batch[0][0], batch[-1][0])
                    conn.execute(  # nosec B608
                        self._ACTIVITY_ROLLUP_UPSERT.format(where="id >= ? AND id <= ?"), id_range
                    )
                    conn.execute(  # nosec B608
                        self._CREDENTIAL_ROLLUP_UPSERT.format(where="id >= ? AND id <= ?"), id_range
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
        except Exception as e:
            for _ in batch:
                monitoring.record_persist_failure()
            self.logger.error(f"Failed to persist {len(batch)} events to SQLite: {e}")
        finally:
            with self._write_state:
                self._written_count += len(batch)
                if self._written_count >= self._queued_count:
                    self._flush_now.clear()
                self._write_state.notify_all()

    def flush(self, timeout: float = 10.0) -> bool:
        """Wait until every event published so far has been written.

        Returns False when the writer did not catch up within ``timeout``.
        """
        with self._write_state:
            target = self._queued_count
            if self._written_count >= target:
                return True
            self._flush_now.set()
            return self._write_state.wait_for(lambda: self._written_count >= target, timeout=timeout)

    def _queue_row(self, enriched: Dict[str, Any]) -> Optional[int]:
        """Reserve the event ID and queue the row. Returns None when the store is closed."""
        with self._id_lock:
            if self._conn is None or self._writer is None:
                return None
            if self._next_id > self._id_ceiling:
                with self._db_lock:
                    if self._conn is None:
                        return None
                    self._reserve_id_block(self._conn, self._next_id)
            event_id = self._next_id
            self._next_id += 1
            row = (
                event_id,
                enriched["timestamp"],
                enriched["honeypot_id"],
                enriched["honeypot_type"],
                enriched["protocol"],
                enriched["event_type"],
                enriched["severity"],
                enriched["source_ip"],
                enriched["source_port"],
                enriched["session_id"],
                json.dumps(enriched["data"]),
            )
            # Queued under the ID lock so that queue order equals ID order.
            try:
                self._pending.put_nowait(row)
            except queue.Full:
                monitoring.record_persist_failure()
                now = time.monotonic()
                if now - self._last_overflow_log >= 5:
                    self._last_overflow_log = now
                    self.logger.error(
                        "Event write queue is full (%d rows); events are not being persisted", self.WRITE_QUEUE_SIZE
                    )
                return event_id
            with self._write_state:
                self._queued_count += 1
        return event_id

    # Events counted by credential analytics. Kept as one literal so that the
    # partial index and the query use an identical predicate.
    _AUTH_EVENT_FILTER = "(event_type LIKE '%auth%' OR event_type LIKE '%login%')"
    _SCHEMA_VERSION = 2

    # Rollups hold per-hour activity counts and per-day credential counts so
    # that long ranges are answered from a few thousand summary rows instead of
    # every event. They are written in the same transaction as the event.
    _ACTIVITY_ROLLUP_SELECT = (
        "SELECT substr(timestamp, 1, 13), COALESCE(NULLIF(protocol, ''), NULLIF(honeypot_type, ''), 'other'), "
        "COALESCE(NULLIF(severity, ''), 'unknown'), COALESCE(NULLIF(event_type, ''), 'unknown'), COUNT(*) "
        "FROM events WHERE {where} GROUP BY 1, 2, 3, 4"
    )
    _ACTIVITY_ROLLUP_UPSERT = (
        "INSERT INTO activity_rollup (hour, protocol, severity, event_type, count) "
        + _ACTIVITY_ROLLUP_SELECT
        + " ON CONFLICT (hour, protocol, severity, event_type) DO UPDATE SET count = count + excluded.count"
    )
    _CREDENTIAL_ROLLUP_SELECT = (
        "SELECT substr(timestamp, 1, 10), COALESCE(json_extract(data, '$.username'), ''), "
        "COALESCE(json_extract(data, '$.password'), ''), COALESCE(honeypot_type, ''), "
        "COUNT(*), MIN(timestamp), MAX(timestamp) FROM events WHERE {where} AND "
        + _AUTH_EVENT_FILTER
        + " AND json_valid(data) AND (COALESCE(json_extract(data, '$.username'), '') != '' "
        "OR COALESCE(json_extract(data, '$.password'), '') != '') GROUP BY 1, 2, 3, 4"
    )
    _CREDENTIAL_ROLLUP_UPSERT = (
        "INSERT INTO credential_rollup (day, username, password, protocol, count, first_seen, last_seen) "
        + _CREDENTIAL_ROLLUP_SELECT
        + " ON CONFLICT (username, password, day, protocol) DO UPDATE SET count = count + excluded.count, "
        "first_seen = MIN(first_seen, excluded.first_seen), last_seen = MAX(last_seen, excluded.last_seen)"
    )
    # Ranges longer than this are answered from the rollups. Shorter ranges
    # read the events directly, which is already fast for them.
    _ROLLUP_MIN_RANGE_SECONDS = 48 * 3600
    _HOUR_MICROS = 3600 * 1_000_000
    _DAY_MICROS = 24 * _HOUR_MICROS

    def _migrate(self) -> None:
        """Bring an existing event store up to the current schema version, once."""
        if self._conn is None:
            return
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if version >= self._SCHEMA_VERSION:
            return
        if version < 1:
            # Range filters compare the timestamp column as text so that the
            # index can be used. That is only correct when every stored value
            # has the same UTC ISO 8601 shape that ``normalize_event`` produces.
            rows = self._conn.execute("SELECT id, timestamp FROM events WHERE timestamp NOT LIKE '%+00:00'").fetchall()
            for row_id, value in rows:
                canonical = self._canonical_timestamp(value) or "1970-01-01T00:00:00+00:00"
                self._conn.execute("UPDATE events SET timestamp = ? WHERE id = ?", (canonical, row_id))
        self._rebuild_rollups(self._conn)
        self._conn.execute(f"PRAGMA user_version = {self._SCHEMA_VERSION}")

    def _rebuild_rollups(self, conn: sqlite3.Connection) -> None:
        """Recompute both rollups from the stored events."""
        conn.execute("DELETE FROM activity_rollup")
        conn.execute("DELETE FROM credential_rollup")
        conn.execute(self._ACTIVITY_ROLLUP_UPSERT.format(where="1"))  # nosec B608
        conn.execute(self._CREDENTIAL_ROLLUP_UPSERT.format(where="1"))  # nosec B608

    def rebuild_rollups(self) -> None:
        """Recompute the rollups after events were written without ``publish``."""
        self.flush()
        with self._db_lock:
            if self._conn is None:
                return
            self._rebuild_rollups(self._conn)
            self._conn.commit()

    def _refresh_rollups(self, conn: sqlite3.Connection, hours: Set[str]) -> None:
        """Recompute the rollup rows of the given hours and of the days they fall in."""
        for unit, table, column, upsert in (
            (sorted(hours), "activity_rollup", "hour", self._ACTIVITY_ROLLUP_UPSERT),
            (sorted({hour[:10] for hour in hours}), "credential_rollup", "day", self._CREDENTIAL_ROLLUP_UPSERT),
        ):
            for prefix in unit:
                conn.execute(f"DELETE FROM {table} WHERE {column} = ?", (prefix,))  # nosec B608
                # Every stored timestamp starts with its day and hour, so a
                # prefix range selects exactly the events of that unit and can
                # use the timestamp index. "~" sorts after every valid character.
                conn.execute(  # nosec B608
                    upsert.format(where="timestamp >= ? AND timestamp < ?"), (prefix, prefix + "~")
                )

    @classmethod
    def _timestamp_from_micros(cls, micros: int) -> str:
        """Return integer microseconds since the Unix epoch as canonical UTC text."""
        return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=micros)).isoformat()

    @staticmethod
    def _canonical_timestamp(value: Any) -> Optional[str]:
        """Return an ISO 8601 value as canonical UTC text, or None when invalid."""
        if isinstance(value, datetime):
            parsed = value
        elif isinstance(value, str):
            try:
                parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            except ValueError:
                return None
        else:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()

    @classmethod
    def _micros(cls, value: Any) -> int:
        """Return a timestamp as integer microseconds since the Unix epoch."""
        canonical = cls._canonical_timestamp(value)
        if canonical is None:
            raise ValueError("Invalid timestamp")
        delta = datetime.fromisoformat(canonical) - datetime(1970, 1, 1, tzinfo=timezone.utc)
        return delta // timedelta(microseconds=1)

    def _time_conditions(
        self, time_from: Optional[str], time_to: Optional[str], conditions: list, params: list
    ) -> bool:
        """Append index-friendly time range conditions.

        Returns False when a supplied bound is not a valid timestamp, in which
        case the query cannot match anything.
        """
        for bound, operator in ((time_from, ">="), (time_to, "<=")):
            if not bound:
                continue
            canonical = self._canonical_timestamp(bound)
            if canonical is None:
                return False
            conditions.append(f"timestamp {operator} ?")
            params.append(canonical)
        return True

    def _fetch(self, sql: str, params: Any = ()) -> tuple:
        """Run a read query on the read connection and return (rows, column names)."""
        # Queries must see every event that was published before them.
        self.flush()
        with self._read_lock:
            conn = self._read_conn
            if conn is None:
                raise EventBusError("event store is not available")
            cursor = conn.execute(sql, params)
            return cursor.fetchall(), [description[0] for description in cursor.description]

    def _backfill_canonical_fields(self) -> None:
        """Normalize canonical columns for events written by older releases."""
        if self._conn is None:
            return
        self._conn.row_factory = sqlite3.Row
        try:
            rows = self._conn.execute("SELECT * FROM events").fetchall()
            for row in rows:
                event = dict(row)
                try:
                    event["data"] = json.loads(event.get("data") or "{}")
                except (json.JSONDecodeError, TypeError):
                    event["data"] = {}
                try:
                    normalized = normalize_event(event, trusted_proxies=self._trusted_proxies)
                except (TypeError, ValueError):
                    event["timestamp"] = "1970-01-01T00:00:00+00:00"
                    normalized = normalize_event(event, trusted_proxies=self._trusted_proxies)
                self._conn.execute(
                    """UPDATE events
                       SET timestamp = ?, honeypot_type = ?, protocol = ?, event_type = ?,
                           severity = ?, source_ip = ?, source_port = ?, session_id = ?
                       WHERE id = ?""",
                    (
                        normalized["timestamp"],
                        normalized["honeypot_type"],
                        normalized["protocol"],
                        normalized["event_type"],
                        normalized["severity"],
                        normalized["source_ip"],
                        normalized["source_port"],
                        normalized["session_id"],
                        row["id"],
                    ),
                )
        finally:
            self._conn.row_factory = None

    def publish(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Publish an event to the bus.

        Assigns an auto-incrementing ID and timestamp (if not present),
        stores the event in the in-memory deque and optionally in SQLite,
        notifies subscribers, and forwards to plugins.

        Args:
            event: Event dict with keys like honeypot_id, honeypot_type,
                   event_type, severity, source_ip, data.

        Returns:
            The enriched event dict with id and timestamp.
        """
        enriched = normalize_event(event, trusted_proxies=self._trusted_proxies)
        enriched["honeypot_id"] = str(event.get("honeypot_id") or "")

        # With persistence the database row ID is the event ID, so an event has
        # one stable identifier through every endpoint and across restarts. The
        # process-local counter is used only in memory-only mode.
        event_id: Optional[int] = None
        if self._conn is not None:
            try:
                event_id = self._queue_row(enriched)
            except Exception as e:
                monitoring.record_persist_failure()
                self.logger.error(f"Failed to queue event for persistence: {e}")
        if event_id is None:
            with self._lock:
                self._counter += 1
                event_id = self._counter

        enriched["id"] = event_id
        with self._lock:
            self._events.append(enriched)

        self.logger.debug(f"Event published: id={event_id} type={enriched['event_type']}")
        monitoring.record_event(enriched)

        # Brute force detection for auth events (guard against recursion)
        self._check_brute_force(enriched)

        # Notify subscribers (for SSE streaming)
        self._notify_subscribers(enriched)

        # Forward to plugin manager
        if self._plugin_manager:
            try:
                self._plugin_manager.notify_event(enriched)
            except Exception as e:
                self.logger.error(f"Error forwarding event to plugin manager: {e}")

        return enriched

    # -- Auth event patterns that trigger brute force tracking ----------
    _AUTH_EVENT_PATTERNS = ("auth_attempt", "login_attempt")

    def _check_brute_force(self, event: Dict[str, Any]) -> None:
        """Inspect *event* for auth attempts and track them in the detector.

        If the brute force threshold is exceeded for the first time in the
        current window, auto-publish a ``brute_force_detected`` event.

        Skips ``brute_force_detected`` events to prevent infinite recursion.
        """
        event_type = event.get("event_type", "")

        # Guard: never recurse on our own synthetic events
        if event_type == "brute_force_detected":
            return

        # Only process auth-related events
        if not any(pattern in event_type for pattern in self._AUTH_EVENT_PATTERNS):
            return

        source_ip = event.get("source_ip", "")
        if not source_ip:
            return

        honeypot_type = event.get("honeypot_type", "")
        success = event.get("data", {}).get("success", False) if isinstance(event.get("data"), dict) else False

        # Clean the emitted set BEFORE recording so that expired IPs can re-trigger
        self._clean_brute_force_emitted()

        threshold_just_exceeded = self.brute_force_detector.record_attempt(source_ip, honeypot_type, success)

        if threshold_just_exceeded and source_ip not in self._brute_force_emitted:
            self._brute_force_emitted.add(source_ip)
            self.publish(
                {
                    "honeypot_id": "",
                    "honeypot_type": "",
                    "event_type": "brute_force_detected",
                    "severity": "high",
                    "source_ip": source_ip,
                    "data": {
                        "source_ip": source_ip,
                        "attempt_count": self.brute_force_detector.get_attempt_count(source_ip),
                        "protocols_targeted": self.brute_force_detector.get_protocols_targeted(source_ip),
                        "threshold": self.brute_force_detector.threshold,
                        "window_seconds": self.brute_force_detector.window_seconds,
                    },
                }
            )

    def _clean_brute_force_emitted(self) -> None:
        """Remove IPs from the emitted set whose attempts have all expired."""
        stale = set()
        for ip in self._brute_force_emitted:
            if self.brute_force_detector.get_attempt_count(ip) == 0:
                stale.add(ip)
        self._brute_force_emitted -= stale

    @staticmethod
    def _timestamp_value(value: Any) -> Optional[float]:
        """Normalize an ISO8601 value to a UTC timestamp for comparisons."""
        if not isinstance(value, str):
            return None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.timestamp()
        except ValueError:
            return None

    def get_events(
        self,
        limit: int = 50,
        offset: int = 0,
        honeypot_id: Optional[str] = None,
        event_type: Optional[str] = None,
        honeypot_type: Optional[str] = None,
        protocol: Optional[str] = None,
        severity: Optional[str] = None,
        time_from: Optional[str] = None,
        time_to: Optional[str] = None,
        source_ip: Optional[str] = None,
        source_port: Optional[int] = None,
        session_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve events with optional filtering.

        Queries SQLite whenever persistence is configured, so listings, counts,
        and pagination cover the full history. The in-memory buffer is used only
        in memory-only mode.

        Args:
            limit: Maximum number of events to return (default 50).
            offset: Number of events to skip (default 0).
            event_type: Filter by event type (e.g. 'connection_started').
            honeypot_type: Filter by honeypot type (e.g. 'ssh').
            protocol: Filter by canonical protocol name (e.g. 'ssh').
            severity: Filter by severity level (e.g. 'high').
            time_from: Filter events from this ISO8601 timestamp (inclusive).
            time_to: Filter events up to this ISO8601 timestamp (inclusive).
            source_ip: Filter by source IP address.
            source_port: Filter by source port.
            session_id: Filter by session ID.

        Returns:
            List of event dicts, ordered newest-first.
        """
        if source_ip is not None:
            source_ip = normalize_ip(source_ip)
            if not source_ip:
                return []
        # Persistent storage is authoritative whenever it is configured. The
        # in-memory buffer only holds the most recent events of this process.
        if self._conn is not None:
            return self._query_sqlite(
                limit=limit,
                offset=offset,
                honeypot_id=honeypot_id,
                event_type=event_type,
                honeypot_type=honeypot_type,
                protocol=protocol,
                severity=severity,
                time_from=time_from,
                time_to=time_to,
                source_ip=source_ip,
                source_port=source_port,
                session_id=session_id,
            )

        # Memory-only mode
        with self._lock:
            events = list(self._events)

        # Apply filters
        if honeypot_id:
            events = [e for e in events if e.get("honeypot_id") == honeypot_id]
        if event_type:
            events = [e for e in events if e.get("event_type") == event_type]
        if honeypot_type:
            events = [e for e in events if e.get("honeypot_type") == honeypot_type]
        if protocol:
            events = [e for e in events if e.get("protocol") == protocol]
        if severity:
            events = [e for e in events if e.get("severity") == severity]
        if session_id:
            events = [e for e in events if e.get("session_id") == session_id]
        if source_ip:
            events = [e for e in events if e.get("source_ip") == source_ip]
        if source_port:
            events = [e for e in events if e.get("source_port") == source_port]
        if time_from:
            time_from_value = self._timestamp_value(time_from)
            events = [
                event
                for event in events
                if time_from_value is not None
                and (event_time := self._timestamp_value(event.get("timestamp"))) is not None
                and event_time >= time_from_value
            ]
        if time_to:
            time_to_value = self._timestamp_value(time_to)
            events = [
                event
                for event in events
                if time_to_value is not None
                and (event_time := self._timestamp_value(event.get("timestamp"))) is not None
                and event_time <= time_to_value
            ]

        # Return newest first
        events.reverse()

        # Apply pagination
        return events[offset : offset + limit]

    def _query_sqlite(
        self,
        limit: int = 50,
        offset: int = 0,
        honeypot_id: Optional[str] = None,
        event_type: Optional[str] = None,
        honeypot_type: Optional[str] = None,
        protocol: Optional[str] = None,
        severity: Optional[str] = None,
        time_from: Optional[str] = None,
        time_to: Optional[str] = None,
        source_ip: Optional[str] = None,
        source_port: Optional[int] = None,
        session_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Query SQLite for events with dynamic WHERE clause.

        Returns:
            List of event dicts, ordered newest-first.
        """
        conditions = []
        params: list = []

        if honeypot_id:
            conditions.append("honeypot_id = ?")
            params.append(honeypot_id)
        if event_type:
            conditions.append("event_type = ?")
            params.append(event_type)
        if honeypot_type:
            conditions.append("honeypot_type = ?")
            params.append(honeypot_type)
        if protocol:
            conditions.append("protocol = ?")
            params.append(protocol)
        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if not self._time_conditions(time_from, time_to, conditions, params):
            return []
        if source_ip:
            conditions.append("source_ip = ?")
            params.append(source_ip)
        if source_port:
            conditions.append("source_port = ?")
            params.append(source_port)
        if session_id:
            conditions.append("session_id = ?")
            params.append(session_id)

        where_clause = ""
        if conditions:
            where_clause = "WHERE " + " AND ".join(conditions)

        query = "SELECT * FROM events " + where_clause + " ORDER BY id DESC LIMIT ? OFFSET ?"  # nosec B608
        params.extend([limit, offset])

        if self._conn is None:
            return []
        try:
            rows, columns = self._fetch(query, params)

            events = []
            for row in rows:
                event = dict(zip(columns, row))
                # Deserialize JSON data
                if event.get("data"):
                    try:
                        event["data"] = json.loads(event["data"])
                    except (json.JSONDecodeError, TypeError):
                        event["data"] = {}
                else:
                    event["data"] = {}
                events.append(normalize_event(event, trusted_proxies=self._trusted_proxies))

            return events
        except Exception as e:
            self.logger.error(f"Failed to query SQLite for events: {e}")
            return []

    _SEVERITY_RANK_SQL = (
        "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END"
    )
    _SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    _SEARCH_COLUMNS = ("event_type", "source_ip", "session_id", "honeypot_id")
    _EXACT_FILTER_COLUMNS = (
        "honeypot_id",
        "event_type",
        "honeypot_type",
        "protocol",
        "severity",
        "source_ip",
        "source_port",
        "session_id",
    )

    def search_events(
        self,
        limit: int = 50,
        offset: int = 0,
        search: Optional[str] = None,
        order: str = "newest",
        **filters: Any,
    ) -> Dict[str, Any]:
        """Return one page of matching events together with totals for the whole match.

        Args:
            limit: Maximum number of events in the page.
            offset: Number of matching events to skip.
            search: Case-insensitive text matched against event type, source
                address, session ID, and asset ID.
            order: ``newest`` (default), ``oldest``, or ``severity`` (most severe
                first, newest first within a severity).
            **filters: The exact-match and time filters accepted by ``get_events``.

        Returns:
            Dict with ``events`` (the page), ``total`` (all matching events),
            ``high_priority`` (matching high and critical events), and
            ``unique_sources`` (distinct source addresses among the matches).
        """
        empty = {"events": [], "total": 0, "high_priority": 0, "unique_sources": 0}
        needle = (search or "").strip().lower()
        source_ip = filters.get("source_ip")
        if source_ip is not None:
            filters["source_ip"] = normalize_ip(source_ip)
            if not filters["source_ip"]:
                return empty

        if self._conn is None:
            events = self.get_events(limit=self.MAX_EVENTS, **filters)
            if needle:
                events = [
                    event
                    for event in events
                    if any(
                        needle in str(value or "").lower()
                        for value in (
                            event.get("event_type"),
                            str(event.get("event_type") or "").replace("_", " "),
                            event.get("source_ip"),
                            event.get("session_id"),
                            event.get("honeypot_id"),
                        )
                    )
                ]
            if order == "oldest":
                events.reverse()
            elif order == "severity":
                events.sort(key=lambda event: -self._SEVERITY_RANK.get(str(event.get("severity")), 0))
            return {
                "events": events[offset : offset + limit],
                "total": len(events),
                "high_priority": sum(1 for event in events if event.get("severity") in ("high", "critical")),
                "unique_sources": len({event.get("source_ip") for event in events if event.get("source_ip")}),
            }

        conditions: list = []
        params: list = []
        for column in self._EXACT_FILTER_COLUMNS:
            value = filters.get(column)
            if value:
                conditions.append(f"{column} = ?")
                params.append(value)
        if not self._time_conditions(filters.get("time_from"), filters.get("time_to"), conditions, params):
            return empty
        if needle:
            # Escape LIKE wildcards so the text is matched literally. LIKE
            # already ignores ASCII case, so the columns are compared as stored.
            def like_pattern(text: str) -> str:
                return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"

            clauses = [f"{column} LIKE ? ESCAPE '\\'" for column in self._SEARCH_COLUMNS]
            params.extend([like_pattern(needle)] * len(self._SEARCH_COLUMNS))
            if " " in needle:
                # Event types are stored with underscores and shown with
                # spaces, so text typed with spaces also matches them.
                clauses.append("event_type LIKE ? ESCAPE '\\'")
                params.append(like_pattern(needle.replace(" ", "_")))
            conditions.append("(" + " OR ".join(clauses) + ")")
        where = f" WHERE {' AND '.join(conditions)}" if conditions else ""
        ordering = {
            "oldest": "id ASC",
            "severity": f"{self._SEVERITY_RANK_SQL} DESC, id DESC",
        }.get(order, "id DESC")
        try:
            rows, columns = self._fetch(  # nosec B608
                f"SELECT * FROM events{where} ORDER BY {ordering} LIMIT ? OFFSET ?", (*params, limit, offset)
            )
            if needle or any(filters.get(column) for column in self._EXACT_FILTER_COLUMNS):
                total, high_priority, unique_sources = self._fetch(  # nosec B608
                    "SELECT COUNT(*), COALESCE(SUM(severity IN ('high', 'critical')), 0), "
                    f"COUNT(DISTINCT NULLIF(source_ip, '')) FROM events{where}",
                    params,
                )[0][0]
            else:
                # Only a time range applies, which the indexes answer without
                # visiting every matching row once per aggregate.
                bounds = (
                    self._canonical_timestamp(filters.get("time_from")) or "",
                    self._canonical_timestamp(filters.get("time_to")) or "~",
                )
                total, high_priority = self._fetch(
                    "SELECT COUNT(*), COALESCE(SUM(severity IN ('high', 'critical')), 0) FROM events "
                    "WHERE timestamp >= ? AND timestamp <= ?",
                    bounds,
                )[0][0]
                long_range = not filters.get("time_from") or (
                    self._micros(filters.get("time_to") or datetime.now(timezone.utc).isoformat())
                    - self._micros(filters["time_from"])
                    > self._ROLLUP_MIN_RANGE_SECONDS * 1_000_000
                )
                unique_sources = self._count_unique_sources(bounds, long_range)
        except Exception as e:
            self.logger.error(f"Failed to search events in SQLite: {e}")
            raise EventBusError("Failed to search persisted events") from e

        events = []
        for row in rows:
            event = dict(zip(columns, row))
            try:
                event["data"] = json.loads(event["data"]) if event.get("data") else {}
            except (json.JSONDecodeError, TypeError):
                event["data"] = {}
            events.append(normalize_event(event, trusted_proxies=self._trusted_proxies))
        return {
            "events": events,
            "total": total,
            "high_priority": high_priority,
            "unique_sources": unique_sources,
        }

    def get_event(self, event_id: int) -> Optional[Dict[str, Any]]:
        """Return one event by its identifier, or ``None`` when it does not exist."""
        if self._conn is None:
            for event in self.get_events(limit=self.MAX_EVENTS):
                if str(event.get("id")) == str(event_id):
                    return event
            return None
        try:
            rows, columns = self._fetch("SELECT * FROM events WHERE id = ?", (event_id,))
        except Exception as e:
            self.logger.error(f"Failed to read event {event_id} from SQLite: {e}")
            raise EventBusError("Failed to read the persisted event") from e
        if not rows:
            return None
        event = dict(zip(columns, rows[0]))
        try:
            event["data"] = json.loads(event["data"]) if event.get("data") else {}
        except (json.JSONDecodeError, TypeError):
            event["data"] = {}
        return normalize_event(event, trusted_proxies=self._trusted_proxies)

    def query_asset_activity(self, time_from: Optional[str] = None, time_to: Optional[str] = None) -> Dict[str, Any]:
        """Count events per asset in a time range.

        Returns:
            Dict with ``assets`` (``honeypot_id``, ``event_count``, and
            ``last_seen`` for every asset that recorded an event) and
            ``total`` (events across all assets in the range).
        """
        if self._conn is None:
            grouped: Dict[str, Dict[str, Any]] = {}
            for event in self.get_events(limit=self.MAX_EVENTS, time_from=time_from, time_to=time_to):
                honeypot_id = event.get("honeypot_id")
                if not honeypot_id:
                    continue
                entry = grouped.setdefault(
                    honeypot_id, {"honeypot_id": honeypot_id, "event_count": 0, "last_seen": None}
                )
                entry["event_count"] += 1
                timestamp = event.get("timestamp")
                if timestamp and (entry["last_seen"] is None or str(timestamp) > str(entry["last_seen"])):
                    entry["last_seen"] = timestamp
            assets = sorted(grouped.values(), key=lambda entry: -entry["event_count"])
            return {"assets": assets, "total": sum(entry["event_count"] for entry in assets)}

        conditions = ["honeypot_id IS NOT NULL", "honeypot_id != ''"]
        params: list = []
        if not self._time_conditions(time_from, time_to, conditions, params):
            return {"assets": [], "total": 0}
        try:
            rows, _ = self._fetch(  # nosec B608
                "SELECT honeypot_id, COUNT(*), MAX(timestamp) FROM events WHERE "
                + " AND ".join(conditions)
                + " GROUP BY honeypot_id ORDER BY COUNT(*) DESC",
                params,
            )
        except Exception as e:
            self.logger.error(f"Failed to query asset activity from SQLite: {e}")
            raise EventBusError("Failed to query asset activity") from e
        assets = [
            {"honeypot_id": honeypot_id, "event_count": event_count, "last_seen": last_seen}
            for honeypot_id, event_count, last_seen in rows
        ]
        return {"assets": assets, "total": sum(entry["event_count"] for entry in assets)}

    def subscribe(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """Register a callback for real-time event notifications.

        Args:
            callback: A callable that receives event dicts.
        """
        with self._subscribers_lock:
            self._subscribers.append(callback)
        self.logger.debug(f"Subscriber added, total subscribers: {len(self._subscribers)}")

    def unsubscribe(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """Remove a previously registered callback.

        Args:
            callback: The callback to remove.
        """
        with self._subscribers_lock:
            try:
                self._subscribers.remove(callback)
                self.logger.debug(f"Subscriber removed, total subscribers: {len(self._subscribers)}")
            except ValueError:
                self.logger.warning("Attempted to unsubscribe a callback that was not registered")

    def _notify_subscribers(self, event: Dict[str, Any]) -> None:
        """Notify all registered subscribers of a new event."""
        with self._subscribers_lock:
            subscribers = list(self._subscribers)

        for callback in subscribers:
            try:
                callback(event)
            except Exception as e:
                self.logger.error(f"Error in event subscriber: {e}")

    @property
    def has_persistent_storage(self) -> bool:
        """Return True if SQLite persistence is available."""
        return self._conn is not None

    @property
    def event_count(self) -> int:
        """Return the current number of stored events in the in-memory buffer."""
        with self._lock:
            return len(self._events)

    @property
    def total_events_all_time(self) -> int:
        """Return total event count from SQLite if available, else in-memory count."""
        if self._conn is not None:
            try:
                return self._fetch("SELECT COUNT(*) FROM events")[0][0][0]
            except Exception as e:
                self.logger.error(f"Failed to query total event count from SQLite: {e}")
        return self.event_count

    def count_events(
        self,
        honeypot_id: Optional[str] = None,
        event_type: Optional[str] = None,
        honeypot_type: Optional[str] = None,
        protocol: Optional[str] = None,
        severity: Optional[str] = None,
        time_from: Optional[str] = None,
        time_to: Optional[str] = None,
        source_ip: Optional[str] = None,
        source_port: Optional[int] = None,
        session_id: Optional[str] = None,
    ) -> int:
        """Count events using the same filters accepted by ``get_events``.

        SQLite is authoritative when persistence is configured. The in-memory
        buffer is used only when persistent storage is unavailable.
        """
        if source_ip is not None:
            source_ip = normalize_ip(source_ip)
            if not source_ip:
                return 0
        filters = {
            "honeypot_id": honeypot_id,
            "event_type": event_type,
            "honeypot_type": honeypot_type,
            "protocol": protocol,
            "severity": severity,
            "source_ip": source_ip,
            "source_port": source_port,
            "session_id": session_id,
        }

        if self._conn is not None:
            conditions = []
            params: list = []
            for column, value in filters.items():
                if value:
                    conditions.append(f"{column} = ?")
                    params.append(value)
            if not self._time_conditions(time_from, time_to, conditions, params):
                return 0

            where_clause = f" WHERE {' AND '.join(conditions)}" if conditions else ""
            try:
                return self._fetch(f"SELECT COUNT(*) FROM events{where_clause}", params)[0][0][0]  # nosec B608
            except Exception as e:
                self.logger.error(f"Failed to count events in SQLite: {e}")
                raise EventBusError("Failed to count persisted events") from e

        with self._lock:
            events = list(self._events)

        time_from_value = self._timestamp_value(time_from) if time_from else None
        time_to_value = self._timestamp_value(time_to) if time_to else None

        def matches(event: Dict[str, Any]) -> bool:
            if any(value and event.get(field) != value for field, value in filters.items()):
                return False
            timestamp = self._timestamp_value(event.get("timestamp"))
            if time_from and (time_from_value is None or timestamp is None or timestamp < time_from_value):
                return False
            if time_to and (time_to_value is None or timestamp is None or timestamp > time_to_value):
                return False
            return True

        return sum(1 for event in events if matches(event))

    def _activity_groups_from_events(self, start_micros: int, interval_micros: int, bounds: tuple) -> list:
        """Group the events of a range by bucket, protocol, severity, and event type."""
        # Bucket with integer microseconds. Floating point day numbers put
        # events that fall exactly on a boundary into the wrong bucket.
        rows, _ = self._fetch(
            "SELECT ((CAST(strftime('%s', timestamp) AS INTEGER) * 1000000 + "
            "CASE WHEN substr(timestamp, 20, 1) = '.' THEN CAST(substr(timestamp, 21, 6) AS INTEGER) "
            "ELSE 0 END) - ?) / ?, "
            "COALESCE(NULLIF(protocol, ''), NULLIF(honeypot_type, ''), 'other'), "
            "COALESCE(NULLIF(severity, ''), 'unknown'), COALESCE(NULLIF(event_type, ''), 'unknown'), "
            "COUNT(*) FROM events WHERE timestamp >= ? AND timestamp <= ? GROUP BY 1, 2, 3, 4",
            (start_micros, interval_micros, *bounds),
        )
        return rows

    def _activity_groups_from_rollup(
        self, start_micros: int, end_micros: int, interval_micros: int, bucket_count: int
    ) -> list:
        """Group a long range by bucket using the hourly rollup.

        The result is identical to grouping the events directly. An hour that
        lies inside one bucket and inside the range is taken from the rollup.
        An hour that is cut by the start or end of the range, or that spans two
        buckets, is read from the events, so at most one hour per bucket
        boundary is scanned.
        """
        hour = self._HOUR_MICROS
        first_hour = (start_micros // hour) * hour
        whole: Dict[str, int] = {}
        partial: List[int] = []
        for hour_start in range(first_hour, end_micros + 1, hour):
            last_instant = hour_start + hour - 1
            bucket = min(bucket_count - 1, (max(hour_start, start_micros) - start_micros) // interval_micros)
            inside_range = hour_start >= start_micros and last_instant <= end_micros
            one_bucket = bucket == min(bucket_count - 1, (last_instant - start_micros) // interval_micros)
            if inside_range and one_bucket:
                whole[self._timestamp_from_micros(hour_start)[:13]] = bucket
            else:
                partial.append(hour_start)

        grouped: list = []
        if whole:
            rows, _ = self._fetch(
                "SELECT hour, protocol, severity, event_type, count FROM activity_rollup WHERE hour >= ? AND hour <= ?",
                (min(whole), max(whole)),
            )
            grouped.extend(
                (whole[hour_key], protocol, severity, event_type, count)
                for hour_key, protocol, severity, event_type, count in rows
                if hour_key in whole
            )
        for hour_start in partial:
            bounds = (
                self._timestamp_from_micros(max(hour_start, start_micros)),
                self._timestamp_from_micros(min(hour_start + hour - 1, end_micros)),
            )
            grouped.extend(self._activity_groups_from_events(start_micros, interval_micros, bounds))
        return grouped

    def _count_unique_sources(self, bounds: tuple, long_range: bool) -> int:
        """Count the distinct source addresses seen in a range."""
        if not long_range:
            return self._fetch(
                "SELECT COUNT(DISTINCT source_ip) FROM events "
                "WHERE timestamp >= ? AND timestamp <= ? AND source_ip != ''",
                bounds,
            )[0][0][0]
        # Over a long range, probing the source index once per known address
        # costs far less than reading every event in the range.
        return self._fetch(
            "SELECT COUNT(*) FROM (SELECT DISTINCT source_ip FROM events WHERE source_ip != '') AS known "
            "WHERE EXISTS (SELECT 1 FROM events WHERE events.source_ip = known.source_ip "
            "AND events.timestamp >= ? AND events.timestamp <= ?)",
            bounds,
        )[0][0][0]

    def query_dashboard_activity(
        self,
        time_from: str,
        time_to: str,
        interval_seconds: int,
        recent_limit: int = 6,
    ) -> Dict[str, Any]:
        """Aggregate an exact dashboard range without truncating event history."""
        start = self._timestamp_value(time_from)
        end = self._timestamp_value(time_to)
        if start is None or end is None or end <= start or interval_seconds <= 0:
            raise ValueError("Invalid dashboard activity range")

        start_micros = self._micros(time_from)
        bucket_count = max(1, int((end - start + interval_seconds - 1) // interval_seconds))
        buckets: List[Dict[str, Any]] = [
            {
                "start": datetime.fromtimestamp(start + (index * interval_seconds), tz=timezone.utc).isoformat(),
                "total": 0,
                "protocols": {},
            }
            for index in range(bucket_count)
        ]
        severity_counts: Dict[str, int] = {"high": 0, "medium": 0, "low": 0, "unknown": 0}
        protocol_counts: Dict[str, int] = {}
        event_type_counts: Dict[str, int] = {}

        if self._conn is not None:
            # Aggregate in SQL. Only grouped counts cross into Python, so the
            # cost no longer grows with the number of events held in memory.
            bounds = (self._canonical_timestamp(time_from), self._canonical_timestamp(time_to))
            long_range = end - start > self._ROLLUP_MIN_RANGE_SECONDS
            try:
                if long_range and interval_seconds % 3600 == 0:
                    grouped = self._activity_groups_from_rollup(
                        start_micros, self._micros(time_to), interval_seconds * 1_000_000, bucket_count
                    )
                else:
                    grouped = self._activity_groups_from_events(start_micros, interval_seconds * 1_000_000, bounds)
                unique_source_count = self._count_unique_sources(bounds, long_range)
            except Exception as exc:
                self.logger.error("Failed to aggregate dashboard activity: %s", exc)
                raise EventBusError("Failed to aggregate persisted dashboard activity") from exc
        else:
            events = self.get_events(limit=self.MAX_EVENTS, time_from=time_from, time_to=time_to)
            counts: Dict[tuple, int] = {}
            unique_sources: Set[str] = set()
            for event in events:
                timestamp = self._timestamp_value(event.get("timestamp"))
                if timestamp is None or timestamp < start or timestamp > end:
                    continue
                key = (
                    (self._micros(event.get("timestamp")) - start_micros) // (interval_seconds * 1_000_000),
                    event.get("protocol") or event.get("honeypot_type") or "other",
                    event.get("severity") or "unknown",
                    event.get("event_type") or "unknown",
                )
                counts[key] = counts.get(key, 0) + 1
                if event.get("source_ip"):
                    unique_sources.add(str(event["source_ip"]))
            grouped = [(*key, count) for key, count in counts.items()]
            unique_source_count = len(unique_sources)

        for bucket_value, protocol_value, severity_value, event_type_value, count in grouped:
            protocol = str(protocol_value).lower()
            severity = str(severity_value).lower()
            event_type = str(event_type_value).lower()
            bucket = buckets[min(bucket_count - 1, max(0, int(bucket_value or 0)))]
            bucket["total"] += count
            bucket["protocols"][protocol] = bucket["protocols"].get(protocol, 0) + count
            severity_counts[severity if severity in severity_counts else "unknown"] += count
            protocol_counts[protocol] = protocol_counts.get(protocol, 0) + count
            event_type_counts[event_type] = event_type_counts.get(event_type, 0) + count

        return {
            "total_events": sum(bucket["total"] for bucket in buckets),
            "unique_sources": unique_source_count,
            "severity_counts": severity_counts,
            "protocol_counts": [
                {"name": name, "count": count}
                for name, count in sorted(protocol_counts.items(), key=lambda item: (-item[1], item[0]))
            ],
            "event_type_counts": [
                {"name": name, "count": count}
                for name, count in sorted(event_type_counts.items(), key=lambda item: (-item[1], item[0]))
            ],
            "buckets": buckets,
            "recent_high": self.get_events(
                limit=recent_limit,
                severity="high",
                time_from=time_from,
                time_to=time_to,
            ),
            "complete_history": self._conn is not None,
        }

    # -- Analytics query methods ------------------------------------------

    _CREDENTIAL_EVENT_SELECT = (
        "SELECT COALESCE(json_extract(data, '$.username'), '') AS username, "
        "COALESCE(json_extract(data, '$.password'), '') AS password, 1 AS count, timestamp AS first_seen, "
        "timestamp AS last_seen, honeypot_type AS protocol FROM events WHERE "
        + _AUTH_EVENT_FILTER
        + " AND json_valid(data)"
    )

    def _credential_rows(self, lower: Optional[str], upper: Optional[str], limit: int) -> list:
        """Return the most frequent credential pairs between two canonical bounds.

        Whole days come from the daily rollup. The part of a day that a bound
        cuts off is read from the events, so the result matches a query over
        the events alone.
        """
        parts: List[tuple] = []
        now = datetime.now(timezone.utc).isoformat()
        short = lower is not None and (
            self._micros(upper or now) - self._micros(lower) <= self._ROLLUP_MIN_RANGE_SECONDS * 1_000_000
        )
        if short:
            conditions, params = ["timestamp >= ?"], [lower]
            if upper:
                conditions.append("timestamp <= ?")
                params.append(upper)
            parts.append((self._CREDENTIAL_EVENT_SELECT + " AND " + " AND ".join(conditions), params))
        else:
            day = self._DAY_MICROS
            conditions, params = [], []
            if lower:
                lower_micros = self._micros(lower)
                first_day = -(-lower_micros // day) * day
                first_key = self._timestamp_from_micros(first_day)[:10]
                conditions.append("day >= ?")
                params.append(first_key)
                if first_day != lower_micros:
                    # The remainder of the day in which the range starts. A day
                    # key sorts before every timestamp of that day.
                    parts.append(
                        (self._CREDENTIAL_EVENT_SELECT + " AND timestamp >= ? AND timestamp < ?", [lower, first_key])
                    )
            if upper:
                last_key = self._timestamp_from_micros((self._micros(upper) // day) * day)[:10]
                conditions.append("day < ?")
                params.append(last_key)
                # The day in which the range ends, up to the bound.
                parts.append(
                    (self._CREDENTIAL_EVENT_SELECT + " AND timestamp >= ? AND timestamp <= ?", [last_key, upper])
                )
            where = " WHERE " + " AND ".join(conditions) if conditions else ""
            # The rollup is stored in pair order, so this inner grouping reads
            # it sequentially without sorting.
            parts.append(
                (
                    "SELECT username, password, SUM(count) AS count, MIN(first_seen) AS first_seen, "
                    "MAX(last_seen) AS last_seen, GROUP_CONCAT(DISTINCT protocol) AS protocol "
                    "FROM credential_rollup" + where + " GROUP BY username, password",
                    params,
                )
            )
        rows, _ = self._fetch(  # nosec B608
            "SELECT username, password, SUM(count), MIN(first_seen), MAX(last_seen), GROUP_CONCAT(protocol) "
            "FROM (" + " UNION ALL ".join(sql for sql, _ in parts) + ") "
            "GROUP BY username, password HAVING username != '' OR password != '' "
            "ORDER BY SUM(count) DESC LIMIT ?",
            (*(value for _, part_params in parts for value in part_params), limit),
        )
        return rows

    def query_credentials(
        self, limit: int = 20, time_from: Optional[str] = None, time_to: Optional[str] = None
    ) -> list:
        """Query auth/login events and return top username/password combos by frequency.

        Extracts username and password from the JSON ``data`` column and groups by
        (username, password) in SQL, returning the most frequent combos.

        Args:
            limit: Maximum number of credential combos to return.
            time_from: Optional ISO8601 lower-bound for timestamp filtering.
            time_to: Optional ISO8601 upper-bound for timestamp filtering.

        Returns:
            List of dicts with keys: username, password, count, first_seen,
            last_seen, protocols. Returns empty list when SQLite is unavailable.
        """
        if self._conn is None:
            return []

        lower = self._canonical_timestamp(time_from) if time_from else None
        upper = self._canonical_timestamp(time_to) if time_to else None
        if (time_from and lower is None) or (time_to and upper is None):
            return []
        try:
            rows = self._credential_rows(lower, upper, limit)
        except Exception as e:
            self.logger.error(f"Failed to query credentials from SQLite: {e}")
            return []

        return [
            {
                "username": username if username is not None else "",
                "password": password if password is not None else "",
                "count": count,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "protocols": sorted({item for item in (protocols or "").split(",") if item}),
            }
            for username, password, count, first_seen, last_seen, protocols in rows
        ]

    def query_sources(self, limit: int = 20, time_from: Optional[str] = None, time_to: Optional[str] = None) -> list:
        """Query events grouped by source IP and return top IPs by event count.

        Args:
            limit: Maximum number of source IPs to return.
            time_from: Optional ISO8601 lower-bound for timestamp filtering.
            time_to: Optional ISO8601 upper-bound for timestamp filtering.

        Returns:
            List of dicts with keys: ip, event_count, protocols, first_seen,
            last_seen. Returns empty list when SQLite is unavailable.
        """
        if self._conn is None:
            return []

        try:
            conditions = ["source_ip != ''"]
            params: list = []
            if not self._time_conditions(time_from, time_to, conditions, params):
                return []
            where = " AND ".join(conditions)
            rows, _ = self._fetch(  # nosec B608
                "SELECT source_ip, COUNT(*) as event_count, "
                "MIN(timestamp) as first_seen, MAX(timestamp) as last_seen, "
                "GROUP_CONCAT(DISTINCT honeypot_type) as protocols "
                "FROM events WHERE " + where + " "
                "GROUP BY source_ip ORDER BY event_count DESC LIMIT ?",
                (*params, limit),
            )

            results = []
            for source_ip, event_count, first_seen, last_seen, protocols_str in rows:
                protocols = sorted([p for p in (protocols_str or "").split(",") if p]) if protocols_str else []
                results.append(
                    {
                        "ip": source_ip,
                        "event_count": event_count,
                        "protocols": protocols,
                        "first_seen": first_seen,
                        "last_seen": last_seen,
                    }
                )
            return results
        except Exception as e:
            self.logger.error(f"Failed to query sources from SQLite: {e}")
            return []

    def query_sessions(self, limit: int = 50, time_from: Optional[str] = None, time_to: Optional[str] = None) -> list:
        """Query events grouped by session_id and return recent sessions.

        Skips events with empty session_id. Returns session summaries ordered
        by most recent activity.

        Args:
            limit: Maximum number of sessions to return.
            time_from: Optional ISO8601 lower-bound for timestamp filtering.
            time_to: Optional ISO8601 upper-bound for timestamp filtering.

        Returns:
            List of dicts with keys: session_id, source_ip, protocol, honeypot_type,
            event_count, first_event, last_event, duration_seconds, event_types.
            Returns empty list when SQLite is unavailable.
        """
        if self._conn is None:
            return []

        try:
            conditions = ["session_id != ''"]
            params: list = []
            if not self._time_conditions(time_from, time_to, conditions, params):
                return []
            where = " AND ".join(conditions)
            # Reading events newest first, the first ``limit`` distinct
            # sessions are exactly the most recently active ones, so the scan
            # stops after a few hundred rows instead of grouping every event.
            recent: List[str] = []
            seen: Set[str] = set()
            self.flush()
            with self._read_lock:
                if self._read_conn is None:
                    raise EventBusError("event store is not available")
                cursor = self._read_conn.execute(  # nosec B608
                    "SELECT session_id FROM events WHERE " + where + " ORDER BY timestamp DESC", params
                )
                for (session_id,) in cursor:
                    if session_id not in seen:
                        seen.add(session_id)
                        recent.append(session_id)
                        if len(recent) >= limit:
                            break
                cursor.close()
            if not recent:
                return []
            rows, _ = self._fetch(  # nosec B608
                "SELECT session_id, source_ip, honeypot_type, "
                "COUNT(*) as event_count, "
                "MIN(timestamp) as first_event, MAX(timestamp) as last_event, "
                "GROUP_CONCAT(DISTINCT event_type) as event_types_str "
                "FROM events WHERE " + where + " AND session_id IN (" + ", ".join("?" * len(recent)) + ") "
                "GROUP BY session_id "
                "ORDER BY last_event DESC",
                (*params, *recent),
            )

            results = []
            for session_id, source_ip, honeypot_type, event_count, first_event, last_event, event_types_str in rows:
                # Calculate duration
                duration_seconds = 0.0
                try:
                    first_dt = datetime.fromisoformat(first_event.replace("Z", "+00:00"))
                    last_dt = datetime.fromisoformat(last_event.replace("Z", "+00:00"))
                    duration_seconds = (last_dt - first_dt).total_seconds()
                except (ValueError, AttributeError):
                    pass

                event_types = sorted([t for t in (event_types_str or "").split(",") if t]) if event_types_str else []

                results.append(
                    {
                        "session_id": session_id,
                        "source_ip": source_ip,
                        "protocol": honeypot_type,
                        "honeypot_type": honeypot_type,
                        "event_count": event_count,
                        "first_event": first_event,
                        "last_event": last_event,
                        "duration_seconds": duration_seconds,
                        "event_types": event_types,
                    }
                )
            return results
        except Exception as e:
            self.logger.error(f"Failed to query sessions from SQLite: {e}")
            return []

    def prune(self, retention_days: int = 0, max_rows: int = 0) -> int:
        """Delete events beyond the retention limits and return how many were removed.

        Args:
            retention_days: Delete events older than this many days. 0 keeps all.
            max_rows: Keep at most this many of the newest events. 0 keeps all.

        Freed pages are reused by later inserts, so the database file stops
        growing once a limit is in effect; it does not shrink.
        """
        if self._conn is None or (retention_days <= 0 and max_rows <= 0):
            return 0
        self.flush()
        removed = 0
        try:
            with self._db_lock:
                conn = self._conn
                if conn is None:
                    return 0
                # The hours that lose events are recorded first so that only
                # their rollup rows are recomputed afterwards.
                affected: Set[str] = set()
                if retention_days > 0:
                    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
                    affected.update(
                        row[0]
                        for row in conn.execute(
                            "SELECT DISTINCT substr(timestamp, 1, 13) FROM events WHERE timestamp < ?", (cutoff,)
                        )
                    )
                    removed += conn.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,)).rowcount
                if max_rows > 0:
                    oldest_kept = "(SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?)"
                    affected.update(
                        row[0]
                        for row in conn.execute(  # nosec B608
                            f"SELECT DISTINCT substr(timestamp, 1, 13) FROM events WHERE id <= {oldest_kept}",
                            (max_rows,),
                        )
                    )
                    removed += conn.execute(  # nosec B608
                        f"DELETE FROM events WHERE id <= {oldest_kept}", (max_rows,)
                    ).rowcount
                if removed:
                    self._refresh_rollups(conn, affected)
                conn.commit()
        except Exception as e:
            self.logger.error(f"Failed to prune events: {e}")
            return removed
        if removed:
            self.logger.info(f"Pruned {removed} events beyond the retention limits")
        return removed

    def storage_stats(self) -> Dict[str, int]:
        """Return the number of persisted events and the size of the event store in bytes."""
        if self._conn is None or not self._db_path:
            return {"rows": self.event_count, "bytes": 0}
        size = 0
        for suffix in ("", "-wal"):
            try:
                size += os.path.getsize(self._db_path + suffix)
            except OSError:
                pass
        try:
            # The ID range is two index lookups; COUNT(*) would scan the table on
            # every scrape. It overcounts only by rows deleted from the middle.
            rows = int(self._fetch("SELECT COALESCE(MAX(id) - MIN(id) + 1, 0) FROM events")[0][0][0])
        except Exception:
            rows = 0
        return {"rows": rows, "bytes": size}

    def reopen(self) -> None:
        """Reconnect to the configured event store after ``close``."""
        if self._db_path and self._conn is None:
            self._init_db(self._db_path)

    def close(self) -> None:
        """Write pending events and close the SQLite connections if open."""
        self._stop_writer()
        # Hold the database lock so no other thread is inside a statement on the
        # connection while it is closed. Closing concurrently crashes the process.
        with self._read_lock:
            if self._read_conn is not None:
                try:
                    self._read_conn.close()
                except Exception as e:
                    self.logger.error(f"Failed to close SQLite read connection: {e}")
                finally:
                    self._read_conn = None
        with self._db_lock:
            if self._conn is not None:
                try:
                    # Return the unused part of the reserved block so that IDs
                    # stay dense across clean restarts.
                    self._conn.execute("UPDATE sqlite_sequence SET seq = ? WHERE name = 'events'", (self._next_id - 1,))
                    self._conn.commit()
                    self._conn.close()
                except Exception as e:
                    self.logger.error(f"Failed to close SQLite connection: {e}")
                finally:
                    self._conn = None
