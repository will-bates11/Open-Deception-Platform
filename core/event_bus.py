import json
import logging
import os
import sqlite3
import threading
from collections import deque
from datetime import datetime, timezone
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
        try:
            # Create parent directories if needed
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)

            self._conn = sqlite3.connect(db_path, check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL")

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

            self._conn.commit()
            self.logger.info(f"SQLite event persistence initialized at {db_path}")
        except Exception as e:
            self.logger.error(f"Failed to initialize SQLite event persistence: {e}")
            self._conn = None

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
                with self._db_lock:
                    # Re-check under the lock: close() may have run on another thread.
                    conn = self._conn
                    if conn is None:
                        raise EventBusError("event store is closed")
                    cursor = conn.execute(
                        """INSERT INTO events
                           (timestamp, honeypot_id, honeypot_type, protocol, event_type,
                            severity, source_ip, source_port, session_id, data)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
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
                        ),
                    )
                    conn.commit()
                    event_id = cursor.lastrowid
            except Exception as e:
                self.logger.error(f"Failed to persist event to SQLite: {e}")
        else:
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
        if time_from:
            conditions.append("julianday(timestamp) >= julianday(?)")
            params.append(time_from)
        if time_to:
            conditions.append("julianday(timestamp) <= julianday(?)")
            params.append(time_to)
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
            with self._db_lock:
                cursor = self._conn.execute(query, params)
                rows = cursor.fetchall()
                columns = [desc[0] for desc in cursor.description]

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
                with self._db_lock:
                    cursor = self._conn.execute("SELECT COUNT(*) FROM events")
                    return cursor.fetchone()[0]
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
            if time_from:
                conditions.append("julianday(timestamp) >= julianday(?)")
                params.append(time_from)
            if time_to:
                conditions.append("julianday(timestamp) <= julianday(?)")
                params.append(time_to)

            where_clause = f" WHERE {' AND '.join(conditions)}" if conditions else ""
            try:
                with self._db_lock:
                    cursor = self._conn.execute(  # nosec B608
                        f"SELECT COUNT(*) FROM events{where_clause}",
                        params,
                    )
                    return cursor.fetchone()[0]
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
        unique_sources: Set[str] = set()

        if self._conn is not None:
            conditions = "julianday(timestamp) >= julianday(?) AND julianday(timestamp) <= julianday(?)"
            params = (time_from, time_to)
            try:
                with self._db_lock:
                    rows = self._conn.execute(
                        "SELECT timestamp, COALESCE(NULLIF(protocol, ''), NULLIF(honeypot_type, ''), 'other'), "
                        "COALESCE(NULLIF(severity, ''), 'unknown'), COALESCE(NULLIF(event_type, ''), 'unknown'), "
                        "source_ip FROM events WHERE " + conditions,
                        params,
                    ).fetchall()
            except Exception as exc:
                self.logger.error("Failed to aggregate dashboard activity: %s", exc)
                raise EventBusError("Failed to aggregate persisted dashboard activity") from exc
        else:
            events = self.get_events(limit=self.MAX_EVENTS, time_from=time_from, time_to=time_to)
            rows = [
                (
                    event.get("timestamp"),
                    event.get("protocol") or event.get("honeypot_type") or "other",
                    event.get("severity") or "unknown",
                    event.get("event_type") or "unknown",
                    event.get("source_ip") or "",
                )
                for event in events
            ]

        for timestamp_value, protocol_value, severity_value, event_type_value, source_ip in rows:
            timestamp = self._timestamp_value(timestamp_value)
            if timestamp is None or timestamp < start or timestamp > end:
                continue
            protocol = str(protocol_value).lower()
            severity = str(severity_value).lower()
            event_type = str(event_type_value).lower()
            bucket_index = min(bucket_count - 1, int((timestamp - start) // interval_seconds))
            bucket = buckets[bucket_index]
            bucket["total"] += 1
            bucket["protocols"][protocol] = bucket["protocols"].get(protocol, 0) + 1
            severity_key = severity if severity in severity_counts else "unknown"
            severity_counts[severity_key] += 1
            protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1
            event_type_counts[event_type] = event_type_counts.get(event_type, 0) + 1
            if source_ip:
                unique_sources.add(str(source_ip))

        return {
            "total_events": sum(bucket["total"] for bucket in buckets),
            "unique_sources": len(unique_sources),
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

    def query_credentials(
        self, limit: int = 20, time_from: Optional[str] = None, time_to: Optional[str] = None
    ) -> list:
        """Query auth/login events and return top username/password combos by frequency.

        Parses the JSON ``data`` column in Python to extract username and password
        fields. Groups by (username, password) and returns the most frequent combos.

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

        try:
            sql = "SELECT honeypot_type, timestamp, data FROM events WHERE (event_type LIKE '%auth%' OR event_type LIKE '%login%')"
            params: list = []
            if time_from:
                sql += " AND timestamp >= ?"
                params.append(time_from)
            if time_to:
                sql += " AND timestamp <= ?"
                params.append(time_to)
            with self._db_lock:
                cursor = self._conn.execute(sql, params)
                rows = cursor.fetchall()
        except Exception as e:
            self.logger.error(f"Failed to query credentials from SQLite: {e}")
            return []

        # Aggregate in Python
        combos: Dict[tuple, Dict[str, Any]] = {}
        for honeypot_type, timestamp, data_str in rows:
            try:
                data = json.loads(data_str) if data_str else {}
            except (json.JSONDecodeError, TypeError):
                continue

            username = data.get("username", "")
            password = data.get("password", "")
            if not username and not password:
                continue

            key = (username, password)
            if key not in combos:
                combos[key] = {
                    "username": username,
                    "password": password,
                    "count": 0,
                    "first_seen": timestamp,
                    "last_seen": timestamp,
                    "protocols": set(),
                }
            entry = combos[key]
            entry["count"] += 1
            if timestamp < entry["first_seen"]:
                entry["first_seen"] = timestamp
            if timestamp > entry["last_seen"]:
                entry["last_seen"] = timestamp
            if honeypot_type:
                entry["protocols"].add(honeypot_type)

        # Sort by frequency descending, convert sets to lists
        result = sorted(combos.values(), key=lambda x: x["count"], reverse=True)[:limit]
        for item in result:
            item["protocols"] = sorted(item["protocols"])
        return result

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
            if time_from:
                conditions.append("timestamp >= ?")
                params.append(time_from)
            if time_to:
                conditions.append("timestamp <= ?")
                params.append(time_to)
            where = " AND ".join(conditions)
            with self._db_lock:
                cursor = self._conn.execute(  # nosec B608
                    "SELECT source_ip, COUNT(*) as event_count, "
                    "MIN(timestamp) as first_seen, MAX(timestamp) as last_seen, "
                    "GROUP_CONCAT(DISTINCT honeypot_type) as protocols "
                    "FROM events WHERE " + where + " "
                    "GROUP BY source_ip ORDER BY event_count DESC LIMIT ?",
                    (*params, limit),
                )
                rows = cursor.fetchall()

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
            if time_from:
                conditions.append("timestamp >= ?")
                params.append(time_from)
            if time_to:
                conditions.append("timestamp <= ?")
                params.append(time_to)
            where = " AND ".join(conditions)
            with self._db_lock:
                cursor = self._conn.execute(  # nosec B608
                    "SELECT session_id, source_ip, honeypot_type, "
                    "COUNT(*) as event_count, "
                    "MIN(timestamp) as first_event, MAX(timestamp) as last_event, "
                    "GROUP_CONCAT(DISTINCT event_type) as event_types_str "
                    "FROM events WHERE " + where + " "
                    "GROUP BY session_id "
                    "ORDER BY last_event DESC LIMIT ?",
                    (*params, limit),
                )
                rows = cursor.fetchall()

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

    def close(self) -> None:
        """Close the SQLite connection if open."""
        # Hold the database lock so no other thread is inside a statement on the
        # connection while it is closed. Closing concurrently crashes the process.
        with self._db_lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception as e:
                    self.logger.error(f"Failed to close SQLite connection: {e}")
                finally:
                    self._conn = None
