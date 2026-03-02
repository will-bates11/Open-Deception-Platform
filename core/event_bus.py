import logging
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional


class EventBusError(Exception):
    """Base exception for EventBus errors."""

    pass


class EventBus:
    """Thread-safe in-memory event bus with ring buffer storage.

    Stores events in a deque with a max size of 1000. Supports publishing,
    querying with filters, and real-time subscriptions for SSE streaming.
    """

    MAX_EVENTS = 1000

    def __init__(self, plugin_manager: Optional[Any] = None):
        self.logger = logging.getLogger(__name__)
        self._events: deque = deque(maxlen=self.MAX_EVENTS)
        self._lock = threading.Lock()
        self._counter = 0
        self._subscribers: List[Callable[[Dict[str, Any]], None]] = []
        self._subscribers_lock = threading.Lock()
        self._plugin_manager = plugin_manager

    def publish(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Publish an event to the bus.

        Assigns an auto-incrementing ID and timestamp (if not present),
        stores the event, notifies subscribers, and forwards to plugins.

        Args:
            event: Event dict with keys like honeypot_id, honeypot_type,
                   event_type, severity, source_ip, data.

        Returns:
            The enriched event dict with id and timestamp.
        """
        with self._lock:
            self._counter += 1
            event_id = self._counter

        enriched = {
            "id": event_id,
            "timestamp": event.get("timestamp", datetime.now(timezone.utc).isoformat()),
            "honeypot_id": event.get("honeypot_id", ""),
            "honeypot_type": event.get("honeypot_type", ""),
            "event_type": event.get("event_type", ""),
            "severity": event.get("severity", "low"),
            "source_ip": event.get("source_ip", event.get("data", {}).get("source_ip", "")),
            "data": event.get("data", {}),
        }

        with self._lock:
            self._events.append(enriched)

        self.logger.debug(f"Event published: id={event_id} type={enriched['event_type']}")

        # Notify subscribers (for SSE streaming)
        self._notify_subscribers(enriched)

        # Forward to plugin manager
        if self._plugin_manager:
            try:
                self._plugin_manager.notify_event(enriched)
            except Exception as e:
                self.logger.error(f"Error forwarding event to plugin manager: {e}")

        return enriched

    def get_events(
        self,
        limit: int = 50,
        offset: int = 0,
        event_type: Optional[str] = None,
        honeypot_type: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve events with optional filtering.

        Args:
            limit: Maximum number of events to return (default 50).
            offset: Number of events to skip (default 0).
            event_type: Filter by event type (e.g. 'connection_started').
            honeypot_type: Filter by honeypot type (e.g. 'ssh').
            severity: Filter by severity level (e.g. 'high').

        Returns:
            List of event dicts, ordered newest-first.
        """
        with self._lock:
            events = list(self._events)

        # Apply filters
        if event_type:
            events = [e for e in events if e.get("event_type") == event_type]
        if honeypot_type:
            events = [e for e in events if e.get("honeypot_type") == honeypot_type]
        if severity:
            events = [e for e in events if e.get("severity") == severity]

        # Return newest first
        events.reverse()

        # Apply pagination
        return events[offset : offset + limit]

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
    def event_count(self) -> int:
        """Return the current number of stored events."""
        with self._lock:
            return len(self._events)
