"""Prometheus instrumentation for the API and honeypot runtime."""

import logging
import os
import threading
from pathlib import Path
from typing import Any, Dict, Iterable

import psutil
from prometheus_client import Counter, Gauge, Histogram


class PlatformMetrics:
    """Own the platform's bounded-cardinality custom metrics."""

    ASSET_TYPES = ("http", "ftp", "ssh", "dns", "smtp", "mysql", "telnet", "other")
    ASSET_STATUSES = ("pending", "running", "stopped", "unhealthy", "error", "other")
    SEVERITIES = ("low", "medium", "high", "critical", "unknown")
    HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "other")
    EVENT_CATEGORIES = (
        "connection",
        "authentication",
        "command",
        "file",
        "request",
        "dns",
        "lifecycle",
        "attack",
        "other",
    )
    ATTACK_TYPES = (
        "authentication",
        "brute_force",
        "scanner",
        "sql_injection",
        "xss",
        "command_injection",
        "path_traversal",
        "dns_tunnel",
        "suspicious",
        "exploit",
        "other",
    )

    def __init__(self) -> None:
        self.logger = logging.getLogger(__name__)
        self.http_requests = Counter(
            "http_requests_total",
            "API requests completed",
            ("method", "route", "status"),
        )
        self.http_request_duration = Histogram(
            "http_request_duration_seconds",
            "API request duration in seconds",
            ("method", "route"),
        )
        self.assets = Gauge(
            "honeypot_assets",
            "Honeypot assets by type and lifecycle status",
            ("asset_type", "status"),
        )
        self.active_honeypots = Gauge("active_honeypots", "Honeypot assets with running status")
        self.deployments = Counter(
            "honeypot_deployments_total",
            "Honeypot deployment attempts",
            ("asset_type", "outcome"),
        )
        self.deployment_duration = Histogram(
            "honeypot_deployment_duration_seconds",
            "Honeypot deployment duration in seconds",
            ("asset_type", "outcome"),
        )
        self.events = Counter(
            "honeypot_events_total",
            "Honeypot events published",
            ("asset_type", "event_category", "severity"),
        )
        self.alerts = Counter("honeypot_alerts_total", "Honeypot events by severity", ("severity",))
        self.connections = Counter(
            "honeypot_connections_total",
            "Honeypot connections started",
            ("asset_type",),
        )
        self.active_connections = Gauge(
            "honeypot_active_connections",
            "Honeypot connections currently active",
            ("asset_type",),
        )
        self.attack_attempts = Counter(
            "honeypot_attack_attempts_total",
            "Detected honeypot attack attempts",
            ("asset_type", "attack_type"),
        )
        self.persist_failures = Counter(
            "honeypot_event_persist_failures_total",
            "Events that could not be written to the event store",
        )
        self.event_store_rows = Gauge("honeypot_event_store_rows", "Approximate number of persisted events")
        self.event_store_bytes = Gauge("honeypot_event_store_bytes", "Size of the event store on disk in bytes")
        self.plugin_dispatch = Counter(
            "honeypot_plugin_dispatch_total",
            "Plugin notifications by delivery outcome",
            ("outcome",),
        )
        self.plugin_queue = Gauge(
            "honeypot_plugin_queue_depth",
            "Plugin notifications waiting for delivery",
        )
        self.process_cpu = Gauge(
            "honeypot_process_cpu_usage_percent",
            "API process CPU utilization percentage",
        )
        self.process_memory = Gauge(
            "honeypot_process_memory_usage_bytes",
            "API process resident memory in bytes",
        )
        self.memory_limit = Gauge(
            "honeypot_memory_limit_bytes",
            "API container or host memory limit in bytes",
        )
        self.disk_usage = Gauge("honeypot_disk_usage_bytes", "Filesystem space used in bytes")
        self.disk_total = Gauge("honeypot_disk_total_bytes", "Filesystem capacity in bytes")

        self._connection_lock = threading.Lock()
        self._active_sessions: Dict[str, str] = {}
        self._process = psutil.Process(os.getpid())
        self._initialize_bounded_series()

    @staticmethod
    def _bounded(value: Any, allowed: Iterable[str], fallback: str = "other") -> str:
        normalized = str(value or "").lower()
        return normalized if normalized in allowed else fallback

    PLUGIN_OUTCOMES = ("delivered", "failed", "dropped")

    def record_persist_failure(self) -> None:
        """Count one event that could not be persisted."""
        self.persist_failures.inc()

    def update_event_store(self, stats: Dict[str, int]) -> None:
        """Publish the size of the event store."""
        self.event_store_rows.set(stats.get("rows", 0))
        self.event_store_bytes.set(stats.get("bytes", 0))

    def record_plugin_dispatch(self, outcome: str) -> None:
        """Count one plugin notification by outcome."""
        self.plugin_dispatch.labels(outcome=self._bounded(outcome, self.PLUGIN_OUTCOMES)).inc()

    def _initialize_bounded_series(self) -> None:
        for outcome in self.PLUGIN_OUTCOMES:
            self.plugin_dispatch.labels(outcome=outcome)
        for asset_type in self.ASSET_TYPES:
            self.connections.labels(asset_type=asset_type)
            self.active_connections.labels(asset_type=asset_type).set(0)
            for status in self.ASSET_STATUSES:
                self.assets.labels(asset_type=asset_type, status=status).set(0)

    def record_http_request(self, method: str, route: str, status: int, duration: float) -> None:
        bounded_method = method.upper() if method.upper() in self.HTTP_METHODS else "other"
        bounded_status = str(status) if 100 <= status <= 599 else "other"
        bounded_route = route if route.startswith("/") else "unmatched"
        self.http_requests.labels(method=bounded_method, route=bounded_route, status=bounded_status).inc()
        self.http_request_duration.labels(method=bounded_method, route=bounded_route).observe(duration)

    def record_deployment(self, asset_type: str, outcome: str, duration: float) -> None:
        bounded_type = self._bounded(asset_type, self.ASSET_TYPES)
        bounded_outcome = outcome if outcome in {"success", "failure"} else "failure"
        self.deployments.labels(asset_type=bounded_type, outcome=bounded_outcome).inc()
        self.deployment_duration.labels(asset_type=bounded_type, outcome=bounded_outcome).observe(duration)

    def update_assets(self, assets: Any) -> None:
        counts = {(asset_type, status): 0 for asset_type in self.ASSET_TYPES for status in self.ASSET_STATUSES}
        values = assets.values() if isinstance(assets, dict) else assets
        for asset in values or ():
            if not isinstance(asset, dict):
                continue
            asset_type = self._bounded(asset.get("type"), self.ASSET_TYPES)
            status = self._bounded(asset.get("status"), self.ASSET_STATUSES)
            counts[(asset_type, status)] += 1

        for (asset_type, status), count in counts.items():
            self.assets.labels(asset_type=asset_type, status=status).set(count)
        self.active_honeypots.set(sum(count for (asset_type, status), count in counts.items() if status == "running"))

    def record_event(self, event: Dict[str, Any]) -> None:
        event_type = str(event.get("event_type", "")).lower()
        asset_type = self._bounded(event.get("honeypot_type"), self.ASSET_TYPES)
        severity = self._bounded(event.get("severity"), self.SEVERITIES, "unknown")
        category = self._event_category(event_type)
        self.events.labels(asset_type=asset_type, event_category=category, severity=severity).inc()
        self.alerts.labels(severity=severity).inc()

        if event_type == "connection_started":
            self._start_connection(event, asset_type)
        elif event_type == "connection_closed":
            self._close_connection(event, asset_type)

        attack_type = self._attack_type(event_type, event.get("data"))
        if attack_type:
            self.attack_attempts.labels(asset_type=asset_type, attack_type=attack_type).inc()

    def _start_connection(self, event: Dict[str, Any], asset_type: str) -> None:
        session_key = self._session_key(event)
        with self._connection_lock:
            if session_key in self._active_sessions:
                return
            self._active_sessions[session_key] = asset_type
            active = sum(value == asset_type for value in self._active_sessions.values())
        self.connections.labels(asset_type=asset_type).inc()
        self.active_connections.labels(asset_type=asset_type).set(active)

    def _close_connection(self, event: Dict[str, Any], asset_type: str) -> None:
        session_key = self._session_key(event)
        with self._connection_lock:
            recorded_type = self._active_sessions.pop(session_key, None)
            if recorded_type is None:
                return
            active = sum(value == recorded_type for value in self._active_sessions.values())
        self.active_connections.labels(asset_type=recorded_type).set(active)

    @staticmethod
    def _session_key(event: Dict[str, Any]) -> str:
        session_id = event.get("session_id")
        if session_id:
            return str(session_id)
        raw_data = event.get("data")
        data: Dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
        return ":".join(
            (
                str(event.get("honeypot_id", "")),
                str(event.get("source_ip", data.get("source_ip", ""))),
                str(event.get("source_port") or data.get("source_port", "")),
            )
        )

    @staticmethod
    def _event_category(event_type: str) -> str:
        patterns = (
            ("connection", ("connection", "session")),
            ("authentication", ("auth", "login", "credential")),
            ("command", ("command", "shell")),
            ("file", ("file", "upload", "download")),
            ("request", ("request", "response")),
            ("dns", ("dns", "query")),
            ("lifecycle", ("started", "stopped", "deployed", "removed")),
            ("attack", ("attack", "scanner", "brute_force", "suspicious", "tunnel", "exploit")),
        )
        for category, markers in patterns:
            if any(marker in event_type for marker in markers):
                return category
        return "other"

    def _attack_type(self, event_type: str, data: Any) -> str:
        details = data if isinstance(data, dict) else {}
        reported = str(details.get("attack_type", "")).lower().replace("-", "_").replace(" ", "_")
        aliases = {
            "sqli": "sql_injection",
            "sql": "sql_injection",
            "cross_site_scripting": "xss",
            "rce": "command_injection",
            "command_execution": "command_injection",
            "directory_traversal": "path_traversal",
        }
        reported = aliases.get(reported, reported)
        if reported in self.ATTACK_TYPES:
            return reported
        if "brute_force" in event_type:
            return "brute_force"
        if "scanner" in event_type:
            return "scanner"
        if "tunnel" in event_type:
            return "dns_tunnel"
        if "auth_attempt" in event_type or "login_attempt" in event_type:
            return "authentication"
        if any(marker in event_type for marker in ("attack", "suspicious", "exploit")):
            return "suspicious" if "suspicious" in event_type else "other"
        return ""

    def update_resources(self) -> None:
        try:
            self.process_cpu.set(self._process.cpu_percent(interval=None))
            self.process_memory.set(self._process.memory_info().rss)
            self.memory_limit.set(self._memory_limit_bytes())
            disk = psutil.disk_usage(str(Path.cwd().anchor or Path.cwd()))
            self.disk_usage.set(disk.used)
            self.disk_total.set(disk.total)
        except (OSError, psutil.Error) as error:
            self.logger.warning("Unable to update resource metrics: %s", error)

    @staticmethod
    def _memory_limit_bytes() -> int:
        for path in (Path("/sys/fs/cgroup/memory.max"), Path("/sys/fs/cgroup/memory/memory.limit_in_bytes")):
            try:
                value = path.read_text(encoding="utf-8").strip()
                if value != "max":
                    limit = int(value)
                    if limit > 0:
                        return limit
            except (OSError, ValueError):
                continue
        return int(psutil.virtual_memory().total)


monitoring = PlatformMetrics()
