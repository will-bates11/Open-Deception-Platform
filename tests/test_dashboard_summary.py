"""Integration tests for authoritative dashboard summary metrics."""

import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from api.app import DASHBOARD_RECENT_ALERT_WINDOW_HOURS, app, orchestrator
from core.event_bus import EventBus


class TestDashboardSummary:
    def setup_method(self):
        temp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = temp.name
        temp.close()
        os.unlink(self.db_path)

        self.original_event_bus = orchestrator.event_bus
        orchestrator.event_bus = EventBus(db_path=self.db_path)
        self.assets_patch = patch.object(
            orchestrator,
            "list_assets",
            return_value={
                "ssh-1": {"id": "ssh-1", "status": "running"},
                "http-1": {"id": "http-1", "status": "unhealthy"},
            },
        )
        self.assets_patch.start()
        self.client = TestClient(app)

    def teardown_method(self):
        self.client.close()
        self.assets_patch.stop()
        orchestrator.event_bus.close()
        orchestrator.event_bus = self.original_event_bus
        Path(self.db_path).unlink(missing_ok=True)
        Path(f"{self.db_path}-wal").unlink(missing_ok=True)
        Path(f"{self.db_path}-shm").unlink(missing_ok=True)

    def _publish(self, timestamp, event_type, severity="low", protocol="ssh", source_ip="192.0.2.10"):
        orchestrator.event_bus.publish(
            {
                "timestamp": timestamp.isoformat(),
                "honeypot_id": "ssh-1",
                "honeypot_type": protocol,
                "protocol": protocol,
                "event_type": event_type,
                "severity": severity,
                "source_ip": source_ip,
            }
        )

    def test_seeded_summary_reconciles_with_filtered_alerts(self):
        now = datetime.now(timezone.utc)
        self._publish(now - timedelta(hours=25), "connection_started")
        self._publish(now - timedelta(minutes=10), "connection_started")
        self._publish(now - timedelta(minutes=5), "auth_attempt")

        response = self.client.get("/dashboard/summary")

        assert response.status_code == 200
        summary = response.json()["data"]
        assert summary["total_assets"] == 2
        assert summary["running_assets"] == 1
        assert summary["unhealthy_assets"] == 1
        assert summary["stopped_assets"] == 0
        assert summary["unhealthy_asset_ids"] == ["http-1"]
        assert summary["total_connections"] == 2
        assert summary["recent_alerts"] == 2
        assert summary["recent_alert_window"]["hours"] == DASHBOARD_RECENT_ALERT_WINDOW_HOURS

        alerts = self.client.get(
            "/alerts",
            params={
                "limit": 500,
                "time_from": summary["recent_alert_window"]["from"],
                "time_to": summary["recent_alert_window"]["to"],
            },
        )
        assert alerts.status_code == 200
        assert alerts.json()["data"]["total"] == summary["recent_alerts"]
        assert alerts.json()["data"]["count"] == summary["recent_alerts"]

    def test_authoritative_zero_is_returned_for_empty_event_store(self):
        response = self.client.get("/dashboard/summary")

        assert response.status_code == 200
        summary = response.json()["data"]
        assert summary["total_connections"] == 0
        assert summary["recent_alerts"] == 0
        assert datetime.fromisoformat(summary["generated_at"]).tzinfo is not None

    def test_activity_aggregation_is_complete_and_range_aware(self):
        now = datetime.now(timezone.utc)
        self._publish(now - timedelta(hours=26), "connection_started", severity="high")
        self._publish(now - timedelta(minutes=40), "ssh_login_attempt", severity="high", source_ip="192.0.2.20")
        self._publish(now - timedelta(minutes=20), "http_request", severity="medium", protocol="http")
        self._publish(now - timedelta(minutes=10), "http_request", severity="low", protocol="http")

        response = self.client.get("/dashboard/activity", params={"range": "1h"})

        assert response.status_code == 200
        activity = response.json()["data"]
        assert activity["range"] == "1h"
        assert activity["total_events"] == 3
        assert activity["previous_total_events"] == 0
        assert activity["severity_counts"] == {"high": 1, "medium": 1, "low": 1, "unknown": 0}
        assert activity["unique_sources"] == 2
        assert activity["protocol_counts"][0] == {"name": "http", "count": 2}
        assert sum(bucket["total"] for bucket in activity["buckets"]) == 3
        assert len(activity["buckets"]) == 12
        assert activity["recent_high"][0]["event_type"] == "ssh_login_attempt"
        assert activity["complete_history"] is True

    def test_activity_rejects_unsupported_ranges(self):
        response = self.client.get("/dashboard/activity", params={"range": "90d"})

        assert response.status_code == 422
