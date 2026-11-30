"""SIEM Integration Plugin - forwards honeypot events to a SIEM via webhook."""

import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import requests

from core.plugin_manager import Plugin

logger = logging.getLogger(__name__)


class SIEMConnector(Plugin):
    """SIEM integration plugin that forwards honeypot events via webhook.

    Configuration via environment variables:
        SIEM_WEBHOOK_URL: The webhook endpoint to POST events to.
        SIEM_WEBHOOK_SECRET: Optional shared secret sent as X-Webhook-Secret header.
    """

    MAX_RETRIES = 2
    RETRY_BACKOFF_SECONDS = 1
    REQUEST_TIMEOUT_SECONDS = 10

    def __init__(self):
        super().__init__(name="siem_connector", version="2.0.0")
        self._webhook_url: Optional[str] = os.environ.get("SIEM_WEBHOOK_URL")
        self._webhook_secret: Optional[str] = os.environ.get("SIEM_WEBHOOK_SECRET")

        # One pooled session: every delivery reuses the connection to the SIEM.
        self._session = requests.Session()
        if not self._webhook_url:
            logger.warning(
                "SIEM_WEBHOOK_URL not configured. SIEM plugin will log events locally but will not forward them."
            )

    def on_deploy(self, asset: Dict[str, Any]) -> None:
        """Called when an asset is deployed. Forwards event to webhook."""
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "asset_deployed",
            "severity": "info",
            "source_ip": asset.get("ip", "unknown"),
            "asset_id": asset.get("id", "unknown"),
            "asset_type": asset.get("type", "unknown"),
            "details": {
                "action": "deploy",
                "asset": asset,
            },
        }
        logger.info(
            "Asset deployed: %s (Type: %s)",
            asset.get("id", "unknown"),
            asset.get("type", "unknown"),
        )
        self._send_webhook(payload)

    def on_remove(self, asset: Dict[str, Any]) -> None:
        """Called when an asset is removed. Forwards event to webhook."""
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "asset_removed",
            "severity": "info",
            "source_ip": asset.get("ip", "unknown"),
            "asset_id": asset.get("id", "unknown"),
            "asset_type": asset.get("type", "unknown"),
            "details": {
                "action": "remove",
                "asset": asset,
            },
        }
        logger.info("Asset removed: %s", asset.get("id", "unknown"))
        self._send_webhook(payload)

    def on_event(self, event: Dict[str, Any]) -> None:
        """Called for live honeypot events. Forwards event to webhook."""
        payload = {
            "timestamp": event.get("timestamp", datetime.now(timezone.utc).isoformat()),
            "event_type": event.get("event_type", "honeypot_event"),
            "severity": event.get("severity", "medium"),
            "source_ip": event.get("source_ip", "unknown"),
            "details": event,
        }
        logger.debug(
            "Honeypot event received: type=%s severity=%s source_ip=%s",
            payload["event_type"],
            payload["severity"],
            payload["source_ip"],
        )
        self._send_webhook(payload)

    def _send_webhook(self, payload: Dict[str, Any]) -> None:
        """Send payload to the configured webhook URL with retry logic.

        Retries up to MAX_RETRIES times with RETRY_BACKOFF_SECONDS between
        attempts. Silently skips if no webhook URL is configured.

        Args:
            payload: The JSON-serializable event data to send.
        """
        if not self._webhook_url:
            return

        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if self._webhook_secret:
            headers["X-Webhook-Secret"] = self._webhook_secret

        for attempt in range(1, self.MAX_RETRIES + 2):  # 1 initial + MAX_RETRIES
            try:
                response = self._session.post(
                    self._webhook_url,
                    json=payload,
                    headers=headers,
                    timeout=self.REQUEST_TIMEOUT_SECONDS,
                )
                response.raise_for_status()
                logger.debug(
                    "Webhook delivered successfully (attempt %d): %s",
                    attempt,
                    payload.get("event_type", "unknown"),
                )
                return
            except requests.RequestException as exc:
                if attempt <= self.MAX_RETRIES:
                    logger.warning(
                        "Webhook delivery failed (attempt %d/%d): %s. Retrying in %ds...",
                        attempt,
                        self.MAX_RETRIES + 1,
                        exc,
                        self.RETRY_BACKOFF_SECONDS,
                    )
                    time.sleep(self.RETRY_BACKOFF_SECONDS)
                else:
                    logger.error(
                        "Webhook delivery failed after %d attempts: %s",
                        attempt,
                        exc,
                    )


def register():
    """Plugin loader expects register() to return a Plugin instance."""
    return SIEMConnector()
