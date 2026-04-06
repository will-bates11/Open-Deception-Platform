import logging
import os
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Dict, Optional

import yaml
from prometheus_client import Counter, Gauge, Histogram

# Add honeypots to path
sys.path.append(str(Path(__file__).parent.parent))

from core.asset_manager import AssetManager
from core.event_bus import EventBus
from core.plugin_manager import PluginManager
from honeypots.factory import HoneypotFactory

# Metrics
DEPLOYMENT_COUNTER = Counter("honeypot_deployments_total", "Total number of honeypot deployments")
ACTIVE_HONEYPOTS = Gauge("active_honeypots", "Number of active honeypots")
DEPLOYMENT_TIME = Histogram("deployment_duration_seconds", "Time spent on deployments")


class OrchestratorError(Exception):
    """Base exception for Orchestrator errors."""

    pass


class ConfigurationError(OrchestratorError):
    """Raised when there are issues with configuration."""

    pass


class DeploymentError(OrchestratorError):
    """Raised when there are issues with deployment."""

    pass


class Orchestrator:
    # Honeypot types whose health is checked via .running + .server_socket
    SOCKET_BASED_TYPES = {"http", "ssh", "ftp"}
    # Honeypot types whose health is checked via .status == "running" (Twisted-based)
    REACTOR_BASED_TYPES = {"dns", "smtp", "mysql", "telnet"}

    def __init__(self, config_path: Optional[str] = None):
        self.logger = logging.getLogger(__name__)
        self.config = self._load_config(config_path)
        db_url = os.getenv("DATABASE_URL", "sqlite:///./data/app.db")
        self.asset_manager = AssetManager(db_url=db_url)
        self.plugin_manager = PluginManager()

        # Derive events db path from DATABASE_URL when it points to SQLite
        events_db_path = self._resolve_events_db_path(db_url)
        self.event_bus = EventBus(plugin_manager=self.plugin_manager, db_path=events_db_path)

        self.honeypot_factory = HoneypotFactory()
        self._setup_logging()

        # Lock for deploy/remove to prevent races on concurrent asset operations
        self._asset_lock = threading.Lock()

        # Health check thread
        self._health_check_stop = threading.Event()
        self._health_check_thread = threading.Thread(target=self._run_health_checks, daemon=True)
        self._health_check_thread.start()

    def _load_config(self, config_path: Optional[str]) -> Dict[str, Any]:
        """Load configuration from file or use defaults."""
        default_config = {
            "host": "localhost",
            "port": 8080,
            "max_workers": 4,
            "log_level": "INFO",
            "api_timeout": 30,
            "plugins": {"enabled": True, "auto_reload": True},
            "assets": {"max_count": 100, "cleanup_threshold": 90},
        }

        try:
            if not config_path:
                # Look for config in multiple possible locations
                root_dir = Path(__file__).parent.parent
                possible_paths = [
                    root_dir / "config" / "config.yaml",
                    root_dir / "api" / "config" / "config.yaml",
                    Path("/etc/open-deception/config.yaml"),
                ]

                for path in possible_paths:
                    if path.exists():
                        config_path = str(path)
                        break

            if config_path and Path(config_path).exists():
                with open(config_path) as f:
                    loaded_config = yaml.safe_load(f)
                    if loaded_config:
                        default_config.update(loaded_config)
        except Exception as e:
            self.logger.warning(f"Failed to load config from file: {str(e)}")

        return default_config

    def _setup_logging(self):
        """Configure logging based on config."""
        log_level = getattr(logging, self.config["log_level"].upper())
        logging.basicConfig(level=log_level, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")

    @staticmethod
    def _resolve_events_db_path(db_url: Optional[str]) -> Optional[str]:
        """Derive an events database path from DATABASE_URL.

        When DATABASE_URL contains 'sqlite', use ``data/events.db`` as the
        default events database path (separate from the asset manager DB).
        When DATABASE_URL is not set or is not SQLite, return None so the
        EventBus operates in memory-only mode.
        """
        if db_url and "sqlite" in db_url.lower():
            return str(Path(__file__).parent.parent / "data" / "events.db")
        return None

    def deploy_asset(self, asset_type: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Deploy a new asset with the specified type and configuration.

        Args:
            asset_type: Type of asset to deploy
            config: Optional configuration for the asset

        Returns:
            Dict containing asset information

        Raises:
            DeploymentError: If deployment fails
        """
        with self._asset_lock:
            return self._deploy_asset_locked(asset_type, config)

    def _deploy_asset_locked(self, asset_type: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Internal deploy implementation. Must be called with _asset_lock held."""
        try:
            self.logger.info(f"Deploying asset of type {asset_type}")

            # Validate asset type
            if not self._is_valid_asset_type(asset_type):
                raise DeploymentError(f"Invalid asset type: {asset_type}")

            # Check resource availability
            if not self.asset_manager.can_deploy_new_asset():
                raise DeploymentError("Maximum number of assets reached")

            # Generate unique ID
            asset_id = str(uuid.uuid4())

            # Create asset configuration
            cfg = config or {}

            # Check for port conflicts before deploying
            requested_port = cfg.get("port", self._get_default_port(asset_type))
            self._check_port_conflict(requested_port, asset_id)

            asset_config = {"id": asset_id, "type": asset_type, "status": "pending", "config": cfg}

            # Deploy asset
            try:
                # Create honeypot instance
                honeypot_config = {
                    **asset_config,
                    "port": cfg.get("port", self._get_default_port(asset_type)),
                    "host": cfg.get("host", "0.0.0.0"),
                }

                honeypot = self.honeypot_factory.create_honeypot(honeypot_config, event_callback=self.event_bus.publish)  # type: ignore[arg-type]
                if not honeypot:
                    raise DeploymentError("Failed to create honeypot instance")

                # Start the honeypot
                honeypot.start()

                # Add to asset manager
                asset = self.asset_manager.add_asset(asset_config)
                self.plugin_manager.notify_deployment(asset)
                asset["status"] = "running"
                asset["honeypot_id"] = asset_id

                self.logger.info(f"Successfully deployed asset {asset_id}")
                return asset
            except Exception as e:
                self.logger.error(f"Failed to deploy asset: {e}")
                raise DeploymentError(f"Asset deployment failed: {e}")

        except Exception as e:
            self.logger.error(f"Error in deploy_asset: {e}")
            raise

    def remove_asset(self, asset_id: str) -> Dict[str, Any]:
        """
        Remove an existing asset.

        Args:
            asset_id: ID of the asset to remove

        Returns:
            Dict containing removal status

        Raises:
            OrchestratorError: If removal fails
        """
        with self._asset_lock:
            return self._remove_asset_locked(asset_id)

    def _remove_asset_locked(self, asset_id: str) -> Dict[str, Any]:
        """Internal remove implementation. Must be called with _asset_lock held."""
        try:
            self.logger.info(f"Removing asset {asset_id}")

            asset = self.asset_manager.get_asset(asset_id)
            if not asset:
                self.logger.warning(f"Asset {asset_id} not found")
                return {"status": "not_found", "id": asset_id}

            try:
                # Stop the honeypot
                honeypot = self.honeypot_factory.get_honeypot(asset_id)
                if honeypot:
                    honeypot.stop()
                    self.honeypot_factory.remove_honeypot(asset_id)

                # Remove from asset manager
                self.asset_manager.remove_asset(asset_id)
                self.plugin_manager.notify_removal(asset)

                self.logger.info(f"Successfully removed asset {asset_id}")
                return {"status": "removed", "id": asset_id}
            except Exception as e:
                self.logger.error(f"Error removing asset: {e}")
                raise OrchestratorError(f"Failed to remove asset: {e}")

        except Exception as e:
            self.logger.error(f"Error in remove_asset: {e}")
            raise

    def list_assets(self) -> Dict[str, Any]:
        """
        List all deployed assets.

        Returns:
            Dict mapping asset_id -> asset info
        """
        try:
            # Return the underlying dict so callers can access by ID
            return self.asset_manager.assets
        except Exception as e:
            self.logger.error(f"Error listing assets: {e}")
            raise

    def _is_valid_asset_type(self, asset_type: str) -> bool:
        """Validate if the asset type is supported."""
        return asset_type in self.honeypot_factory._honeypot_classes

    def _get_default_port(self, asset_type: str) -> int:
        """Get default port for asset type."""
        default_ports = {
            "http": 8080,
            "ftp": 2121,
            "ssh": 2222,
            "telnet": 2323,
            "smtp": 2525,
            "dns": 5353,
            "mysql": 3307,
        }
        return default_ports.get(asset_type, 8080)

    def get_asset_status(self, asset_id: str) -> Dict[str, Any]:
        """
        Get the status of a specific asset.

        Args:
            asset_id: ID of the asset to check

        Returns:
            Dict containing asset status

        Raises:
            OrchestratorError: If status check fails
        """
        try:
            asset = self.asset_manager.get_asset(asset_id)
            if not asset:
                raise OrchestratorError(f"Asset {asset_id} not found")
            return asset
        except Exception as e:
            self.logger.error(f"Error getting asset status: {e}")
            raise OrchestratorError(f"Failed to get asset status: {e}")

    def update_asset_config(self, asset_id: str, config: Dict[str, Any]) -> Dict[str, Any]:
        """
        Update the configuration of an existing asset.

        Args:
            asset_id: ID of the asset to update
            config: New configuration

        Returns:
            Dict containing updated asset information

        Raises:
            OrchestratorError: If update fails
        """
        try:
            self.logger.info(f"Updating configuration for asset {asset_id}")

            asset = self.asset_manager.get_asset(asset_id)
            if not asset:
                raise OrchestratorError(f"Asset {asset_id} not found")

            # Update configuration
            asset["config"].update(config)
            self.asset_manager.update_asset(asset_id, asset)

            # Notify plugins
            self.plugin_manager.notify_config_update(asset)

            return asset
        except Exception as e:
            self.logger.error(f"Error updating asset config: {e}")
            raise OrchestratorError(f"Failed to update asset configuration: {e}")  # nosec B608

    def _check_port_conflict(self, port: int, new_asset_id: str) -> None:
        """Check if the requested port is already used by another deployed asset.

        Args:
            port: The port to check
            new_asset_id: The ID of the asset being deployed (to exclude from check)

        Raises:
            DeploymentError: If the port is already in use by another asset
        """
        assets = self.asset_manager.assets
        for asset_id, asset in assets.items():
            if asset_id == new_asset_id:
                continue
            asset_config = asset.get("config", {})
            asset_type = asset.get("type", "")
            # Check explicit port in config
            asset_port = asset_config.get("port", self._get_default_port(asset_type))
            if asset_port == port:
                raise DeploymentError(f"Port {port} is already in use by asset {asset_id}")

    def _run_health_checks(self) -> None:
        """Run periodic health checks on all deployed assets.

        Checks every 30 seconds if honeypots are still alive.
        Socket-based types (http, ssh, ftp) check .running and .server_socket.
        Reactor-based types (dns, smtp, mysql, telnet) check .status == "running".
        """
        while not self._health_check_stop.wait(30):
            try:
                assets = dict(self.asset_manager.assets)
                for asset_id, asset in assets.items():
                    asset_type = asset.get("type", "")
                    is_socket = asset_type in self.SOCKET_BASED_TYPES
                    is_reactor = asset_type in self.REACTOR_BASED_TYPES
                    if not is_socket and not is_reactor:
                        continue

                    honeypot = self.honeypot_factory.get_honeypot(asset_id)
                    if honeypot is None:
                        continue

                    if is_socket:
                        is_healthy = (
                            getattr(honeypot, "running", False) and getattr(honeypot, "server_socket", None) is not None
                        )
                    else:
                        is_healthy = getattr(honeypot, "status", "") == "running"

                    if not is_healthy:
                        self.logger.warning(f"Asset {asset_id} ({asset_type}) is unhealthy")
                        try:
                            self.asset_manager.update_asset_status(asset_id, "unhealthy")
                        except Exception as e:
                            self.logger.error(f"Failed to update status for asset {asset_id}: {e}")  # nosec B608
            except Exception as e:
                self.logger.error(f"Error during health check: {e}")

    def shutdown(self) -> None:
        """Gracefully shut down the orchestrator.

        Stops the health check thread and all running honeypots.
        """
        self.logger.info("Shutting down orchestrator...")

        # Stop health check thread
        self._health_check_stop.set()
        if self._health_check_thread.is_alive():
            self._health_check_thread.join(timeout=5)

        # Stop all running honeypots
        assets = dict(self.asset_manager.assets)
        for asset_id in assets:
            try:
                honeypot = self.honeypot_factory.get_honeypot(asset_id)
                if honeypot:
                    honeypot.stop()
                    self.honeypot_factory.remove_honeypot(asset_id)
            except Exception as e:
                self.logger.error(f"Error stopping honeypot {asset_id}: {e}")

        # Close event bus SQLite connection
        if hasattr(self.event_bus, "close"):
            self.event_bus.close()

        self.logger.info("Orchestrator shutdown complete")
