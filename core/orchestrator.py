import copy
import logging
import os
import socket
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

# Add honeypots to path
sys.path.append(str(Path(__file__).parent.parent))

from core.asset_manager import AssetManager
from core.capacity import CapacityEvaluator
from core.event_bus import EventBus
from core.monitoring import monitoring
from core.plugin_manager import PluginManager
from honeypots.factory import HoneypotFactory


class OrchestratorError(Exception):
    """Base exception for Orchestrator errors."""

    pass


class ConfigurationError(OrchestratorError):
    """Raised when there are issues with configuration."""

    pass


class DeploymentError(OrchestratorError):
    """Raised when there are issues with deployment."""

    pass


class AssetNotFoundError(OrchestratorError):
    """Raised when an operation targets an asset that does not exist."""

    def __init__(self, asset_id: str):
        super().__init__(f"Asset {asset_id} not found")
        self.asset_id = asset_id


class AssetRuntimeUnavailableError(OrchestratorError):
    """Raised when a persisted asset has no honeypot runtime to operate on."""

    def __init__(self, asset_id: str):
        super().__init__(f"Asset {asset_id} has no active honeypot runtime")
        self.asset_id = asset_id


class Orchestrator:
    DEFAULT_PORTS = {
        "http": 8080,
        "ftp": 2121,
        "ssh": 2222,
        "telnet": 2323,
        "smtp": 2525,
        "dns": 5353,
        "mysql": 3307,
    }
    UDP_ASSET_TYPES = {"dns"}
    # Honeypot types whose health is checked via .running + .server_socket
    SOCKET_BASED_TYPES = {"http", "ssh", "ftp"}
    # Honeypot types whose health is checked via .status == "running" (Twisted-based)
    REACTOR_BASED_TYPES = {"dns", "smtp", "mysql", "telnet"}

    def __init__(self, config_path: Optional[str] = None, capacity_evaluator: Optional[CapacityEvaluator] = None):
        self.logger = logging.getLogger(__name__)
        self.config = self._load_config(config_path)
        self._published_port_ranges = self._load_published_port_ranges()
        db_url = os.getenv("DATABASE_URL", "sqlite:///./data/app.db")
        self.asset_manager = AssetManager(db_url=db_url)
        self.capacity_evaluator = capacity_evaluator or CapacityEvaluator(data_path=Path("data"))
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

    def deploy_asset(
        self,
        asset_type: str,
        config: Optional[Dict[str, Any]] = None,
        actor: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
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
            return self._deploy_asset_locked(asset_type, config, actor)

    def _deploy_asset_locked(
        self,
        asset_type: str,
        config: Optional[Dict[str, Any]] = None,
        actor: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Internal deploy implementation. Must be called with _asset_lock held."""
        started_at = time.perf_counter()
        outcome = "failure"
        try:
            self.logger.info(f"Deploying asset of type {asset_type}")

            # Validate asset type
            if not self._is_valid_asset_type(asset_type):
                raise DeploymentError(f"Invalid asset type: {asset_type}")

            # Enforce quotas and host resource thresholds while the deployment
            # lock is held so concurrent requests cannot pass the same boundary.
            self.capacity_evaluator.require_available(self.asset_manager.assets, actor)

            # Generate unique ID
            asset_id = str(uuid.uuid4())

            # Create asset configuration
            cfg = config or {}

            # Check for port conflicts before deploying
            requested_port = cfg.get("port", self._get_default_port(asset_type))
            protocol = self._get_asset_protocol(asset_type)
            self._validate_published_port(requested_port, protocol)
            self._check_port_conflict(requested_port, asset_id, protocol)

            bind_host = os.getenv("HONEYPOT_BIND_HOST") or cfg.get("host", "0.0.0.0")
            self._check_socket_available(bind_host, requested_port, protocol)

            asset_config = {
                "id": asset_id,
                "type": asset_type,
                "status": "pending",
                "config": cfg,
                "owner": (actor or {}).get("username"),
                "owner_role": (actor or {}).get("role"),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }

            # Deploy asset
            try:
                # Create honeypot instance
                honeypot_config = {
                    **cfg,
                    **asset_config,
                    "port": cfg.get("port", self._get_default_port(asset_type)),
                    "host": bind_host,
                }

                honeypot = self.honeypot_factory.create_honeypot(honeypot_config, event_callback=self.event_bus.publish)  # type: ignore[arg-type]
                if not honeypot:
                    raise DeploymentError("Failed to create honeypot instance")

                # Start the honeypot
                honeypot.start()

                # Add to asset manager
                asset_config["status"] = "running"
                asset = self.asset_manager.add_asset(asset_config)
                self.plugin_manager.notify_deployment(asset)
                asset["honeypot_id"] = asset_id

                self.logger.info(f"Successfully deployed asset {asset_id}")
                outcome = "success"
                return asset
            except Exception as e:
                self.logger.error(f"Failed to deploy asset: {e}")
                raise DeploymentError(f"Asset deployment failed: {e}")

        except Exception as e:
            self.logger.error(f"Error in deploy_asset: {e}")
            raise
        finally:
            monitoring.record_deployment(asset_type, outcome, time.perf_counter() - started_at)

    def get_capacity_status(self, actor: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Return the same capacity evaluation used by deployment admission."""
        return self.capacity_evaluator.status(self.asset_manager.assets, actor)

    def control_asset(self, asset_id: str, action: str) -> Dict[str, Any]:
        """Apply a runtime lifecycle action and persist the resulting state."""
        with self._asset_lock:
            asset = self.asset_manager.get_asset(asset_id)
            if not asset:
                raise AssetNotFoundError(asset_id)
            runtime = self.honeypot_factory.get_honeypot(asset_id)
            if runtime is None:
                raise AssetRuntimeUnavailableError(asset_id)
            if action not in {"start", "stop", "restart"}:
                raise DeploymentError(f"Unsupported asset action: {action}")

            current_status = str(getattr(runtime, "status", asset.get("status", "unknown")))
            if action == "stop" and current_status == "stopped":
                return asset
            if action == "start" and current_status == "running":
                return asset

            previous = copy.deepcopy(asset)
            try:
                if action in {"stop", "restart"} and current_status == "running":
                    runtime.stop()
                if action in {"start", "restart"}:
                    runtime.start()
            except Exception as error:
                failed = copy.deepcopy(previous)
                failed["status"] = str(getattr(runtime, "status", "error"))
                failed["last_updated"] = datetime.now(timezone.utc).isoformat()
                failed["last_action"] = f"{action}_failed"
                try:
                    self.asset_manager.update_asset(asset_id, failed)
                except Exception as persistence_error:
                    raise OrchestratorError(
                        f"Asset {action} failed and runtime state could not be persisted: {persistence_error}"
                    ) from persistence_error
                raise DeploymentError(f"Asset {action} failed: {error}") from error

            updated = copy.deepcopy(asset)
            updated["status"] = str(getattr(runtime, "status", "running" if action != "stop" else "stopped"))
            updated["last_updated"] = datetime.now(timezone.utc).isoformat()
            updated["last_action"] = action
            try:
                return self.asset_manager.update_asset(asset_id, updated)
            except Exception as persistence_error:
                try:
                    if previous.get("status") == "running" and getattr(runtime, "status", None) != "running":
                        runtime.start()
                    elif previous.get("status") == "stopped" and getattr(runtime, "status", None) != "stopped":
                        runtime.stop()
                except Exception as rollback_error:
                    raise OrchestratorError(
                        f"Asset {action} could not be persisted and runtime rollback failed: {rollback_error}"
                    ) from rollback_error
                raise OrchestratorError(
                    f"Asset {action} could not be persisted; previous runtime state restored: {persistence_error}"
                ) from persistence_error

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
        return self.DEFAULT_PORTS.get(asset_type, 8080)

    @classmethod
    def _get_asset_protocol(cls, asset_type: str) -> str:
        """Return the transport protocol used by an asset type."""
        return "udp" if asset_type in cls.UDP_ASSET_TYPES else "tcp"

    @staticmethod
    def _parse_port_range(value: str, variable_name: str) -> tuple[int, int]:
        """Parse and validate an inclusive port range from the environment."""
        try:
            start_text, end_text = value.split("-", 1)
            start, end = int(start_text), int(end_text)
        except (TypeError, ValueError) as error:
            raise ConfigurationError(f"{variable_name} must use START-END format") from error

        if not 1 <= start <= end <= 65535:
            raise ConfigurationError(f"{variable_name} must be between 1 and 65535 with START <= END")
        return start, end

    def _load_published_port_ranges(self) -> Dict[str, Optional[tuple[int, int]]]:
        """Load optional container-published TCP and UDP port ranges."""
        ranges: Dict[str, Optional[tuple[int, int]]] = {"tcp": None, "udp": None}
        for protocol in ranges:
            variable_name = f"HONEYPOT_{protocol.upper()}_PORT_RANGE"
            value = os.getenv(variable_name)
            if value:
                ranges[protocol] = self._parse_port_range(value, variable_name)
        return ranges

    def _validate_published_port(self, port: int, protocol: str) -> None:
        """Reject ports that a bounded container deployment does not publish."""
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise DeploymentError(f"Invalid {protocol.upper()} port: {port}")

        published_range = self._published_port_ranges[protocol]
        if published_range is None:
            return

        protocol_defaults = {
            default_port
            for asset_type, default_port in self.DEFAULT_PORTS.items()
            if self._get_asset_protocol(asset_type) == protocol
        }
        if port in protocol_defaults or published_range[0] <= port <= published_range[1]:
            return

        start, end = published_range
        raise DeploymentError(
            f"{protocol.upper()} port {port} is not published by this deployment; "
            f"use a default {protocol.upper()} port or {start}-{end}"
        )

    def get_asset_status(self, asset_id: str) -> Dict[str, Any]:
        """
        Get the status of a specific asset.

        Args:
            asset_id: ID of the asset to check

        Returns:
            Dict containing asset status

        Raises:
            AssetNotFoundError: If the asset does not exist
        """
        asset = self.asset_manager.get_asset(asset_id)
        if not asset:
            raise AssetNotFoundError(asset_id)
        return asset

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
        with self._asset_lock:
            return self._update_asset_config_locked(asset_id, config)

    def _update_asset_config_locked(self, asset_id: str, config: Dict[str, Any]) -> Dict[str, Any]:
        """Replace an asset runtime and persist its effective configuration atomically.

        Honeypot implementations do not support live reload. Every effective
        configuration change therefore uses a controlled stop, rebuild, and start.
        The prior runtime is restarted if replacement startup or persistence fails.
        """
        self.logger.info(f"Updating configuration for asset {asset_id}")
        if not isinstance(config, dict):
            raise DeploymentError("Asset configuration must be an object")

        reserved_fields = {"id", "type", "status", "honeypot_id"}
        invalid_fields = reserved_fields.intersection(config)
        if invalid_fields:
            names = ", ".join(sorted(invalid_fields))
            raise DeploymentError(f"Asset configuration cannot change reserved fields: {names}")

        stored_asset = self.asset_manager.get_asset(asset_id)
        if not stored_asset:
            raise AssetNotFoundError(asset_id)

        old_asset = copy.deepcopy(stored_asset)
        old_honeypot = self.honeypot_factory.get_honeypot(asset_id)
        if old_honeypot is None:
            raise AssetRuntimeUnavailableError(asset_id)

        asset_type = old_asset["type"]
        protocol = self._get_asset_protocol(asset_type)
        merged_config = copy.deepcopy(old_asset.get("config", {}))
        merged_config.update(copy.deepcopy(config))

        requested_port = merged_config.get("port", self._get_default_port(asset_type))
        self._validate_published_port(requested_port, protocol)
        self._check_port_conflict(requested_port, asset_id, protocol)

        bind_host = os.getenv("HONEYPOT_BIND_HOST") or merged_config.get("host", "0.0.0.0")
        old_port = getattr(old_honeypot, "port", old_asset.get("config", {}).get("port"))
        if requested_port != old_port:
            self._check_socket_available(bind_host, requested_port, protocol)

        effective_config = {**merged_config, "port": requested_port, "host": bind_host}
        if effective_config == old_asset.get("config", {}) and old_honeypot.status == "running":
            return old_asset

        runtime_config = {
            **effective_config,
            "id": asset_id,
            "type": asset_type,
            "status": "pending",
            "config": effective_config,
        }
        replacement = self.honeypot_factory.build_honeypot(runtime_config, self.event_bus.publish)
        if replacement is None:
            raise DeploymentError("Failed to build replacement honeypot runtime")

        try:
            old_honeypot.stop()
        except Exception as error:
            raise OrchestratorError(f"Failed to stop existing honeypot runtime: {error}") from error

        try:
            replacement.start()
        except Exception as start_error:
            self._discard_replacement(replacement)
            self._restore_runtime(asset_id, old_honeypot, start_error)
            raise DeploymentError(f"Replacement honeypot failed to start: {start_error}") from start_error

        self.honeypot_factory.replace_honeypot(asset_id, replacement)
        updated_asset = copy.deepcopy(old_asset)
        updated_asset["config"] = effective_config
        updated_asset["status"] = replacement.status
        updated_asset["honeypot_id"] = asset_id

        try:
            persisted_asset = self.asset_manager.update_asset(asset_id, updated_asset)
        except Exception as persistence_error:
            self._discard_replacement(replacement)
            self._restore_runtime(asset_id, old_honeypot, persistence_error)
            raise OrchestratorError(
                f"Failed to persist asset configuration; previous runtime restored: {persistence_error}"
            ) from persistence_error

        self.plugin_manager.notify_config_update(persisted_asset)
        self.logger.info(f"Successfully updated configuration for asset {asset_id}")
        return persisted_asset

    def _discard_replacement(self, replacement: Any) -> None:
        """Best-effort cleanup for a replacement runtime that cannot be committed."""
        try:
            replacement.stop()
        except Exception as error:
            self.logger.warning(f"Failed to stop discarded replacement runtime: {error}")

    def _restore_runtime(self, asset_id: str, old_honeypot: Any, cause: Exception) -> None:
        """Restore the prior registered runtime or raise on rollback failure."""
        self.honeypot_factory.replace_honeypot(asset_id, old_honeypot)
        try:
            old_honeypot.start()
        except Exception as rollback_error:
            raise OrchestratorError(
                f"Asset configuration update failed ({cause}) and runtime rollback failed: {rollback_error}"
            ) from rollback_error

    def _check_port_conflict(self, port: int, new_asset_id: str, protocol: str) -> None:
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
            asset_protocol = self._get_asset_protocol(asset_type)
            if asset_port == port and asset_protocol == protocol:
                raise DeploymentError(f"{protocol.upper()} port {port} is already in use by asset {asset_id}")

    @staticmethod
    def _check_socket_available(host: str, port: int, protocol: str) -> None:
        """Verify that the requested host socket is available before deployment."""
        socket_type = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
        if protocol == "tcp":
            probe_host = "127.0.0.1" if host == "0.0.0.0" else host
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_socket:
                probe_socket.settimeout(0.25)
                if probe_socket.connect_ex((probe_host, port)) == 0:
                    raise DeploymentError(
                        f"TCP port {port} is unavailable on {host}: a listener is accepting connections"
                    )

        test_socket = socket.socket(socket.AF_INET, socket_type)
        try:
            if protocol == "tcp":
                test_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            test_socket.bind((host, port))
        except OSError as error:
            raise DeploymentError(f"{protocol.upper()} port {port} is unavailable on {host}: {error}") from error
        finally:
            test_socket.close()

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
