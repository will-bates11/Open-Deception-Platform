import copy
import logging
import os
import socket
import sys
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, Set

import yaml

# Add honeypots to path
sys.path.append(str(Path(__file__).parent.parent))

from core.asset_manager import AssetManager
from core.capacity import CapacityEvaluator
from core.event_bus import EventBus
from core.monitoring import monitoring
from core.plugin_manager import PluginManager
from honeypots.factory import HoneypotFactory
from honeypots.ftp_honeypot.app import parse_passive_ports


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

    def __init__(self, config_path: str | None = None, capacity_evaluator: CapacityEvaluator | None = None):
        self.logger = logging.getLogger(__name__)
        self.config = self._load_config(config_path)
        self._published_port_ranges = self._load_published_port_ranges()
        db_url = os.getenv("DATABASE_URL") or self._default_database_url()
        data_dir = self._data_directory(db_url)
        self.asset_manager = AssetManager(db_url=db_url)
        self.capacity_evaluator = capacity_evaluator or CapacityEvaluator(data_path=data_dir)
        self.plugin_manager = PluginManager(state_path=data_dir / "plugin_state.json")
        # Per-asset runtime state that must survive restarts, such as SSH host keys.
        self._runtime_state_dir = data_dir / "runtime"

        # Derive events db path from DATABASE_URL when it points to SQLite
        events_db_path = self._resolve_events_db_path(db_url)
        self.event_bus = EventBus(plugin_manager=self.plugin_manager, db_path=events_db_path)

        self.honeypot_factory = HoneypotFactory()
        self._setup_logging()
        self._event_retention_days = self._non_negative_int("EVENT_RETENTION_DAYS")
        self._event_max_rows = self._non_negative_int("EVENT_MAX_ROWS")
        self._last_prune = 0.0

        # Lock for deploy/remove to prevent races on concurrent asset operations
        self._asset_lock = threading.Lock()

        # Health check thread
        self._health_check_stop = threading.Event()
        self._health_check_thread = threading.Thread(target=self._run_health_checks, daemon=True)
        self._health_check_thread.start()

    def start(self) -> None:
        """Bring background services back after ``shutdown``.

        The orchestrator is created once per process, while the API lifespan
        can start and stop more than once in it. Calling this on a running
        orchestrator does nothing.
        """
        self.event_bus.reopen()
        self.prune_events(force=True)
        if not self._health_check_thread.is_alive():
            self._health_check_stop = threading.Event()
            self._health_check_thread = threading.Thread(target=self._run_health_checks, daemon=True)
            self._health_check_thread.start()

    def _load_config(self, config_path: str | None) -> Dict[str, Any]:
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
    def _default_database_url() -> str:
        """Return the database URL the API uses when DATABASE_URL is not set."""
        from api.config import settings

        return settings.DATABASE_URL

    @staticmethod
    def _data_directory(db_url: str | None) -> Path:
        """Return the directory holding persistent state for this deployment."""
        if db_url and db_url.startswith("sqlite:///"):
            db_path = db_url[len("sqlite:///") :]
            if db_path and db_path != ":memory:":
                return Path(db_path).parent
        return Path("data")

    @classmethod
    def _resolve_events_db_path(cls, db_url: str | None) -> str | None:
        """Return the events database path.

        ``EVENTS_DB_PATH`` selects the file explicitly. Otherwise events are
        stored in ``events.db`` next to the main SQLite database, so one
        ``DATABASE_URL`` moves all persistent state together. With a database
        that is not SQLite and no explicit path, return None so the EventBus
        operates in memory-only mode.
        """
        explicit = os.getenv("EVENTS_DB_PATH")
        if explicit:
            return explicit
        if db_url and db_url.lower().startswith("sqlite"):
            return str(cls._data_directory(db_url) / "events.db")
        return None

    def deploy_asset(
        self,
        asset_type: str,
        config: Dict[str, Any] | None = None,
        actor: Dict[str, Any] | None = None,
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
        config: Dict[str, Any] | None = None,
        actor: Dict[str, Any] | None = None,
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
            self._validate_additional_ports(asset_type, {**cfg, "port": requested_port}, asset_id)

            bind_host = os.getenv("HONEYPOT_BIND_HOST") or cfg.get("host", "0.0.0.0")
            self._check_socket_available(bind_host, requested_port, protocol)

            # Persist the effective listener so clients can see where an asset
            # deployed on its default port is actually bound.
            cfg = {**cfg, "port": requested_port, "host": bind_host}
            asset_config = {
                "id": asset_id,
                "type": asset_type,
                "status": "pending",
                "config": cfg,
                "owner": (actor or {}).get("username"),
                "owner_role": (actor or {}).get("role"),
                "created_at": datetime.now(UTC).isoformat(),
            }

            # Deploy asset
            try:
                # Create honeypot instance
                honeypot_config = {
                    **cfg,
                    **asset_config,
                    "port": cfg.get("port", self._get_default_port(asset_type)),
                    "host": bind_host,
                    "state_dir": self._state_dir(),
                    "passive_requires_range": self._published_port_ranges["tcp"] is not None,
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

    def _runtime_config(self, asset: Dict[str, Any]) -> Dict[str, Any]:
        """Build the honeypot configuration for a persisted asset."""
        cfg = dict(asset.get("config") or {})
        asset_type = asset.get("type", "")
        return {
            **cfg,
            "id": asset["id"],
            "type": asset_type,
            "status": "pending",
            "config": cfg,
            "port": cfg.get("port", self._get_default_port(asset_type)),
            "host": os.getenv("HONEYPOT_BIND_HOST") or cfg.get("host", "0.0.0.0"),
            "state_dir": self._state_dir(),
            # Where only a bounded port range is published, a data port chosen
            # by the operating system would not be reachable from outside.
            "passive_requires_range": self._published_port_ranges["tcp"] is not None,
        }

    def _with_effective_listener(self, asset: Dict[str, Any]) -> Dict[str, Any]:
        """Record the effective host and port on assets stored without them.

        Assets deployed by earlier releases on a default port have an empty
        configuration. Filling it in keeps every asset response self-describing.
        """
        cfg = asset.get("config") or {}
        if "port" in cfg and "host" in cfg:
            return asset
        runtime_config = self._runtime_config(asset)
        updated = copy.deepcopy(asset)
        updated["config"] = {**cfg, "port": runtime_config["port"], "host": runtime_config["host"]}
        return self.asset_manager.update_asset(asset["id"], updated)

    def _ensure_runtime(self, asset: Dict[str, Any]) -> Any:
        """Return the registered runtime for an asset, building one when missing.

        Runtimes only exist in memory, so a persisted asset has none after a
        process restart. The rebuilt runtime is registered but not started.
        """
        asset_id = asset["id"]
        runtime = self.honeypot_factory.get_honeypot(asset_id)
        if runtime is not None:
            return runtime
        runtime = self.honeypot_factory.build_honeypot(self._runtime_config(asset), self.event_bus.publish)
        if runtime is None:
            raise AssetRuntimeUnavailableError(asset_id)
        self.honeypot_factory.replace_honeypot(asset_id, runtime)
        return runtime

    def _set_asset_state(self, asset_id: str, status: str, reason: str | None = None) -> None:
        """Persist an observed asset status together with its explanation."""
        asset = self.asset_manager.get_asset(asset_id)
        if not asset:
            return
        updated = copy.deepcopy(asset)
        updated["status"] = status
        updated["last_updated"] = datetime.now(UTC).isoformat()
        if reason:
            updated["status_reason"] = reason
        else:
            updated.pop("status_reason", None)
        self.asset_manager.update_asset(asset_id, updated)

    def restore_assets(self) -> Dict[str, str]:
        """Recreate honeypot runtimes for persisted assets after a process start.

        Assets that were stopped by an operator get an idle runtime. Every other
        asset is started again. An asset that cannot be restored is persisted as
        ``error`` with the reason, so the inventory never reports a listener
        that does not exist.

        Returns:
            Mapping of asset ID to the resulting status for assets handled here.
        """
        results: Dict[str, str] = {}
        with self._asset_lock:
            for asset_id, asset in list(self.asset_manager.assets.items()):
                if self.honeypot_factory.get_honeypot(asset_id) is not None:
                    continue
                try:
                    if not self._is_valid_asset_type(asset.get("type", "")):
                        raise DeploymentError(f"Invalid asset type: {asset.get('type')}")
                    asset = self._with_effective_listener(asset)
                    runtime = self._ensure_runtime(asset)
                    if asset.get("status") == "stopped":
                        results[asset_id] = "stopped"
                        continue
                    runtime_config = self._runtime_config(asset)
                    protocol = self._get_asset_protocol(asset["type"])
                    self._validate_published_port(runtime_config["port"], protocol)
                    self._check_socket_available(runtime_config["host"], runtime_config["port"], protocol)
                    runtime.start()
                    self._set_asset_state(asset_id, "running")
                    results[asset_id] = "running"
                    self.logger.info(f"Restored asset {asset_id} ({asset.get('type')})")
                except Exception as error:
                    self.logger.error(f"Failed to restore asset {asset_id}: {error}")
                    results[asset_id] = "error"
                    try:
                        self._set_asset_state(asset_id, "error", f"Restore failed: {error}")
                    except Exception as persistence_error:
                        self.logger.error(f"Failed to record restore failure for {asset_id}: {persistence_error}")
        return results

    def get_capacity_status(self, actor: Dict[str, Any] | None = None) -> Dict[str, Any]:
        """Return the same capacity evaluation used by deployment admission."""
        status = self.capacity_evaluator.status(self.asset_manager.assets, actor)
        status["published_ports"] = self._published_ports()
        return status

    def _published_ports(self) -> Dict[str, Dict[str, Any] | None]:
        """Describe the listener ports this deployment accepts, per transport.

        ``None`` means the transport is unrestricted. Otherwise a port is
        accepted when it is a default service port or falls within the range.
        """
        published: Dict[str, Dict[str, Any] | None] = {}
        for protocol, published_range in self._published_port_ranges.items():
            if published_range is None:
                published[protocol] = None
                continue
            published[protocol] = {
                "defaults": sorted(
                    default_port
                    for asset_type, default_port in self.DEFAULT_PORTS.items()
                    if self._get_asset_protocol(asset_type) == protocol
                ),
                "range": [published_range[0], published_range[1]],
            }
        return published

    def control_asset(self, asset_id: str, action: str) -> Dict[str, Any]:
        """Apply a runtime lifecycle action and persist the resulting state."""
        with self._asset_lock:
            asset = self.asset_manager.get_asset(asset_id)
            if not asset:
                raise AssetNotFoundError(asset_id)
            if action not in {"start", "stop", "restart"}:
                raise DeploymentError(f"Unsupported asset action: {action}")
            runtime = self._ensure_runtime(asset)

            current_status = str(getattr(runtime, "status", asset.get("status", "unknown")))
            already_applied = (action == "stop" and current_status == "stopped") or (
                action == "start" and current_status == "running"
            )
            if already_applied and asset.get("status") == current_status:
                return asset

            previous = copy.deepcopy(asset)
            try:
                if action in {"stop", "restart"} and current_status == "running":
                    runtime.stop()
                if action in {"start", "restart"} and not already_applied:
                    runtime.start()
            except Exception as error:
                failed = copy.deepcopy(previous)
                failed["status"] = str(getattr(runtime, "status", "error"))
                failed["last_updated"] = datetime.now(UTC).isoformat()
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
            updated["last_updated"] = datetime.now(UTC).isoformat()
            updated["last_action"] = action
            updated.pop("status_reason", None)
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
                self._remove_runtime_state(asset_id)
                self.plugin_manager.notify_removal(asset)

                self.logger.info(f"Successfully removed asset {asset_id}")
                return {"status": "removed", "id": asset_id}
            except Exception as e:
                self.logger.error(f"Error removing asset: {e}")
                raise OrchestratorError(f"Failed to remove asset: {e}")

        except Exception as e:
            self.logger.error(f"Error in remove_asset: {e}")
            raise

    def _state_dir(self) -> str | None:
        """Return the runtime state directory handed to honeypots, if one is configured."""
        directory = getattr(self, "_runtime_state_dir", None)
        return str(directory) if directory else None

    def _remove_runtime_state(self, asset_id: str) -> None:
        """Delete persisted runtime state of a removed asset."""
        directory = getattr(self, "_runtime_state_dir", None)
        if not directory:
            return
        try:
            for state_file in directory.glob(f"*_{asset_id}.key"):
                state_file.unlink()
        except OSError as error:
            self.logger.warning(f"Could not remove runtime state of asset {asset_id}: {error}")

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

    def _load_published_port_ranges(self) -> Dict[str, tuple[int, int] | None]:
        """Load optional container-published TCP and UDP port ranges."""
        ranges: Dict[str, tuple[int, int] | None] = {"tcp": None, "udp": None}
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
        old_honeypot = self._ensure_runtime(stored_asset)

        asset_type = old_asset["type"]
        protocol = self._get_asset_protocol(asset_type)
        merged_config = copy.deepcopy(old_asset.get("config", {}))
        merged_config.update(copy.deepcopy(config))

        requested_port = merged_config.get("port", self._get_default_port(asset_type))
        self._validate_published_port(requested_port, protocol)
        self._check_port_conflict(requested_port, asset_id, protocol)
        self._validate_additional_ports(asset_type, {**merged_config, "port": requested_port}, asset_id)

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
            "state_dir": self._state_dir(),
            "passive_requires_range": self._published_port_ranges["tcp"] is not None,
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

    @staticmethod
    def _additional_ports(asset_type: str, config: Dict[str, Any]) -> Set[tuple]:
        """Return the (protocol, port) pairs an asset listens on besides its main port."""
        if asset_type == "ftp":
            passive = parse_passive_ports(config.get("passive_ports"))
            if passive is not None:
                return {("tcp", port) for port in range(passive[0], passive[1] + 1)}
        if asset_type == "dns" and config.get("tcp") is True:
            # DNS over TCP listens on the same port number as the UDP service.
            return {("tcp", config.get("port", 5353))}
        return set()

    def _claimed_ports(self, asset_type: str, config: Dict[str, Any]) -> Set[tuple]:
        """Return every (protocol, port) pair an asset configuration occupies."""
        main = (self._get_asset_protocol(asset_type), config.get("port", self._get_default_port(asset_type)))
        try:
            return {main} | self._additional_ports(asset_type, config)
        except ValueError:
            # A stored configuration that no longer validates claims its main port only.
            return {main}

    def _validate_additional_ports(self, asset_type: str, config: Dict[str, Any], asset_id: str) -> None:
        """Apply the published range and conflict checks to an asset's secondary listeners."""
        try:
            additional = self._additional_ports(asset_type, config)
        except ValueError as error:
            raise DeploymentError(str(error)) from error
        if not additional:
            return
        main = (self._get_asset_protocol(asset_type), config.get("port", self._get_default_port(asset_type)))
        if main in additional:
            raise DeploymentError(f"{main[0].upper()} port {main[1]} cannot also be one of the asset's data ports")
        published_range = self._published_port_ranges["tcp"]
        for protocol, port in sorted(additional):
            # Data ports are reached directly by clients, so the default
            # service ports that the deployment also publishes do not count.
            if (
                protocol == "tcp"
                and published_range is not None
                and not published_range[0] <= port <= published_range[1]
            ):
                raise DeploymentError(
                    f"TCP port {port} is not published by this deployment; "
                    f"use ports within {published_range[0]}-{published_range[1]}"
                )
        for other_id, other in self.asset_manager.assets.items():
            if other_id == asset_id:
                continue
            taken = additional & self._claimed_ports(other.get("type", ""), other.get("config", {}))
            if taken:
                protocol, port = sorted(taken)[0]
                raise DeploymentError(f"{protocol.upper()} port {port} is already in use by asset {other_id}")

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
            if (protocol, port) in self._claimed_ports(asset_type, asset_config):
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

    @property
    def event_retention_days(self) -> int:
        """Configured age limit of stored events in days; 0 keeps every event."""
        return self._event_retention_days

    @property
    def event_max_rows(self) -> int:
        """Configured row limit of the event store; 0 keeps every event."""
        return self._event_max_rows

    PRUNE_INTERVAL_SECONDS = 3600

    def _non_negative_int(self, variable_name: str) -> int:
        """Read an optional non-negative integer setting; 0 disables the limit."""
        raw = os.getenv(variable_name, "").strip()
        if not raw:
            return 0
        try:
            value = int(raw)
        except ValueError:
            value = -1
        if value < 0:
            raise ConfigurationError(f"{variable_name} must be a non-negative integer")
        return value

    def prune_events(self, force: bool = False) -> int:
        """Apply the configured event retention limits, at most once per interval."""
        if self._event_retention_days <= 0 and self._event_max_rows <= 0:
            return 0
        now = time.monotonic()
        if not force and self._last_prune and now - self._last_prune < self.PRUNE_INTERVAL_SECONDS:
            return 0
        self._last_prune = now
        return self.event_bus.prune(self._event_retention_days, self._event_max_rows)

    def _run_health_checks(self) -> None:
        """Run periodic maintenance every 30 seconds until shutdown."""
        while not self._health_check_stop.wait(30):
            try:
                self.check_asset_health()
            except Exception as e:
                self.logger.error(f"Error during health check: {e}")
            try:
                self.prune_events()
            except Exception as e:
                self.logger.error(f"Error during event pruning: {e}")

    def _runtime_is_healthy(self, asset_type: str, honeypot: Any) -> bool:
        """Report whether a runtime that should be serving traffic is doing so.

        Socket-based types (http, ssh, ftp) expose ``running`` and
        ``server_socket``. Reactor-based types (dns, smtp, mysql, telnet) expose
        ``status``.
        """
        if asset_type in self.SOCKET_BASED_TYPES:
            return bool(getattr(honeypot, "running", False)) and getattr(honeypot, "server_socket", None) is not None
        return getattr(honeypot, "status", "") == "running"

    def check_asset_health(self) -> Dict[str, str]:
        """Reconcile persisted asset status with the observed runtime state.

        Assets stopped on purpose are left alone: only assets that are expected
        to serve traffic can be unhealthy. An asset that recovers is reported as
        running again.

        Returns:
            Mapping of asset ID to new status for assets whose status changed.
        """
        changes: Dict[str, str] = {}
        with self._asset_lock:
            for asset_id, asset in list(self.asset_manager.assets.items()):
                asset_type = asset.get("type", "")
                status = asset.get("status")
                if status == "stopped" or asset_type not in (self.SOCKET_BASED_TYPES | self.REACTOR_BASED_TYPES):
                    continue

                honeypot = self.honeypot_factory.get_honeypot(asset_id)
                if honeypot is None:
                    observed, reason = "error", "No honeypot runtime is registered for this asset"
                elif self._runtime_is_healthy(asset_type, honeypot):
                    observed, reason = "running", None
                elif status == "error":
                    # Keep the more specific failure recorded by restore or a lifecycle action.
                    continue
                else:
                    observed, reason = "unhealthy", "Honeypot listener is not running"

                if observed == status:
                    continue
                if observed != "running":
                    self.logger.warning(f"Asset {asset_id} ({asset_type}) is {observed}: {reason}")
                try:
                    self._set_asset_state(asset_id, observed, reason)
                    changes[asset_id] = observed
                except Exception as e:
                    self.logger.error(f"Failed to update status for asset {asset_id}: {e}")  # nosec B608
        return changes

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

        # Give queued plugin notifications a bounded chance to be delivered.
        self.plugin_manager.shutdown()

        # Close event bus SQLite connection
        if hasattr(self.event_bus, "close"):
            self.event_bus.close()

        self.logger.info("Orchestrator shutdown complete")
