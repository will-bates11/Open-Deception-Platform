import copy
import importlib.util
import json
import logging
import os
import queue
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

from core.monitoring import monitoring

DEFAULT_QUEUE_SIZE = 10_000
_STOP = object()


class PluginError(Exception):
    """Base exception for Plugin Manager errors."""

    pass


class PluginLoadError(PluginError):
    """Raised when a plugin fails to load."""

    pass


class PluginValidationError(PluginError):
    """Raised when a plugin fails validation."""

    pass


class Plugin:
    """Base class for all plugins."""

    def __init__(self, name: str, version: str):
        self.name = name
        self.version = version
        self.enabled = True

    def on_deploy(self, asset: Dict[str, Any]) -> None:
        """Called when an asset is deployed."""
        pass

    def on_remove(self, asset: Dict[str, Any]) -> None:
        """Called when an asset is removed."""
        pass

    def on_config_update(self, asset: Dict[str, Any]) -> None:
        """Called when an asset's configuration is updated."""
        pass

    def on_event(self, event: Dict[str, Any]) -> None:
        """Called when a honeypot event is received."""
        pass

    def describe(self) -> Dict[str, Any]:
        """Return the plugin's own status for display to operators.

        The result must never contain a credential. A plugin with nothing to
        report returns an empty dict.
        """
        return {}

    def test_connection(self) -> Dict[str, Any]:
        """Check the external system the plugin delivers to, if it has one.

        Returns a dict with ``target``, ``ok``, and ``detail``. Plugins without
        an external system keep this default.
        """
        raise NotImplementedError

    @property
    def supports_connection_test(self) -> bool:
        return type(self).test_connection is not Plugin.test_connection


class PluginNotFoundError(PluginError):
    """Raised when an operation names a plugin that is not loaded."""

    def __init__(self, name: str):
        super().__init__(f"Plugin {name} not found")
        self.name = name


class PluginManager:
    def __init__(self, plugin_dir: str | None = None, state_path: Path | None = None):
        self.logger = logging.getLogger(__name__)
        # An explicit argument wins, then PLUGIN_DIR, then the bundled plugins
        # next to this package. The default is absolute so it does not depend
        # on the working directory of the process.
        configured_dir = plugin_dir or os.getenv("PLUGIN_DIR")
        self.plugin_dir = Path(configured_dir) if configured_dir else Path(__file__).resolve().parent.parent / "plugins"
        # Names of plugins an administrator disabled. Persisted so that, for
        # example, a disabled SIEM forwarder stays disabled across restarts.
        self._state_path = state_path
        self.plugins: Dict[str, Plugin] = {}
        # Plugin hooks may block on network I/O (for example a SIEM webhook).
        # They run on a dedicated worker fed by a bounded queue, so the threads
        # that capture honeypot traffic or serve the API never wait on them.
        self._queue: queue.Queue = queue.Queue(maxsize=self._queue_size())
        self._worker: threading.Thread | None = None
        self._worker_lock = threading.Lock()
        self.delivered = 0
        self.failed = 0
        self.dropped = 0
        self._load_plugins()
        self._apply_saved_state()
        for warning in self.configuration_warnings():
            self.logger.warning(warning)

    def configuration_warnings(self) -> List[str]:
        """Return configuration that cannot take effect with the loaded plugins."""
        warnings = []
        if os.getenv("SIEM_WEBHOOK_URL") and "siem_connector" not in self.plugins:
            warnings.append(
                f"SIEM_WEBHOOK_URL is set but the SIEM plugin is not loaded from {self.plugin_dir}; "
                "events are not being forwarded"
            )
        if os.getenv("SIEM_SYSLOG_HOST") and "syslog_forwarder" not in self.plugins:
            warnings.append(
                f"SIEM_SYSLOG_HOST is set but the syslog plugin is not loaded from {self.plugin_dir}; "
                "events are not being forwarded"
            )
        for plugin in self.plugins.values():
            # A plugin that loaded but cannot use its settings says so itself.
            error = getattr(plugin, "configuration_error", None)
            if error:
                warnings.append(str(error))
        return warnings

    def _apply_saved_state(self) -> None:
        if self._state_path is None:
            return
        try:
            disabled = json.loads(self._state_path.read_text(encoding="utf-8")).get("disabled", [])
        except FileNotFoundError:
            return
        except (OSError, ValueError, AttributeError) as error:
            self.logger.warning(f"Ignoring unreadable plugin state {self._state_path}: {error}")
            return
        for name in disabled:
            plugin = self.plugins.get(str(name))
            if plugin:
                plugin.enabled = False

    def _save_state(self) -> None:
        if self._state_path is None:
            return
        disabled = sorted(name for name, plugin in self.plugins.items() if not plugin.enabled)
        try:
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._state_path.with_suffix(".tmp")
            temporary.write_text(json.dumps({"disabled": disabled}), encoding="utf-8")
            temporary.replace(self._state_path)
        except OSError as error:
            self.logger.error(f"Failed to persist plugin state to {self._state_path}: {error}")

    @staticmethod
    def _queue_size() -> int:
        try:
            size = int(os.getenv("PLUGIN_QUEUE_SIZE", str(DEFAULT_QUEUE_SIZE)))
        except ValueError:
            size = DEFAULT_QUEUE_SIZE
        return max(1, size)

    @property
    def queue_depth(self) -> int:
        """Number of notifications waiting for the delivery worker."""
        return self._queue.qsize()

    def _ensure_worker(self) -> None:
        with self._worker_lock:
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(target=self._deliver, name="plugin-delivery", daemon=True)
                self._worker.start()

    def _dispatch(self, hook: str, payload: Dict[str, Any]) -> None:
        """Queue a notification for delivery without blocking the caller."""
        if not any(plugin.enabled for plugin in self.plugins.values()):
            return
        try:
            self._queue.put_nowait((hook, payload))
        except queue.Full:
            self.dropped += 1
            monitoring.record_plugin_dispatch("dropped")
            # Log the first drop and then every thousandth to avoid flooding.
            if self.dropped == 1 or self.dropped % 1000 == 0:
                self.logger.error("Plugin delivery queue is full; %s notifications dropped so far", self.dropped)
            return
        self._ensure_worker()

    def _deliver(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is _STOP:
                    return
                hook, payload = item
                for plugin in list(self.plugins.values()):
                    if not plugin.enabled:
                        continue
                    try:
                        getattr(plugin, hook)(payload)
                        self.delivered += 1
                        monitoring.record_plugin_dispatch("delivered")
                    except Exception as e:
                        self.failed += 1
                        monitoring.record_plugin_dispatch("failed")
                        self.logger.error(f"Error in plugin {plugin.name} {hook}: {e}")
            finally:
                self._queue.task_done()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until queued notifications have been delivered.

        Returns:
            True when the queue drained within ``timeout`` seconds.
        """
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.005)
        return True

    def shutdown(self, timeout: float = 5.0) -> None:
        """Deliver what is queued, within ``timeout``, and stop the worker."""
        with self._worker_lock:
            worker = self._worker
            self._worker = None
        if worker is None or not worker.is_alive():
            return
        self.flush(timeout)
        try:
            self._queue.put_nowait(_STOP)
        except queue.Full:
            self.logger.warning("Plugin delivery queue still full at shutdown; pending notifications are discarded")
            return
        worker.join(timeout=timeout)

    def _load_plugins(self) -> None:
        """Load all plugins from the plugin directory."""
        try:
            if not self.plugin_dir.exists():
                self.logger.warning(f"Plugin directory {self.plugin_dir} does not exist")
                return

            for root, _, files in os.walk(self.plugin_dir):
                for file in files:
                    if file.endswith(".py") and file != "__init__.py":
                        module_path = Path(root) / file
                        try:
                            self._load_plugin(module_path)
                        except Exception as e:
                            self.logger.warning(f"Failed to load plugin {module_path}: {e}")
                            # Continue loading other plugins instead of failing completely
                            continue

            self.logger.info(f"Loaded {len(self.plugins)} plugins")
        except Exception as e:
            self.logger.error(f"Error loading plugins: {e}")
            # Don't raise exception, just log the error

    def _load_plugin(self, module_path: Path) -> None:
        """Load a single plugin from a module."""
        try:
            module_name = module_path.stem
            spec = importlib.util.spec_from_file_location(module_name, module_path)
            if not spec or not spec.loader:
                raise PluginLoadError(f"Could not load plugin {module_name}")

            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            if not hasattr(module, "register"):
                raise PluginValidationError(f"Plugin {module_name} does not have a register function")

            plugin = module.register()
            if not isinstance(plugin, Plugin):
                raise PluginValidationError(f"Plugin {module_name} did not return a Plugin instance")

            self._validate_plugin(plugin)
            self.plugins[plugin.name] = plugin
            self.logger.info(f"Loaded plugin {plugin.name} v{plugin.version}")

        except Exception as e:
            self.logger.error(f"Error loading plugin {module_path}: {e}")
            raise PluginLoadError(f"Failed to load plugin {module_path}: {e}")

    def _validate_plugin(self, plugin: Plugin) -> None:
        """Validate a plugin instance."""
        if not plugin.name:
            raise PluginValidationError("Plugin must have a name")
        if not plugin.version:
            raise PluginValidationError("Plugin must have a version")

    def notify_deployment(self, asset: Dict[str, Any]) -> None:
        """Notify all plugins of asset deployment."""
        self._dispatch("on_deploy", copy.deepcopy(asset))

    def notify_removal(self, asset: Dict[str, Any]) -> None:
        """Notify all plugins of asset removal."""
        self._dispatch("on_remove", copy.deepcopy(asset))

    def notify_config_update(self, asset: Dict[str, Any]) -> None:
        """Notify all plugins of asset configuration update."""
        self._dispatch("on_config_update", copy.deepcopy(asset))

    def notify_event(self, event: Dict[str, Any]) -> None:
        """Notify all plugins of a honeypot event."""
        self._dispatch("on_event", event)

    def get_plugin(self, name: str) -> Plugin | None:
        """Get a plugin by name."""
        return self.plugins.get(name)

    def get_plugins(self) -> List[Plugin]:
        """Get all loaded plugins."""
        return list(self.plugins.values())

    def _set_enabled(self, name: str, enabled: bool) -> bool:
        plugin = self.get_plugin(name)
        if plugin is None:
            raise PluginNotFoundError(name)
        changed = plugin.enabled != enabled
        plugin.enabled = enabled
        if changed:
            self._save_state()
            self.logger.info(f"{'Enabled' if enabled else 'Disabled'} plugin {name}")
        return changed

    def enable_plugin(self, name: str) -> bool:
        """Enable a plugin. Returns whether the state changed.

        Raises:
            PluginNotFoundError: If no plugin with that name is loaded.
        """
        return self._set_enabled(name, True)

    def disable_plugin(self, name: str) -> bool:
        """Disable a plugin. Returns whether the state changed.

        Raises:
            PluginNotFoundError: If no plugin with that name is loaded.
        """
        return self._set_enabled(name, False)

    def reload_plugins(self) -> None:
        """Reload all plugins."""
        self.logger.info("Reloading plugins")
        self.plugins.clear()
        self._load_plugins()
        self._apply_saved_state()

    def get_plugin_status(self, name: str) -> Dict[str, Any]:
        """Get the status of a plugin."""
        plugin = self.get_plugin(name)
        if not plugin:
            return {"name": name, "status": "not_found"}

        return {"name": plugin.name, "version": plugin.version, "enabled": plugin.enabled, "status": "loaded"}
