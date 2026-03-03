import importlib.util
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional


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


class PluginManager:
    def __init__(self, plugin_dir: Optional[str] = None):
        self.logger = logging.getLogger(__name__)
        self.plugin_dir = Path(plugin_dir) if plugin_dir else Path("plugins")
        self.plugins: Dict[str, Plugin] = {}
        self._load_plugins()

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
        for plugin in self.plugins.values():
            if plugin.enabled:
                try:
                    plugin.on_deploy(asset)
                except Exception as e:
                    self.logger.error(f"Error in plugin {plugin.name} on_deploy: {e}")

    def notify_removal(self, asset: Dict[str, Any]) -> None:
        """Notify all plugins of asset removal."""
        for plugin in self.plugins.values():
            if plugin.enabled:
                try:
                    plugin.on_remove(asset)
                except Exception as e:
                    self.logger.error(f"Error in plugin {plugin.name} on_remove: {e}")

    def notify_config_update(self, asset: Dict[str, Any]) -> None:
        """Notify all plugins of asset configuration update."""
        for plugin in self.plugins.values():
            if plugin.enabled:
                try:
                    plugin.on_config_update(asset)
                except Exception as e:
                    self.logger.error(f"Error in plugin {plugin.name} on_config_update: {e}")

    def notify_event(self, event: Dict[str, Any]) -> None:
        """Notify all plugins of a honeypot event."""
        for plugin in self.plugins.values():
            if plugin.enabled:
                try:
                    plugin.on_event(event)
                except Exception as e:
                    self.logger.error(f"Error in plugin {plugin.name} on_event: {e}")

    def get_plugin(self, name: str) -> Optional[Plugin]:
        """Get a plugin by name."""
        return self.plugins.get(name)

    def get_plugins(self) -> List[Plugin]:
        """Get all loaded plugins."""
        return list(self.plugins.values())

    def enable_plugin(self, name: str) -> None:
        """Enable a plugin."""
        plugin = self.get_plugin(name)
        if plugin:
            plugin.enabled = True
            self.logger.info(f"Enabled plugin {name}")
        else:
            self.logger.warning(f"Plugin {name} not found")

    def disable_plugin(self, name: str) -> None:
        """Disable a plugin."""
        plugin = self.get_plugin(name)
        if plugin:
            plugin.enabled = False
            self.logger.info(f"Disabled plugin {name}")
        else:
            self.logger.warning(f"Plugin {name} not found")

    def reload_plugins(self) -> None:
        """Reload all plugins."""
        self.logger.info("Reloading plugins")
        self.plugins.clear()
        self._load_plugins()

    def get_plugin_status(self, name: str) -> Dict[str, Any]:
        """Get the status of a plugin."""
        plugin = self.get_plugin(name)
        if not plugin:
            return {"name": name, "status": "not_found"}

        return {"name": plugin.name, "version": plugin.version, "enabled": plugin.enabled, "status": "loaded"}
