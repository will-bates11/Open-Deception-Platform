"""
Open Deception Platform Core Module

This module contains the core components of the Open Deception Platform:
- Orchestrator: Main coordination and management
- AssetManager: Asset lifecycle management
- PluginManager: Plugin system management
"""

__all__ = ["Orchestrator", "AssetManager", "EventBus", "PluginManager", "Plugin"]


def __getattr__(name):
    """Load public exports lazily so protocol modules can import core helpers safely."""
    if name == "AssetManager":
        from .asset_manager import AssetManager

        return AssetManager
    if name == "EventBus":
        from .event_bus import EventBus

        return EventBus
    if name == "Orchestrator":
        from .orchestrator import Orchestrator

        return Orchestrator
    if name in {"Plugin", "PluginManager"}:
        from .plugin_manager import Plugin, PluginManager

        return {"Plugin": Plugin, "PluginManager": PluginManager}[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
