"""
Open Deception Platform Core Module

This module contains the core components of the Open Deception Platform:
- Orchestrator: Main coordination and management
- AssetManager: Asset lifecycle management
- PluginManager: Plugin system management
"""

from .orchestrator import Orchestrator
from .asset_manager import AssetManager
from .plugin_manager import PluginManager, Plugin

__all__ = ['Orchestrator', 'AssetManager', 'PluginManager', 'Plugin']
