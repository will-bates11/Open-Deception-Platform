import uuid
import logging
import yaml
import os
import sys
from typing import Dict, Any, Optional, List
from pathlib import Path
from datetime import datetime
import asyncio
import aiohttp
from prometheus_client import Counter, Gauge, Histogram
from core.asset_manager import AssetManager
from core.plugin_manager import PluginManager

# Add honeypots to path
sys.path.append(str(Path(__file__).parent.parent))
from honeypots.factory import HoneypotFactory

# Metrics
DEPLOYMENT_COUNTER = Counter('honeypot_deployments_total', 'Total number of honeypot deployments')
ACTIVE_HONEYPOTS = Gauge('active_honeypots', 'Number of active honeypots')
DEPLOYMENT_TIME = Histogram('deployment_duration_seconds', 'Time spent on deployments')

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
    def __init__(self, config_path: Optional[str] = None):
        self.logger = logging.getLogger(__name__)
        self.config = self._load_config(config_path)
        self.asset_manager = AssetManager()
        self.plugin_manager = PluginManager()
        self.honeypot_factory = HoneypotFactory()
        self._setup_logging()
    
    def _load_config(self, config_path: Optional[str]) -> Dict[str, Any]:
        """Load configuration from file or use defaults."""
        default_config = {
            'host': 'localhost',
            'port': 8080,
            'max_workers': 4,
            'log_level': 'INFO',
            'api_timeout': 30,
            'plugins': {
                'enabled': True,
                'auto_reload': True
            },
            'assets': {
                'max_count': 100,
                'cleanup_threshold': 90
            }
        }

        try:
            if not config_path:
                # Look for config in multiple possible locations
                root_dir = Path(__file__).parent.parent
                possible_paths = [
                    root_dir / 'config' / 'config.yaml',
                    root_dir / 'api' / 'config' / 'config.yaml',
                    Path('/etc/open-deception/config.yaml')
                ]
                
                for path in possible_paths:
                    if path.exists():
                        config_path = str(path)
                        break
            
            if config_path and Path(config_path).exists():
                with open(config_path, 'r') as f:
                    loaded_config = yaml.safe_load(f)
                    if loaded_config:
                        default_config.update(loaded_config)
        except Exception as e:
            self.logger.warning(f"Failed to load config from file: {str(e)}")
        
        return default_config
        
        default_config = {
            'host': 'localhost',
            'port': 8080,
            'max_workers': 4,
            'log_level': 'INFO',
            'api_timeout': 30,
            'plugins': {
                'enabled': True,
                'auto_reload': True
            },
            'assets': {
                'max_count': 100,
                'cleanup_threshold': 90
            }
        }
        
        if not config_path:
            return default_config
            
        try:
            config_path = Path(config_path)
            if not config_path.exists():
                self.logger.warning(f"Config file {config_path} not found, using defaults")
                return default_config
                
            with open(config_path, 'r') as f:
                config = yaml.safe_load(f)
                return {**default_config, **config}
        except Exception as e:
            self.logger.error(f"Error loading config: {e}")
            raise ConfigurationError(f"Failed to load configuration: {e}")
    
    def _setup_logging(self):
        """Configure logging based on config."""
        log_level = getattr(logging, self.config['log_level'].upper())
        logging.basicConfig(
            level=log_level,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
    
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
            asset_config = {
                'id': asset_id,
                'type': asset_type,
                'status': 'pending',
                'config': config or {}
            }
            
            # Deploy asset
            try:
                # Create honeypot instance
                honeypot_config = {
                    **asset_config,
                    'port': config.get('port', self._get_default_port(asset_type)),
                    'host': config.get('host', '0.0.0.0')
                }
                
                honeypot = self.honeypot_factory.create_honeypot(honeypot_config)
                if not honeypot:
                    raise DeploymentError(f"Failed to create honeypot instance")
                
                # Start the honeypot
                honeypot.start()
                
                # Add to asset manager
                asset = self.asset_manager.add_asset(asset_config)
                self.plugin_manager.notify_deployment(asset)
                asset['status'] = 'running'
                asset['honeypot_id'] = asset_id
                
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
        try:
            self.logger.info(f"Removing asset {asset_id}")
            
            asset = self.asset_manager.get_asset(asset_id)
            if not asset:
                self.logger.warning(f"Asset {asset_id} not found")
                return {'status': 'not_found', 'id': asset_id}
            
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
                return {'status': 'removed', 'id': asset_id}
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
            Dict containing list of assets and their statuses
        """
        try:
            assets = self.asset_manager.get_assets()
            return {
                'count': len(assets),
                'assets': assets
            }
        except Exception as e:
            self.logger.error(f"Error listing assets: {e}")
            raise
    
    def _is_valid_asset_type(self, asset_type: str) -> bool:
        """Validate if the asset type is supported."""
        return asset_type in self.honeypot_factory._honeypot_classes
    
    def _get_default_port(self, asset_type: str) -> int:
        """Get default port for asset type."""
        default_ports = {
            'http': 8080,
            'ftp': 2121,
            'ssh': 2222,
            'telnet': 2323,
            'smtp': 2525,
            'dns': 5353,
            'mysql': 3307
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
                return {'status': 'not_found', 'id': asset_id}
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
            asset['config'].update(config)
            self.asset_manager.update_asset(asset_id, asset)
            
            # Notify plugins
            self.plugin_manager.notify_config_update(asset)
            
            return asset
        except Exception as e:
            self.logger.error(f"Error updating asset config: {e}")
            raise OrchestratorError(f"Failed to update asset configuration: {e}")