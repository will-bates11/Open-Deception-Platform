import logging
from typing import Dict, Any, List, Optional
import json
from pathlib import Path

class AssetManagerError(Exception):
    """Base exception for Asset Manager errors."""
    pass

class AssetNotFoundError(AssetManagerError):
    """Raised when an asset cannot be found."""
    pass

class AssetManager:
    def __init__(self, storage_path: Optional[str] = None):
        self.logger = logging.getLogger(__name__)
        self.storage_path = Path(storage_path) if storage_path else Path('assets.json')
        self.assets: Dict[str, Dict[str, Any]] = {}
        self._load_assets()
    
    def _load_assets(self) -> None:
        """Load assets from storage file."""
        try:
            if self.storage_path.exists():
                with open(self.storage_path, 'r') as f:
                    self.assets = json.load(f)
            self.logger.info(f"Loaded {len(self.assets)} assets from storage")
        except Exception as e:
            self.logger.error(f"Error loading assets: {e}")
            self.assets = {}
    
    def _save_assets(self) -> None:
        """Save assets to storage file."""
        try:
            with open(self.storage_path, 'w') as f:
                json.dump(self.assets, f, indent=2)
        except Exception as e:
            self.logger.error(f"Error saving assets: {e}")
            raise AssetManagerError(f"Failed to save assets: {e}")
    
    def add_asset(self, asset: Dict[str, Any]) -> Dict[str, Any]:
        """
        Add a new asset to the manager.
        
        Args:
            asset: Asset configuration
            
        Returns:
            The added asset
            
        Raises:
            AssetManagerError: If asset addition fails
        """
        try:
            asset_id = asset['id']
            if asset_id in self.assets:
                raise AssetManagerError(f"Asset with ID {asset_id} already exists")
            
            self.assets[asset_id] = asset
            self._save_assets()
            self.logger.info(f"Added asset {asset_id}")
            return asset
        except Exception as e:
            self.logger.error(f"Error adding asset: {e}")
            raise AssetManagerError(f"Failed to add asset: {e}")
    
    def remove_asset(self, asset_id: str) -> Optional[Dict[str, Any]]:
        """
        Remove an asset from the manager.
        
        Args:
            asset_id: ID of the asset to remove
            
        Returns:
            The removed asset or None if not found
        """
        try:
            asset = self.assets.pop(asset_id, None)
            if asset:
                self._save_assets()
                self.logger.info(f"Removed asset {asset_id}")
            return asset
        except Exception as e:
            self.logger.error(f"Error removing asset: {e}")
            raise AssetManagerError(f"Failed to remove asset: {e}")
    
    def get_asset(self, asset_id: str) -> Optional[Dict[str, Any]]:
        """
        Get an asset by ID.
        
        Args:
            asset_id: ID of the asset to get
            
        Returns:
            The asset or None if not found
        """
        return self.assets.get(asset_id)
    
    def get_assets(self) -> List[Dict[str, Any]]:
        """
        Get all assets.
        
        Returns:
            List of all assets
        """
        return list(self.assets.values())
    
    def update_asset(self, asset_id: str, asset: Dict[str, Any]) -> Dict[str, Any]:
        """
        Update an existing asset.
        
        Args:
            asset_id: ID of the asset to update
            asset: New asset configuration
            
        Returns:
            The updated asset
            
        Raises:
            AssetNotFoundError: If asset doesn't exist
            AssetManagerError: If update fails
        """
        try:
            if asset_id not in self.assets:
                raise AssetNotFoundError(f"Asset {asset_id} not found")
            
            self.assets[asset_id] = asset
            self._save_assets()
            self.logger.info(f"Updated asset {asset_id}")
            return asset
        except AssetNotFoundError:
            raise
        except Exception as e:
            self.logger.error(f"Error updating asset: {e}")
            raise AssetManagerError(f"Failed to update asset: {e}")
    
    def can_deploy_new_asset(self) -> bool:
        """
        Check if a new asset can be deployed.
        
        Returns:
            True if a new asset can be deployed, False otherwise
        """
        # TODO: Implement actual resource checking
        return len(self.assets) < 100  # Example limit
    
    def get_asset_status(self, asset_id: str) -> Dict[str, Any]:
        """
        Get the status of an asset.
        
        Args:
            asset_id: ID of the asset
            
        Returns:
            Dict containing asset status
            
        Raises:
            AssetNotFoundError: If asset doesn't exist
        """
        asset = self.get_asset(asset_id)
        if not asset:
            raise AssetNotFoundError(f"Asset {asset_id} not found")
        
        return {
            'id': asset_id,
            'status': asset.get('status', 'unknown'),
            'type': asset.get('type', 'unknown'),
            'last_updated': asset.get('last_updated', None)
        }
    
    def update_asset_status(self, asset_id: str, status: str) -> Dict[str, Any]:
        """
        Update the status of an asset.
        
        Args:
            asset_id: ID of the asset
            status: New status
            
        Returns:
            Updated asset status
            
        Raises:
            AssetNotFoundError: If asset doesn't exist
            AssetManagerError: If update fails
        """
        try:
            asset = self.get_asset(asset_id)
            if not asset:
                raise AssetNotFoundError(f"Asset {asset_id} not found")
            
            asset['status'] = status
            asset['last_updated'] = self._get_current_timestamp()
            self.update_asset(asset_id, asset)
            
            return self.get_asset_status(asset_id)
        except AssetNotFoundError:
            raise
        except Exception as e:
            self.logger.error(f"Error updating asset status: {e}")
            raise AssetManagerError(f"Failed to update asset status: {e}")
    
    def _get_current_timestamp(self) -> str:
        """Get current timestamp in ISO format."""
        from datetime import datetime
        return datetime.utcnow().isoformat()