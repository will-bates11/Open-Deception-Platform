import uuid
from core.asset_manager import AssetManager
from core.plugin_manager import PluginManager

class Orchestrator:
    def __init__(self):
        self.asset_manager = AssetManager()
        self.plugin_manager = PluginManager()
    
    def deploy_asset(self, asset_type):
        # Simulate deployment (in a production system, use Docker SDK or Kubernetes API)
        asset_id = str(uuid.uuid4())
        asset = {
            'id': asset_id,
            'type': asset_type,
            'status': 'running'
        }
        self.asset_manager.add_asset(asset)
        self.plugin_manager.notify_deployment(asset)
        return asset
    
    def remove_asset(self, asset_id):
        asset = self.asset_manager.remove_asset(asset_id)
        if asset:
            self.plugin_manager.notify_removal(asset)
            return {'status': 'removed', 'id': asset_id}
        else:
            return {'status': 'not_found', 'id': asset_id}
    
    def list_assets(self):
        return self.asset_manager.get_assets()