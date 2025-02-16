class AssetManager:
    def __init__(self):
        self.assets = {}
    
    def add_asset(self, asset):
        self.assets[asset['id']] = asset
    
    def remove_asset(self, asset_id):
        return self.assets.pop(asset_id, None)
    
    def get_assets(self):
        return list(self.assets.values())