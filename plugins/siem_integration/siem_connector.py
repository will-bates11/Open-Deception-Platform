class SIEMConnector:
    def on_deploy(self, asset):
        # Simulate sending a deployment event to a SIEM system
        print(f"[SIEM] Asset Deployed: {asset['id']} (Type: {asset['type']})")
    
    def on_remove(self, asset):
        # Simulate sending a removal event to a SIEM system
        print(f"[SIEM] Asset Removed: {asset['id']}")

def register():
    return SIEMConnector()