from core.plugin_manager import Plugin


class SIEMConnector(Plugin):
    """Example SIEM integration plugin that logs asset lifecycle events."""

    def __init__(self):
        # Provide required metadata for validation
        super().__init__(name="siem_connector", version="1.0.0")

    def on_deploy(self, asset):
        # Simulate sending a deployment event to a SIEM system
        print(f"[SIEM] Asset Deployed: {asset['id']} (Type: {asset['type']})")

    def on_remove(self, asset):
        # Simulate sending a removal event to a SIEM system
        print(f"[SIEM] Asset Removed: {asset['id']}")


def register():
    # Plugin loader expects register() to return a Plugin instance
    return SIEMConnector()
