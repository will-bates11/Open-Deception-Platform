import importlib.util
import os

class PluginManager:
    def __init__(self):
        self.plugins = []
        self.load_plugins()
    
    def load_plugins(self):
        plugins_dir = os.path.join(os.path.dirname(__file__), '..', 'plugins')
        for root, _, files in os.walk(plugins_dir):
            for file in files:
                if file.endswith('.py') and file != '__init__.py':
                    module_path = os.path.join(root, file)
                    module_name = os.path.splitext(os.path.basename(module_path))[0]
                    try:
                        spec = importlib.util.spec_from_file_location(module_name, module_path)
                        module = importlib.util.module_from_spec(spec)
                        spec.loader.exec_module(module)
                        if hasattr(module, 'register'):
                            plugin = module.register()
                            self.plugins.append(plugin)
                    except Exception as e:
                        print(f"Error loading plugin {module_name}: {e}")
    
    def notify_deployment(self, asset):
        for plugin in self.plugins:
            if hasattr(plugin, 'on_deploy'):
                plugin.on_deploy(asset)
    
    def notify_removal(self, asset):
        for plugin in self.plugins:
            if hasattr(plugin, 'on_remove'):
                plugin.on_remove(asset)