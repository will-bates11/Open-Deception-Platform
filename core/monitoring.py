from prometheus_client import start_http_server, Counter, Gauge, Histogram
import logging
from typing import Dict, Any
import time
import threading
from datetime import datetime

class MonitoringService:
    def __init__(self, port: int = 9090):
        self.logger = logging.getLogger(__name__)
        self.port = port
        
        # Define metrics
        self.asset_count = Gauge('honeypot_assets_total', 'Total number of honeypot assets')
        self.active_connections = Gauge('honeypot_active_connections', 'Number of active connections', ['asset_type'])
        self.attack_attempts = Counter('honeypot_attack_attempts_total', 'Total number of attack attempts', ['asset_type', 'attack_type'])
        self.response_time = Histogram('honeypot_response_time_seconds', 'Response time for honeypot interactions')
        
        # Resource usage metrics
        self.cpu_usage = Gauge('honeypot_cpu_usage_percent', 'CPU usage percentage')
        self.memory_usage = Gauge('honeypot_memory_usage_bytes', 'Memory usage in bytes')
        self.disk_usage = Gauge('honeypot_disk_usage_bytes', 'Disk usage in bytes')
        
        # Alert metrics
        self.alert_count = Counter('honeypot_alerts_total', 'Total number of alerts generated', ['severity'])
        
        self._start_server()
        self._start_resource_monitoring()
    
    def _start_server(self):
        """Start the Prometheus metrics server."""
        try:
            start_http_server(self.port)
            self.logger.info(f"Started metrics server on port {self.port}")
        except Exception as e:
            self.logger.error(f"Failed to start metrics server: {str(e)}")
    
    def _start_resource_monitoring(self):
        """Start a background thread for monitoring system resources."""
        thread = threading.Thread(target=self._monitor_resources, daemon=True)
        thread.start()
    
    def _monitor_resources(self):
        """Continuously monitor and update system resource metrics."""
        while True:
            try:
                # Update resource metrics
                self._update_resource_metrics()
                time.sleep(15)  # Update every 15 seconds
            except Exception as e:
                self.logger.error(f"Error monitoring resources: {str(e)}")
    
    def _update_resource_metrics(self):
        """Update system resource metrics."""
        try:
            import psutil
            
            # CPU usage
            self.cpu_usage.set(psutil.cpu_percent())
            
            # Memory usage
            memory = psutil.virtual_memory()
            self.memory_usage.set(memory.used)
            
            # Disk usage
            disk = psutil.disk_usage('/')
            self.disk_usage.set(disk.used)
        except Exception as e:
            self.logger.error(f"Failed to update resource metrics: {str(e)}")
    
    def record_attack_attempt(self, asset_type: str, attack_type: str):
        """Record an attack attempt."""
        self.attack_attempts.labels(asset_type=asset_type, attack_type=attack_type).inc()
    
    def update_active_connections(self, asset_type: str, count: int):
        """Update the number of active connections for an asset type."""
        self.active_connections.labels(asset_type=asset_type).set(count)
    
    def record_response_time(self, duration: float):
        """Record response time for a honeypot interaction."""
        self.response_time.observe(duration)
    
    def record_alert(self, severity: str):
        """Record an alert."""
        self.alert_count.labels(severity=severity).inc()
    
    def update_asset_count(self, count: int):
        """Update the total number of assets."""
        self.asset_count.set(count)
