import logging
from typing import Dict, Any, Optional
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer
from threading import Thread
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

class CustomFTPHandler(FTPHandler):
    """Custom FTP handler for the honeypot."""
    
    def __init__(self, honeypot: 'FTPHoneypot'):
        super().__init__()
        self.honeypot = honeypot
    
    def on_connect(self):
        """Handle new connection."""
        client_info = {
            'ip': self.remote_ip,
            'port': self.remote_port,
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.handle_connection(client_info)
    
    def on_login(self, username):
        """Handle login attempt."""
        client_info = {
            'ip': self.remote_ip,
            'port': self.remote_port,
            'username': username,
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.log_event('ftp_login', client_info)
    
    def on_file_received(self, file):
        """Handle file upload."""
        client_info = {
            'ip': self.remote_ip,
            'port': self.remote_port,
            'username': self.username,
            'filename': file,
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.log_event('ftp_upload', client_info)
    
    def on_file_sent(self, file):
        """Handle file download."""
        client_info = {
            'ip': self.remote_ip,
            'port': self.remote_port,
            'username': self.username,
            'filename': file,
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.log_event('ftp_download', client_info)

class FTPHoneypot(BaseHoneypot):
    """FTP honeypot implementation."""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.port = config.get('port', 2121)
        self.server = None
        self.authorizer = None
        self.handler = None
    
    def start(self) -> None:
        """Start the FTP honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")
            
            # Create authorizer
            self.authorizer = DummyAuthorizer()
            self.authorizer.add_user("admin", "password", "/tmp", perm="elradfmw")
            self.authorizer.add_anonymous("/tmp")
            
            # Create handler
            self.handler = CustomFTPHandler(self)
            self.handler.authorizer = self.authorizer
            self.handler.banner = "Welcome to our FTP server"
            
            # Create server
            self.server = FTPServer(("0.0.0.0", self.port), self.handler)
            
            # Start server in a separate thread
            self.server_thread = Thread(target=self.server.serve_forever)
            self.server_thread.daemon = True
            self.server_thread.start()
            
            self.status = 'running'
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"FTP honeypot started on port {self.port}")
            
        except Exception as e:
            self.logger.error(f"Failed to start FTP honeypot: {e}")
            raise HoneypotStartError(f"Failed to start FTP honeypot: {e}")
    
    def stop(self) -> None:
        """Stop the FTP honeypot."""
        try:
            if self.server:
                self.server.close_all()
            
            self.status = 'stopped'
            self.logger.info("FTP honeypot stopped")
            
        except Exception as e:
            self.logger.error(f"Failed to stop FTP honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop FTP honeypot: {e}")
    
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)
        self.log_event('ftp_connection', client_info)
    
    def _get_current_timestamp(self):
        """Get current timestamp."""
        from datetime import datetime
        return datetime.utcnow()
    
    def validate_config(self) -> bool:
        """Validate the honeypot configuration."""
        if not super().validate_config():
            return False
        
        if not isinstance(self.port, int) or not (0 < self.port < 65536):
            self.logger.error("Invalid port number")
            return False
        
        return True 