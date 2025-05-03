import logging
from typing import Dict, Any, Optional
from twisted.internet import reactor, endpoints
from threading import Thread
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

class MySQLProtocol:
    """Custom MySQL protocol for the honeypot."""
    
    def __init__(self, honeypot: 'MySQLHoneypot'):
        self.honeypot = honeypot
        self.client_info = None
        self.username = None
        self.password = None
        self.database = None
    
    def connectionMade(self):
        """Handle new connection."""
        self.client_info = {
            'ip': self.transport.getPeer().host,
            'port': self.transport.getPeer().port,
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.handle_connection(self.client_info)
        
        # Send initial handshake
        self.transport.write(b'\x0a')  # Protocol version
        self.transport.write(b'5.7.0')  # Server version
        self.transport.write(b'\x00')  # Null terminator
        self.transport.write(b'\x01\x00\x00\x00')  # Thread ID
        self.transport.write(b'12345678')  # Salt
        self.transport.write(b'\x00')  # Null terminator
        self.transport.write(b'\x00')  # Server capabilities
        self.transport.write(b'\x00')  # Server language
        self.transport.write(b'\x00')  # Server status
        self.transport.write(b'\x00')  # Extended server capabilities
        self.transport.write(b'\x00')  # Authentication plugin length
        self.transport.write(b'\x00' * 10)  # Reserved
        self.transport.write(b'12345678')  # Salt part 2
        self.transport.write(b'\x00')  # Null terminator
    
    def dataReceived(self, data):
        """Handle received data."""
        if not self.username:
            # Parse login request
            self.username = data[36:].split(b'\x00')[0].decode()
            self.password = data[36:].split(b'\x00')[1].decode()
            
            client_info = {
                'ip': self.transport.getPeer().host,
                'port': self.transport.getPeer().port,
                'username': self.username,
                'password': self.password,
                'timestamp': self.honeypot._get_current_timestamp()
            }
            self.honeypot.log_event('mysql_login_attempt', client_info)
            
            # Send error response
            self.transport.write(b'\xff')  # Error packet
            self.transport.write(b'\x15\x04')  # Error code
            self.transport.write(b'#28000')  # SQL state
            self.transport.write(b'Access denied for user')  # Error message
            self.transport.loseConnection()
    
    def connectionLost(self, reason):
        """Handle connection loss."""
        self.honeypot.log_event('mysql_connection_lost', self.client_info)

class MySQLFactory:
    """Custom MySQL factory for the honeypot."""
    
    def __init__(self, honeypot: 'MySQLHoneypot'):
        self.honeypot = honeypot
    
    def buildProtocol(self, addr):
        """Build the protocol."""
        return MySQLProtocol(self.honeypot)

class MySQLHoneypot(BaseHoneypot):
    """MySQL honeypot implementation."""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.port = config.get('port', 3306)
        self.factory = None
    
    def start(self) -> None:
        """Start the MySQL honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")
            
            # Create factory
            self.factory = MySQLFactory(self)
            
            # Create endpoint
            endpoint = endpoints.TCP4ServerEndpoint(reactor, self.port)
            endpoint.listen(self.factory)
            
            # Start reactor in a separate thread
            self.reactor_thread = Thread(target=reactor.run, args=(False,))
            self.reactor_thread.daemon = True
            self.reactor_thread.start()
            
            self.status = 'running'
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"MySQL honeypot started on port {self.port}")
            
        except Exception as e:
            self.logger.error(f"Failed to start MySQL honeypot: {e}")
            raise HoneypotStartError(f"Failed to start MySQL honeypot: {e}")
    
    def stop(self) -> None:
        """Stop the MySQL honeypot."""
        try:
            if reactor.running:
                reactor.stop()
            
            self.status = 'stopped'
            self.logger.info("MySQL honeypot stopped")
            
        except Exception as e:
            self.logger.error(f"Failed to stop MySQL honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop MySQL honeypot: {e}")
    
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)
        self.log_event('mysql_connection', client_info)
    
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