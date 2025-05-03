import logging
from typing import Dict, Any, Optional
from twisted.conch.telnet import TelnetTransport, TelnetProtocol
from twisted.internet import reactor, endpoints
from threading import Thread
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

class CustomTelnetProtocol(TelnetProtocol):
    """Custom Telnet protocol for the honeypot."""
    
    def __init__(self, honeypot: 'TelnetHoneypot'):
        super().__init__()
        self.honeypot = honeypot
        self.username = None
        self.password = None
        self.prompt = b"login: "
    
    def connectionMade(self):
        """Handle new connection."""
        client_info = {
            'ip': self.transport.getPeer().host,
            'port': self.transport.getPeer().port,
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.handle_connection(client_info)
        self.transport.write(self.prompt)
    
    def dataReceived(self, data):
        """Handle received data."""
        if not self.username:
            self.username = data.strip()
            self.prompt = b"password: "
            self.transport.write(self.prompt)
        elif not self.password:
            self.password = data.strip()
            client_info = {
                'ip': self.transport.getPeer().host,
                'port': self.transport.getPeer().port,
                'username': self.username.decode(),
                'password': self.password.decode(),
                'timestamp': self.honeypot._get_current_timestamp()
            }
            self.honeypot.log_event('telnet_login_attempt', client_info)
            
            # Always fail authentication
            self.transport.write(b"\nLogin incorrect\n")
            self.transport.loseConnection()
    
    def connectionLost(self, reason):
        """Handle connection loss."""
        client_info = {
            'ip': self.transport.getPeer().host,
            'port': self.transport.getPeer().port,
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.log_event('telnet_connection_lost', client_info)

class CustomTelnetFactory:
    """Custom Telnet factory for the honeypot."""
    
    def __init__(self, honeypot: 'TelnetHoneypot'):
        self.honeypot = honeypot
    
    def buildProtocol(self, addr):
        """Build the protocol."""
        return TelnetTransport(CustomTelnetProtocol(self.honeypot))

class TelnetHoneypot(BaseHoneypot):
    """Telnet honeypot implementation."""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.port = config.get('port', 2323)
        self.factory = None
    
    def start(self) -> None:
        """Start the Telnet honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")
            
            # Create factory
            self.factory = CustomTelnetFactory(self)
            
            # Create endpoint
            endpoint = endpoints.TCP4ServerEndpoint(reactor, self.port)
            endpoint.listen(self.factory)
            
            # Start reactor in a separate thread
            self.reactor_thread = Thread(target=reactor.run, args=(False,))
            self.reactor_thread.daemon = True
            self.reactor_thread.start()
            
            self.status = 'running'
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"Telnet honeypot started on port {self.port}")
            
        except Exception as e:
            self.logger.error(f"Failed to start Telnet honeypot: {e}")
            raise HoneypotStartError(f"Failed to start Telnet honeypot: {e}")
    
    def stop(self) -> None:
        """Stop the Telnet honeypot."""
        try:
            if reactor.running:
                reactor.stop()
            
            self.status = 'stopped'
            self.logger.info("Telnet honeypot stopped")
            
        except Exception as e:
            self.logger.error(f"Failed to stop Telnet honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop Telnet honeypot: {e}")
    
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)
        self.log_event('telnet_connection', client_info)
    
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