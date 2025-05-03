import logging
from typing import Dict, Any, Optional
from twisted.conch.ssh import factory, keys, session
from twisted.conch.ssh.transport import SSHServerTransport
from twisted.conch.ssh.userauth import SSHUserAuthServer
from twisted.conch.ssh.connection import SSHConnection
from twisted.internet import reactor, endpoints
from threading import Thread
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

class CustomSSHServerTransport(SSHServerTransport):
    """Custom SSH server transport for the honeypot."""
    
    def __init__(self, honeypot: 'SSHHoneypot'):
        super().__init__()
        self.honeypot = honeypot
    
    def connectionMade(self):
        """Handle new connection."""
        client_info = {
            'ip': self.transport.getPeer().host,
            'port': self.transport.getPeer().port,
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.handle_connection(client_info)
        super().connectionMade()

class CustomSSHUserAuthServer(SSHUserAuthServer):
    """Custom SSH user authentication server for the honeypot."""
    
    def __init__(self, honeypot: 'SSHHoneypot'):
        super().__init__()
        self.honeypot = honeypot
    
    def auth_password(self, packet):
        """Handle password authentication attempt."""
        username = packet.get_string()
        password = packet.get_string()
        
        client_info = {
            'ip': self.transport.getPeer().host,
            'port': self.transport.getPeer().port,
            'username': username,
            'password': password,
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.log_event('ssh_login_attempt', client_info)
        
        # Always fail authentication
        return False

class CustomSSHConnection(SSHConnection):
    """Custom SSH connection for the honeypot."""
    
    def __init__(self, honeypot: 'SSHHoneypot'):
        super().__init__()
        self.honeypot = honeypot
    
    def serviceStarted(self):
        """Handle service start."""
        client_info = {
            'ip': self.transport.getPeer().host,
            'port': self.transport.getPeer().port,
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.log_event('ssh_service_started', client_info)

class CustomSSHFactory(factory.SSHFactory):
    """Custom SSH factory for the honeypot."""
    
    def __init__(self, honeypot: 'SSHHoneypot'):
        super().__init__()
        self.honeypot = honeypot
        self.private_key = keys.Key.fromString(honeypot.private_key)
        self.public_key = keys.Key.fromString(honeypot.public_key)
    
    def buildProtocol(self, addr):
        """Build the protocol."""
        t = CustomSSHServerTransport(self.honeypot)
        t.factory = self
        return t

class SSHHoneypot(BaseHoneypot):
    """SSH honeypot implementation."""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.port = config.get('port', 2222)
        self.private_key = config.get('private_key', self._generate_key_pair()[0])
        self.public_key = config.get('public_key', self._generate_key_pair()[1])
        self.factory = None
    
    def start(self) -> None:
        """Start the SSH honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")
            
            # Create factory
            self.factory = CustomSSHFactory(self)
            
            # Create endpoint
            endpoint = endpoints.TCP4ServerEndpoint(reactor, self.port)
            endpoint.listen(self.factory)
            
            # Start reactor in a separate thread
            self.reactor_thread = Thread(target=reactor.run, args=(False,))
            self.reactor_thread.daemon = True
            self.reactor_thread.start()
            
            self.status = 'running'
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"SSH honeypot started on port {self.port}")
            
        except Exception as e:
            self.logger.error(f"Failed to start SSH honeypot: {e}")
            raise HoneypotStartError(f"Failed to start SSH honeypot: {e}")
    
    def stop(self) -> None:
        """Stop the SSH honeypot."""
        try:
            if reactor.running:
                reactor.stop()
            
            self.status = 'stopped'
            self.logger.info("SSH honeypot stopped")
            
        except Exception as e:
            self.logger.error(f"Failed to stop SSH honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop SSH honeypot: {e}")
    
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)
        self.log_event('ssh_connection', client_info)
    
    def _get_current_timestamp(self):
        """Get current timestamp."""
        from datetime import datetime
        return datetime.utcnow()
    
    def _generate_key_pair(self):
        """Generate SSH key pair."""
        from twisted.conch.ssh import keys
        private_key = keys.Key.generate('rsa', 2048)
        public_key = private_key.public()
        return private_key.toString(), public_key.toString()
    
    def validate_config(self) -> bool:
        """Validate the honeypot configuration."""
        if not super().validate_config():
            return False
        
        if not isinstance(self.port, int) or not (0 < self.port < 65536):
            self.logger.error("Invalid port number")
            return False
        
        if not self.private_key or not self.public_key:
            self.logger.error("Missing SSH keys")
            return False
        
        return True 