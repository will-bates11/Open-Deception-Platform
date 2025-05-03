import logging
from typing import Dict, Any, Optional
from twisted.names import dns, server, client
from twisted.internet import reactor, endpoints
from threading import Thread
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

class CustomDNSResolver(client.Resolver):
    """Custom DNS resolver for the honeypot."""
    
    def __init__(self, honeypot: 'DNSHoneypot'):
        super().__init__(servers=[('127.0.0.1', 53)])
        self.honeypot = honeypot
    
    def query(self, query, timeout=None):
        """Handle DNS query."""
        client_info = {
            'ip': self.transport.getPeer().host,
            'port': self.transport.getPeer().port,
            'query': str(query),
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.handle_connection(client_info)
        
        # Return a fake response
        answer = dns.RRHeader(
            name=query.name.name,
            type=dns.A,
            cls=dns.IN,
            ttl=60,
            payload=dns.Record_A(address='127.0.0.1')
        )
        return [answer], [], []

class CustomDNSServerFactory(server.DNSServerFactory):
    """Custom DNS server factory for the honeypot."""
    
    def __init__(self, honeypot: 'DNSHoneypot'):
        super().__init__()
        self.honeypot = honeypot
        self.resolver = CustomDNSResolver(honeypot)

class DNSHoneypot(BaseHoneypot):
    """DNS honeypot implementation."""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.port = config.get('port', 5353)
        self.factory = None
    
    def start(self) -> None:
        """Start the DNS honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")
            
            # Create factory
            self.factory = CustomDNSServerFactory(self)
            
            # Create endpoint
            endpoint = endpoints.UDP4ServerEndpoint(reactor, self.port)
            endpoint.listen(self.factory)
            
            # Start reactor in a separate thread
            self.reactor_thread = Thread(target=reactor.run, args=(False,))
            self.reactor_thread.daemon = True
            self.reactor_thread.start()
            
            self.status = 'running'
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"DNS honeypot started on port {self.port}")
            
        except Exception as e:
            self.logger.error(f"Failed to start DNS honeypot: {e}")
            raise HoneypotStartError(f"Failed to start DNS honeypot: {e}")
    
    def stop(self) -> None:
        """Stop the DNS honeypot."""
        try:
            if reactor.running:
                reactor.stop()
            
            self.status = 'stopped'
            self.logger.info("DNS honeypot stopped")
            
        except Exception as e:
            self.logger.error(f"Failed to stop DNS honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop DNS honeypot: {e}")
    
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)
        self.log_event('dns_query', client_info)
    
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