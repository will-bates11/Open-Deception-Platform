import logging
from typing import Dict, Any, Optional
from twisted.mail import smtp
from twisted.internet import reactor, endpoints
from threading import Thread
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

class CustomSMTPMessage:
    """Custom SMTP message for the honeypot."""
    
    def __init__(self, honeypot: 'SMTPHoneypot', client_info: Dict[str, Any]):
        self.honeypot = honeypot
        self.client_info = client_info
        self.sender = None
        self.recipients = []
        self.data = []
    
    def lineReceived(self, line):
        """Handle received line."""
        self.data.append(line)
    
    def eomReceived(self):
        """Handle end of message."""
        message_info = {
            'sender': self.sender,
            'recipients': self.recipients,
            'data': b'\n'.join(self.data).decode(),
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.client_info.update(message_info)
        self.honeypot.log_event('smtp_message_received', self.client_info)
        return None

class CustomSMTPFactory(smtp.SMTPFactory):
    """Custom SMTP factory for the honeypot."""
    
    def __init__(self, honeypot: 'SMTPHoneypot'):
        super().__init__()
        self.honeypot = honeypot
    
    def buildProtocol(self, addr):
        """Build the protocol."""
        return CustomSMTP(self.honeypot)

class CustomSMTP(smtp.SMTP):
    """Custom SMTP protocol for the honeypot."""
    
    def __init__(self, honeypot: 'SMTPHoneypot'):
        super().__init__()
        self.honeypot = honeypot
        self.client_info = None
    
    def connectionMade(self):
        """Handle new connection."""
        self.client_info = {
            'ip': self.transport.getPeer().host,
            'port': self.transport.getPeer().port,
            'timestamp': self.honeypot._get_current_timestamp()
        }
        self.honeypot.handle_connection(self.client_info)
        self.sendCode(220, "SMTP server ready")
    
    def validateFrom(self, helo, origin):
        """Validate sender."""
        self.client_info['sender'] = origin
        return origin
    
    def validateTo(self, user):
        """Validate recipient."""
        if 'recipients' not in self.client_info:
            self.client_info['recipients'] = []
        self.client_info['recipients'].append(user)
        return lambda: CustomSMTPMessage(self.honeypot, self.client_info)
    
    def connectionLost(self, reason):
        """Handle connection loss."""
        self.honeypot.log_event('smtp_connection_lost', self.client_info)

class SMTPHoneypot(BaseHoneypot):
    """SMTP honeypot implementation."""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.port = config.get('port', 2525)
        self.factory = None
    
    def start(self) -> None:
        """Start the SMTP honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")
            
            # Create factory
            self.factory = CustomSMTPFactory(self)
            
            # Create endpoint
            endpoint = endpoints.TCP4ServerEndpoint(reactor, self.port)
            endpoint.listen(self.factory)
            
            # Start reactor in a separate thread
            self.reactor_thread = Thread(target=reactor.run, args=(False,))
            self.reactor_thread.daemon = True
            self.reactor_thread.start()
            
            self.status = 'running'
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"SMTP honeypot started on port {self.port}")
            
        except Exception as e:
            self.logger.error(f"Failed to start SMTP honeypot: {e}")
            raise HoneypotStartError(f"Failed to start SMTP honeypot: {e}")
    
    def stop(self) -> None:
        """Stop the SMTP honeypot."""
        try:
            if reactor.running:
                reactor.stop()
            
            self.status = 'stopped'
            self.logger.info("SMTP honeypot stopped")
            
        except Exception as e:
            self.logger.error(f"Failed to stop SMTP honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop SMTP honeypot: {e}")
    
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)
        self.log_event('smtp_connection', client_info)
    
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