import logging
from typing import Dict, Any, Optional
from twisted.web import server, resource
from twisted.internet import reactor, endpoints
from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

class HTTPHoneypotResource(resource.Resource):
    """Resource handler for the HTTP honeypot."""
    
    def __init__(self, honeypot: 'HTTPHoneypot'):
        super().__init__()
        self.honeypot = honeypot
        self.isLeaf = True
    
    def render_GET(self, request):
        """Handle GET requests."""
        client_info = {
            'ip': request.getClientIP(),
            'method': 'GET',
            'path': request.path.decode(),
            'headers': dict(request.requestHeaders.getAllRawHeaders()),
            'user_agent': request.getHeader('user-agent')
        }
        
        self.honeypot.handle_connection(client_info)
        
        # Return a fake response
        request.setHeader(b'content-type', b'text/html')
        return b"""
        <html>
            <head>
                <title>Welcome</title>
            </head>
            <body>
                <h1>Welcome to our server</h1>
                <p>This is a sample page.</p>
            </body>
        </html>
        """
    
    def render_POST(self, request):
        """Handle POST requests."""
        client_info = {
            'ip': request.getClientIP(),
            'method': 'POST',
            'path': request.path.decode(),
            'headers': dict(request.requestHeaders.getAllRawHeaders()),
            'user_agent': request.getHeader('user-agent'),
            'content': request.content.read().decode()
        }
        
        self.honeypot.handle_connection(client_info)
        
        # Return a fake response
        request.setHeader(b'content-type', b'text/html')
        return b"""
        <html>
            <head>
                <title>Success</title>
            </head>
            <body>
                <h1>Data received</h1>
                <p>Thank you for your submission.</p>
            </body>
        </html>
        """

class HTTPHoneypot(BaseHoneypot):
    """HTTP honeypot implementation."""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.port = config.get('port', 8081)
        self.site = None
        self.endpoint = None
    
    def start(self) -> None:
        """Start the HTTP honeypot."""
        try:
            if not self.validate_config():
                raise HoneypotStartError("Invalid configuration")
            
            # Create the resource
            root = HTTPHoneypotResource(self)
            
            # Create the site
            self.site = server.Site(root)
            
            # Create the endpoint
            self.endpoint = endpoints.TCP4ServerEndpoint(reactor, self.port)
            self.endpoint.listen(self.site)
            
            # Start the reactor in a separate thread
            from threading import Thread
            self.reactor_thread = Thread(target=reactor.run, args=(False,))
            self.reactor_thread.daemon = True
            self.reactor_thread.start()
            
            self.status = 'running'
            self.start_time = self._get_current_timestamp()
            self.logger.info(f"HTTP honeypot started on port {self.port}")
            
        except Exception as e:
            self.logger.error(f"Failed to start HTTP honeypot: {e}")
            raise HoneypotStartError(f"Failed to start HTTP honeypot: {e}")
    
    def stop(self) -> None:
        """Stop the HTTP honeypot."""
        try:
            if reactor.running:
                reactor.stop()
            
            self.status = 'stopped'
            self.logger.info("HTTP honeypot stopped")
            
        except Exception as e:
            self.logger.error(f"Failed to stop HTTP honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop HTTP honeypot: {e}")
    
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.add_connection(client_info)
        self.log_event('http_request', client_info)
    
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