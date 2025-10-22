import asyncio
import logging
import socket
import threading
from datetime import datetime, timezone
from typing import Dict, Any, Optional
from pathlib import Path
import sys

# Add parent directories to path for imports
sys.path.append(str(Path(__file__).parent.parent.parent))

from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

class HTTPHoneypot(BaseHoneypot):
    """HTTP Honeypot implementation."""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.port = config.get('port', 8080)
        self.host = config.get('host', '0.0.0.0')
        self.max_connections = config.get('max_connections', 100)
        self.server_socket: Optional[socket.socket] = None
        self.server_thread: Optional[threading.Thread] = None
        self.running = False
        
        # HTTP response templates
        self.responses = {
            'default': self._get_default_response(),
            'wordpress': self._get_wordpress_response(),
            'apache': self._get_apache_response(),
            'nginx': self._get_nginx_response()
        }
        
        self.response_type = config.get('response_type', 'default')
    
    def _get_default_response(self) -> str:
        """Get default HTTP response."""
        return """HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 200
Server: Apache/2.4.41
Connection: close

<!DOCTYPE html>
<html>
<head><title>Welcome</title></head>
<body>
<h1>Welcome to our website</h1>
<p>This site is under construction.</p>
</body>
</html>"""
    
    def _get_wordpress_response(self) -> str:
        """Get WordPress-like HTTP response."""
        return """HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 300
Server: Apache/2.4.41
X-Powered-By: PHP/7.4.3
Connection: close

<!DOCTYPE html>
<html>
<head><title>WordPress Site</title></head>
<body>
<h1>Just another WordPress site</h1>
<div class="wp-content">
<p>Coming soon...</p>
</div>
</body>
</html>"""
    
    def _get_apache_response(self) -> str:
        """Get Apache default page response."""
        return """HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 250
Server: Apache/2.4.41 (Ubuntu)
Connection: close

<!DOCTYPE html>
<html>
<head><title>Apache2 Ubuntu Default Page</title></head>
<body>
<h1>Apache2 Ubuntu Default Page</h1>
<p>It works!</p>
</body>
</html>"""
    
    def _get_nginx_response(self) -> str:
        """Get Nginx default page response."""
        return """HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 220
Server: nginx/1.18.0
Connection: close

<!DOCTYPE html>
<html>
<head><title>Welcome to nginx!</title></head>
<body>
<h1>Welcome to nginx!</h1>
<p>Thank you for using nginx.</p>
</body>
</html>"""
    
    def start(self) -> None:
        """Start the HTTP honeypot server."""
        try:
            if self.running:
                self.logger.warning("HTTP honeypot is already running")
                return
            
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(self.max_connections)

            self.running = True
            self.status = 'running'
            self.start_time = datetime.now(timezone.utc)
            
            self.server_thread = threading.Thread(target=self._server_loop, daemon=True)
            self.server_thread.start()
            
            self.logger.info(f"HTTP honeypot started on {self.host}:{self.port}")
            self.log_event('honeypot_started', {
                'host': self.host,
                'port': self.port,
                'response_type': self.response_type
            })
            
        except Exception as e:
            self.logger.error(f"Failed to start HTTP honeypot: {e}")
            raise HoneypotStartError(f"Failed to start HTTP honeypot: {e}")
    
    def stop(self) -> None:
        """Stop the HTTP honeypot server."""
        try:
            if not self.running:
                self.logger.warning("HTTP honeypot is not running")
                return
            
            self.running = False
            self.status = 'stopped'
            
            if self.server_socket:
                self.server_socket.close()
            
            if self.server_thread and self.server_thread.is_alive():
                self.server_thread.join(timeout=5)
            
            self.logger.info("HTTP honeypot stopped")
            self.log_event('honeypot_stopped', {})
            
        except Exception as e:
            self.logger.error(f"Failed to stop HTTP honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop HTTP honeypot: {e}")
    
    def _server_loop(self) -> None:
        """Main server loop to handle incoming connections."""
        while self.running:
            try:
                if not self.server_socket:
                    break
                
                self.server_socket.settimeout(1.0)  # Non-blocking with timeout
                client_socket, client_address = self.server_socket.accept()
                
                # Handle connection in a separate thread
                client_thread = threading.Thread(
                    target=self._handle_client,
                    args=(client_socket, client_address),
                    daemon=True
                )
                client_thread.start()
                
            except socket.timeout:
                continue
            except Exception as e:
                if self.running:
                    self.logger.error(f"Error in server loop: {e}")
                break
    
    def _handle_client(self, client_socket: socket.socket, client_address: tuple) -> None:
        """Handle individual client connection."""
        try:
            client_info = {
                'ip': client_address[0],
                'port': client_address[1],
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            self.add_connection(client_info)
            self.handle_connection(client_info)
            
            # Receive HTTP request
            request_data = client_socket.recv(4096).decode('utf-8', errors='ignore')
            
            if request_data:
                # Parse HTTP request
                request_lines = request_data.split('\n')
                if request_lines:
                    request_line = request_lines[0].strip()
                    parts = request_line.split(' ')
                    
                    if len(parts) >= 3:
                        method = parts[0]
                        path = parts[1]
                        version = parts[2]
                        
                        # Extract headers
                        headers = {}
                        for line in request_lines[1:]:
                            if ':' in line:
                                key, value = line.split(':', 1)
                                headers[key.strip()] = value.strip()
                        
                        # Log the attack
                        attack_data = {
                            'method': method,
                            'path': path,
                            'version': version,
                            'headers': headers,
                            'user_agent': headers.get('User-Agent', ''),
                            'host': headers.get('Host', ''),
                            'raw_request': request_data[:1000]  # Limit size
                        }
                        
                        self.log_event('http_request', {**client_info, **attack_data})
                        
                        # Send response
                        response = self.responses.get(self.response_type, self.responses['default'])
                        client_socket.send(response.encode('utf-8'))
            
        except Exception as e:
            self.logger.error(f"Error handling client {client_address}: {e}")
        finally:
            try:
                client_socket.close()
            except:
                pass
    
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.logger.info(f"HTTP connection from {client_info['ip']}:{client_info['port']}")

# Standalone server for testing
if __name__ == '__main__':
    config = {
        'id': 'http-test',
        'type': 'http',
        'port': 8080,
        'host': '0.0.0.0',
        'response_type': 'default',
        'log_level': 'INFO'
    }
    
    honeypot = HTTPHoneypot(config)
    
    try:
        honeypot.start()
        print(f"HTTP Honeypot running on port {config['port']}. Press Ctrl+C to stop.")
        
        # Keep the main thread alive
        import time
        while True:
            time.sleep(1)
            
    except KeyboardInterrupt:
        print("\nStopping honeypot...")
        honeypot.stop()
        honeypot.cleanup()