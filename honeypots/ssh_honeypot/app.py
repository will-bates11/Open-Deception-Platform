import socket
import threading
import logging
import base64
import hashlib
from datetime import datetime
from typing import Dict, Any, Optional
from pathlib import Path
import sys

# Add parent directories to path for imports
sys.path.append(str(Path(__file__).parent.parent.parent))

from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

class SSHHoneypot(BaseHoneypot):
    """SSH Honeypot implementation."""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.port = config.get('port', 2222)
        self.host = config.get('host', '0.0.0.0')
        self.max_connections = config.get('max_connections', 50)
        self.server_socket: Optional[socket.socket] = None
        self.server_thread: Optional[threading.Thread] = None
        self.running = False
        
        # SSH banner
        self.banner = config.get('banner', 'SSH-2.0-OpenSSH_7.4')
        
        # Fake credentials that will always fail
        self.fake_credentials = {
            'admin': 'admin',
            'root': 'root',
            'user': 'password',
            'test': 'test'
        }
    
    def start(self) -> None:
        """Start the SSH honeypot server."""
        try:
            if self.running:
                self.logger.warning("SSH honeypot is already running")
                return
            
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(self.max_connections)
            
            self.running = True
            self.status = 'running'
            self.start_time = datetime.utcnow()
            
            self.server_thread = threading.Thread(target=self._server_loop, daemon=True)
            self.server_thread.start()
            
            self.logger.info(f"SSH honeypot started on {self.host}:{self.port}")
            self.log_event('honeypot_started', {
                'host': self.host,
                'port': self.port,
                'banner': self.banner
            })
            
        except Exception as e:
            self.logger.error(f"Failed to start SSH honeypot: {e}")
            raise HoneypotStartError(f"Failed to start SSH honeypot: {e}")
    
    def stop(self) -> None:
        """Stop the SSH honeypot server."""
        try:
            if not self.running:
                self.logger.warning("SSH honeypot is not running")
                return
            
            self.running = False
            self.status = 'stopped'
            
            if self.server_socket:
                self.server_socket.close()
            
            if self.server_thread and self.server_thread.is_alive():
                self.server_thread.join(timeout=5)
            
            self.logger.info("SSH honeypot stopped")
            self.log_event('honeypot_stopped', {})
            
        except Exception as e:
            self.logger.error(f"Failed to stop SSH honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop SSH honeypot: {e}")
    
    def _server_loop(self) -> None:
        """Main server loop to handle incoming connections."""
        while self.running:
            try:
                if not self.server_socket:
                    break
                
                self.server_socket.settimeout(1.0)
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
        """Handle individual SSH client connection."""
        try:
            client_info = {
                'ip': client_address[0],
                'port': client_address[1],
                'timestamp': datetime.utcnow().isoformat()
            }
            
            self.add_connection(client_info)
            self.handle_connection(client_info)
            
            # Send SSH banner
            banner_msg = f"{self.banner}\r\n"
            client_socket.send(banner_msg.encode('utf-8'))
            
            # Simple SSH protocol simulation
            self._simulate_ssh_handshake(client_socket, client_info)
            
        except Exception as e:
            self.logger.error(f"Error handling SSH client {client_address}: {e}")
        finally:
            try:
                client_socket.close()
            except:
                pass
    
    def _simulate_ssh_handshake(self, client_socket: socket.socket, client_info: Dict[str, Any]) -> None:
        """Simulate SSH handshake and authentication."""
        try:
            # Read client banner
            client_socket.settimeout(30)
            client_banner = client_socket.recv(1024).decode('utf-8', errors='ignore').strip()
            
            if client_banner:
                self.log_event('ssh_client_banner', {
                    **client_info,
                    'client_banner': client_banner
                })
            
            # Simulate key exchange (simplified)
            # In a real implementation, this would be much more complex
            kex_init = b'\x00\x00\x00\x0c\x0a\x14' + b'\x00' * 6  # Simplified KEX_INIT
            client_socket.send(kex_init)
            
            # Try to read authentication attempts
            auth_attempts = 0
            max_attempts = 3
            
            while auth_attempts < max_attempts:
                try:
                    data = client_socket.recv(1024)
                    if not data:
                        break
                    
                    # Simple pattern matching for SSH auth
                    data_str = data.decode('utf-8', errors='ignore')
                    
                    # Look for potential username/password patterns
                    if 'password' in data_str.lower() or 'auth' in data_str.lower():
                        # Extract potential credentials (simplified)
                        username, password = self._extract_credentials(data_str)
                        
                        if username or password:
                            self.log_event('ssh_auth_attempt', {
                                **client_info,
                                'username': username,
                                'password': password,
                                'attempt': auth_attempts + 1,
                                'raw_data': data_str[:200]
                            })
                    
                    auth_attempts += 1
                    
                    # Always send auth failure
                    auth_failure = b'\x00\x00\x00\x0c\x0a\x33' + b'\x00' * 6
                    client_socket.send(auth_failure)
                    
                except socket.timeout:
                    break
                except Exception as e:
                    self.logger.debug(f"Error in auth simulation: {e}")
                    break
            
            # Send disconnect
            disconnect_msg = b'\x00\x00\x00\x0c\x0a\x01' + b'\x00' * 6
            client_socket.send(disconnect_msg)
            
        except Exception as e:
            self.logger.debug(f"Error in SSH handshake simulation: {e}")
    
    def _extract_credentials(self, data: str) -> tuple:
        """Extract potential username/password from SSH data."""
        username = ""
        password = ""
        
        # Simple heuristic extraction
        lines = data.split('\n')
        for line in lines:
            line = line.strip()
            if len(line) > 2 and len(line) < 50:  # Reasonable credential length
                if not username and line.isalnum():
                    username = line
                elif not password and line:
                    password = line
        
        return username, password
    
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.logger.info(f"SSH connection from {client_info['ip']}:{client_info['port']}")

# Standalone server for testing
if __name__ == '__main__':
    config = {
        'id': 'ssh-test',
        'type': 'ssh',
        'port': 2222,
        'host': '0.0.0.0',
        'banner': 'SSH-2.0-OpenSSH_7.4',
        'log_level': 'INFO'
    }
    
    honeypot = SSHHoneypot(config)
    
    try:
        honeypot.start()
        print(f"SSH Honeypot running on port {config['port']}. Press Ctrl+C to stop.")
        
        # Keep the main thread alive
        import time
        while True:
            time.sleep(1)
            
    except KeyboardInterrupt:
        print("\nStopping honeypot...")
        honeypot.stop()
        honeypot.cleanup()