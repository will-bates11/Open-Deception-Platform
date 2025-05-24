import socket
import threading
import logging
from datetime import datetime
from typing import Dict, Any, Optional
from pathlib import Path
import sys

# Add parent directories to path for imports
sys.path.append(str(Path(__file__).parent.parent.parent))

from honeypots.base import BaseHoneypot, HoneypotStartError, HoneypotStopError

class FTPHoneypot(BaseHoneypot):
    """FTP Honeypot implementation."""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.port = config.get('port', 2121)
        self.host = config.get('host', '0.0.0.0')
        self.max_connections = config.get('max_connections', 50)
        self.server_socket: Optional[socket.socket] = None
        self.server_thread: Optional[threading.Thread] = None
        self.running = False
        
        # FTP banner
        self.banner = config.get('banner', '220 FTP Server ready.')
        
        # Fake file system
        self.fake_files = {
            '/': ['bin', 'etc', 'home', 'var', 'tmp'],
            '/home': ['user1', 'user2', 'admin'],
            '/home/user1': ['documents', 'downloads'],
            '/etc': ['passwd', 'shadow', 'hosts'],
            '/var': ['log', 'www'],
            '/var/log': ['auth.log', 'syslog'],
            '/var/www': ['html'],
            '/var/www/html': ['index.html', 'config.php']
        }
        
        self.current_dir = '/'
    
    def start(self) -> None:
        """Start the FTP honeypot server."""
        try:
            if self.running:
                self.logger.warning("FTP honeypot is already running")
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
            
            self.logger.info(f"FTP honeypot started on {self.host}:{self.port}")
            self.log_event('honeypot_started', {
                'host': self.host,
                'port': self.port,
                'banner': self.banner
            })
            
        except Exception as e:
            self.logger.error(f"Failed to start FTP honeypot: {e}")
            raise HoneypotStartError(f"Failed to start FTP honeypot: {e}")
    
    def stop(self) -> None:
        """Stop the FTP honeypot server."""
        try:
            if not self.running:
                self.logger.warning("FTP honeypot is not running")
                return
            
            self.running = False
            self.status = 'stopped'
            
            if self.server_socket:
                self.server_socket.close()
            
            if self.server_thread and self.server_thread.is_alive():
                self.server_thread.join(timeout=5)
            
            self.logger.info("FTP honeypot stopped")
            self.log_event('honeypot_stopped', {})
            
        except Exception as e:
            self.logger.error(f"Failed to stop FTP honeypot: {e}")
            raise HoneypotStopError(f"Failed to stop FTP honeypot: {e}")
    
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
        """Handle individual FTP client connection."""
        try:
            client_info = {
                'ip': client_address[0],
                'port': client_address[1],
                'timestamp': datetime.utcnow().isoformat()
            }
            
            self.add_connection(client_info)
            self.handle_connection(client_info)
            
            # Send FTP banner
            self._send_response(client_socket, self.banner)
            
            # Handle FTP commands
            self._handle_ftp_session(client_socket, client_info)
            
        except Exception as e:
            self.logger.error(f"Error handling FTP client {client_address}: {e}")
        finally:
            try:
                client_socket.close()
            except:
                pass
    
    def _handle_ftp_session(self, client_socket: socket.socket, client_info: Dict[str, Any]) -> None:
        """Handle FTP session with commands."""
        authenticated = False
        username = ""
        current_dir = "/"
        
        try:
            client_socket.settimeout(300)  # 5 minute timeout
            
            while True:
                data = client_socket.recv(1024).decode('utf-8', errors='ignore').strip()
                if not data:
                    break
                
                # Parse FTP command
                parts = data.split(' ', 1)
                command = parts[0].upper()
                args = parts[1] if len(parts) > 1 else ""
                
                self.log_event('ftp_command', {
                    **client_info,
                    'command': command,
                    'args': args,
                    'authenticated': authenticated,
                    'username': username
                })
                
                # Handle FTP commands
                if command == 'USER':
                    username = args
                    self._send_response(client_socket, "331 Password required for " + username)
                    
                elif command == 'PASS':
                    password = args
                    self.log_event('ftp_auth_attempt', {
                        **client_info,
                        'username': username,
                        'password': password
                    })
                    
                    # Always accept authentication for honeypot
                    authenticated = True
                    self._send_response(client_socket, "230 User logged in, proceed.")
                    
                elif command == 'SYST':
                    self._send_response(client_socket, "215 UNIX Type: L8")
                    
                elif command == 'PWD':
                    self._send_response(client_socket, f'257 "{current_dir}" is current directory.')
                    
                elif command == 'CWD':
                    target_dir = args
                    if target_dir in self.fake_files:
                        current_dir = target_dir
                        self._send_response(client_socket, "250 Directory successfully changed.")
                    else:
                        self._send_response(client_socket, "550 Failed to change directory.")
                    
                elif command == 'LIST' or command == 'NLST':
                    if not authenticated:
                        self._send_response(client_socket, "530 Please login with USER and PASS.")
                    else:
                        self._send_response(client_socket, "150 Here comes the directory listing.")
                        # Send fake directory listing
                        files = self.fake_files.get(current_dir, [])
                        for file in files:
                            listing = f"drwxr-xr-x 2 root root 4096 Jan 01 12:00 {file}\r\n"
                            client_socket.send(listing.encode('utf-8'))
                        self._send_response(client_socket, "226 Directory send OK.")
                    
                elif command == 'TYPE':
                    self._send_response(client_socket, "200 Switching to Binary mode.")
                    
                elif command == 'PASV':
                    # Fake passive mode response
                    self._send_response(client_socket, "227 Entering Passive Mode (127,0,0,1,20,21).")
                    
                elif command == 'RETR':
                    filename = args
                    self.log_event('ftp_file_download', {
                        **client_info,
                        'filename': filename,
                        'directory': current_dir
                    })
                    self._send_response(client_socket, "550 Failed to open file.")
                    
                elif command == 'STOR':
                    filename = args
                    self.log_event('ftp_file_upload', {
                        **client_info,
                        'filename': filename,
                        'directory': current_dir
                    })
                    self._send_response(client_socket, "550 Permission denied.")
                    
                elif command == 'QUIT':
                    self._send_response(client_socket, "221 Goodbye.")
                    break
                    
                else:
                    self._send_response(client_socket, "502 Command not implemented.")
                    
        except socket.timeout:
            self.logger.debug(f"FTP session timeout for {client_info['ip']}")
        except Exception as e:
            self.logger.debug(f"Error in FTP session: {e}")
    
    def _send_response(self, client_socket: socket.socket, response: str) -> None:
        """Send FTP response to client."""
        try:
            if not response.endswith('\r\n'):
                response += '\r\n'
            client_socket.send(response.encode('utf-8'))
        except Exception as e:
            self.logger.debug(f"Error sending FTP response: {e}")
    
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        self.logger.info(f"FTP connection from {client_info['ip']}:{client_info['port']}")

# Standalone server for testing
if __name__ == '__main__':
    config = {
        'id': 'ftp-test',
        'type': 'ftp',
        'port': 2121,
        'host': '0.0.0.0',
        'banner': '220 FTP Server ready.',
        'log_level': 'INFO'
    }
    
    honeypot = FTPHoneypot(config)
    
    try:
        honeypot.start()
        print(f"FTP Honeypot running on port {config['port']}. Press Ctrl+C to stop.")
        
        # Keep the main thread alive
        import time
        while True:
            time.sleep(1)
            
    except KeyboardInterrupt:
        print("\nStopping honeypot...")
        honeypot.stop()
        honeypot.cleanup()