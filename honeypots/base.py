import logging
from typing import Dict, Any, Optional, List
from abc import ABC, abstractmethod
from datetime import datetime, timezone

class HoneypotError(Exception):
    """Base exception for honeypot errors."""
    pass

class HoneypotStartError(HoneypotError):
    """Raised when a honeypot fails to start."""
    pass

class HoneypotStopError(HoneypotError):
    """Raised when a honeypot fails to stop."""
    pass

class BaseHoneypot(ABC):
    """Base class for all honeypot implementations."""
    
    def __init__(self, config: Dict[str, Any]):
        self.logger = logging.getLogger(__name__)
        self.config = config
        self.id = config.get('id', '')
        self.type = config.get('type', '')
        self.status = 'stopped'
        self.start_time: Optional[datetime] = None
        self.connections: List[Dict[str, Any]] = []
        self._setup_logging()
    
    def _setup_logging(self) -> None:
        """Setup logging for the honeypot."""
        log_level = self.config.get('log_level', 'INFO')
        self.logger.setLevel(getattr(logging, log_level.upper()))
    
    @abstractmethod
    def start(self) -> None:
        """Start the honeypot service."""
        pass
    
    @abstractmethod
    def stop(self) -> None:
        """Stop the honeypot service."""
        pass
    
    @abstractmethod
    def handle_connection(self, client_info: Dict[str, Any]) -> None:
        """Handle a new connection to the honeypot."""
        pass
    
    def get_status(self) -> Dict[str, Any]:
        """Get the current status of the honeypot."""
        return {
            'id': self.id,
            'type': self.type,
            'status': self.status,
            'start_time': self.start_time.isoformat() if self.start_time else None,
            'connections': len(self.connections),
            'config': self.config
        }
    
    def log_event(self, event_type: str, data: Dict[str, Any]) -> None:
        """Log an event from the honeypot."""
        event = {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'honeypot_id': self.id,
            'honeypot_type': self.type,
            'event_type': event_type,
            'data': data
        }
        self.logger.info(f"Event: {event}")
        # TODO: Send event to event bus/plugin system
    
    def add_connection(self, client_info: Dict[str, Any]) -> None:
        """Add a new connection to the tracking list."""
        connection = {
            'id': len(self.connections) + 1,
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'client_info': client_info,
            'status': 'active'
        }
        self.connections.append(connection)
        self.log_event('connection_started', connection)

    def remove_connection(self, connection_id: int) -> None:
        """Remove a connection from the tracking list."""
        for i, conn in enumerate(self.connections):
            if conn['id'] == connection_id:
                conn['status'] = 'closed'
                conn['end_time'] = datetime.now(timezone.utc).isoformat()
                self.log_event('connection_closed', conn)
                self.connections.pop(i)
                break
    
    def get_connections(self) -> List[Dict[str, Any]]:
        """Get all current connections."""
        return self.connections
    
    def update_config(self, new_config: Dict[str, Any]) -> None:
        """Update the honeypot configuration."""
        self.config.update(new_config)
        self.log_event('config_updated', {'new_config': new_config})
    
    def validate_config(self) -> bool:
        """Validate the honeypot configuration."""
        required_fields = ['id', 'type', 'port']
        for field in required_fields:
            if field not in self.config:
                self.logger.error(f"Missing required configuration field: {field}")
                return False
        return True
    
    def cleanup(self) -> None:
        """Cleanup resources before shutdown."""
        # Close all active connections
        for conn in self.connections:
            self.remove_connection(conn['id'])
        
        # Reset state
        self.status = 'stopped'
        self.start_time = None
        self.connections = []
    
    def __enter__(self):
        """Context manager entry."""
        self.start()
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.stop()
        self.cleanup() 