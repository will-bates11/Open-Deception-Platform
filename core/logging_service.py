import json
import logging
import os
import traceback
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Any, Dict, Optional


class JSONFormatter(logging.Formatter):
    """Custom JSON formatter that outputs log records as JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            "timestamp": datetime.fromtimestamp(
                record.created, tz=timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        return json.dumps(log_entry)


def setup_logging(json_format: bool = False) -> None:
    """Configure Python's root logging.

    Args:
        json_format: If True, use structured JSON output. If False, use
            the standard human-readable format (default for development).
    """
    root_logger = logging.getLogger()

    # Remove existing handlers to avoid duplicates
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)

    handler = logging.StreamHandler()

    if json_format:
        handler.setFormatter(JSONFormatter())
    else:
        handler.setFormatter(
            logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
        )

    root_logger.addHandler(handler)
    root_logger.setLevel(logging.INFO)


class LoggingService:
    def __init__(self, log_dir: str = "logs", max_size_mb: int = 100, backup_count: int = 5):
        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)

        # Setup loggers
        self.setup_system_logger(max_size_mb, backup_count)
        self.setup_security_logger(max_size_mb, backup_count)
        self.setup_access_logger(max_size_mb, backup_count)

    def setup_system_logger(self, max_size_mb: int, backup_count: int):
        """Setup system logger for general application logs."""
        system_logger = logging.getLogger("system")
        system_logger.setLevel(logging.INFO)

        handler = RotatingFileHandler(
            os.path.join(self.log_dir, "system.log"), maxBytes=max_size_mb * 1024 * 1024, backupCount=backup_count
        )
        formatter = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
        handler.setFormatter(formatter)
        system_logger.addHandler(handler)

    def setup_security_logger(self, max_size_mb: int, backup_count: int):
        """Setup security logger for security-related events."""
        security_logger = logging.getLogger("security")
        security_logger.setLevel(logging.INFO)

        handler = RotatingFileHandler(
            os.path.join(self.log_dir, "security.log"), maxBytes=max_size_mb * 1024 * 1024, backupCount=backup_count
        )
        formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
        handler.setFormatter(formatter)
        security_logger.addHandler(handler)

    def setup_access_logger(self, max_size_mb: int, backup_count: int):
        """Setup access logger for API and asset access logs."""
        access_logger = logging.getLogger("access")
        access_logger.setLevel(logging.INFO)

        handler = RotatingFileHandler(
            os.path.join(self.log_dir, "access.log"), maxBytes=max_size_mb * 1024 * 1024, backupCount=backup_count
        )
        formatter = logging.Formatter("%(asctime)s - %(message)s")
        handler.setFormatter(formatter)
        access_logger.addHandler(handler)

    def log_system_event(self, event_type: str, message: str, extra: Optional[Dict[str, Any]] = None):
        """Log system events."""
        logger = logging.getLogger("system")
        log_data = {"event_type": event_type, "message": message, "timestamp": datetime.now(timezone.utc).isoformat()}
        if extra:
            log_data.update(extra)
        logger.info(json.dumps(log_data))

    def log_security_event(self, severity: str, event_type: str, message: str, extra: Optional[Dict[str, Any]] = None):
        """Log security events."""
        logger = logging.getLogger("security")
        log_data = {
            "severity": severity,
            "event_type": event_type,
            "message": message,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if extra:
            log_data.update(extra)
        logger.info(json.dumps(log_data))

    def log_access(self, request_id: str, method: str, path: str, status_code: int, user_id: Optional[str] = None):
        """Log API access."""
        logger = logging.getLogger("access")
        log_data = {
            "request_id": request_id,
            "method": method,
            "path": path,
            "status_code": status_code,
            "user_id": user_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        logger.info(json.dumps(log_data))

    def log_exception(self, exc: Exception, context: Optional[Dict[str, Any]] = None):
        """Log exceptions with stack trace and context."""
        logger = logging.getLogger("system")
        log_data = {
            "event_type": "exception",
            "error_type": exc.__class__.__name__,
            "error_message": str(exc),
            "stack_trace": traceback.format_exc(),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if context:
            log_data["context"] = context
        logger.error(json.dumps(log_data))
