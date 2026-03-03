"""Shared Twisted reactor manager.

Twisted's reactor is a global singleton that can only be started once.
This module provides thread-safe helpers so multiple honeypots can share
the same reactor without conflicting start/stop calls.
"""

import logging
import threading

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_started = False
_thread = None


def ensure_reactor_running():
    """Start the Twisted reactor in a background thread if not already running."""
    global _started, _thread
    with _lock:
        if _started:
            return
        from twisted.internet import reactor

        _thread = threading.Thread(target=reactor.run, args=(False,), daemon=True)
        _thread.start()
        _started = True
        logger.info("Twisted reactor started in background thread")


def stop_reactor():
    """Stop the Twisted reactor if it is running."""
    global _started
    with _lock:
        if not _started:
            return
        try:
            from twisted.internet import reactor

            if reactor.running:
                reactor.callFromThread(reactor.stop)
            _started = False
            logger.info("Twisted reactor stopped")
        except Exception as e:
            logger.error(f"Error stopping reactor: {e}")


def is_reactor_running() -> bool:
    """Check if the reactor is currently running."""
    with _lock:
        return _started
