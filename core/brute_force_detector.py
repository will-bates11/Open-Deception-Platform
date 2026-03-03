"""Brute force detection engine for the Open Deception Platform.

Tracks authentication attempts per source IP and detects brute force
attacks based on configurable thresholds and time windows.
"""

import logging
import threading
import time
from typing import Dict, List, Tuple

logger = logging.getLogger(__name__)


class BruteForceDetector:
    """Detect brute force authentication attempts across honeypots.

    Maintains a per-IP record of authentication attempts and flags IPs
    that exceed a configurable threshold within a sliding time window.

    Thread-safe: all mutation is guarded by a ``threading.Lock``.

    Args:
        threshold: Number of attempts within the window to trigger detection.
        window_seconds: Sliding window duration in seconds.
    """

    def __init__(self, threshold: int = 5, window_seconds: int = 60) -> None:
        self.threshold = threshold
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        # {source_ip: [(timestamp, honeypot_type, success), ...]}
        self._attempts: Dict[str, List[Tuple[float, str, bool]]] = {}

    def record_attempt(
        self, source_ip: str, honeypot_type: str, success: bool = False
    ) -> bool:
        """Record an authentication attempt for *source_ip*.

        Returns ``True`` the **first time** the IP exceeds the threshold
        within the current window (i.e. the transition from below to at-
        or-above threshold).  Subsequent calls for the same IP that is
        already over the threshold return ``False`` so that callers can
        emit a one-shot alert.

        Args:
            source_ip: The IP address of the attacker.
            honeypot_type: Which honeypot protocol recorded the attempt.
            success: Whether the authentication was successful.

        Returns:
            ``True`` if the threshold was **just** exceeded (count went
            from below threshold to >= threshold), ``False`` otherwise.
        """
        now = time.time()
        with self._lock:
            # Clean stale entries for this IP first (if it exists)
            self._cleanup_locked(source_ip, now)

            # Ensure the key exists after cleanup (cleanup may delete empty keys)
            if source_ip not in self._attempts:
                self._attempts[source_ip] = []

            # Count before adding the new attempt
            count_before = len(self._attempts[source_ip])

            # Record the new attempt
            self._attempts[source_ip].append((now, honeypot_type, success))

            count_after = len(self._attempts[source_ip])

            # Transition detection: was below threshold, now at or above
            return count_before < self.threshold <= count_after

    def is_brute_force(self, source_ip: str) -> bool:
        """Check if *source_ip* has exceeded the brute force threshold.

        Args:
            source_ip: The IP address to check.

        Returns:
            ``True`` if the IP has >= *threshold* attempts within the
            current time window.
        """
        now = time.time()
        with self._lock:
            if source_ip not in self._attempts:
                return False
            self._cleanup_locked(source_ip, now)
            # cleanup may have removed the key if all entries expired
            if source_ip not in self._attempts:
                return False
            return len(self._attempts[source_ip]) >= self.threshold

    def get_attempt_count(self, source_ip: str) -> int:
        """Return the number of recent attempts for *source_ip* within the window.

        Args:
            source_ip: The IP address to query.

        Returns:
            Number of attempts within the current time window.
        """
        now = time.time()
        with self._lock:
            if source_ip not in self._attempts:
                return 0
            self._cleanup_locked(source_ip, now)
            # cleanup may have removed the key if all entries expired
            if source_ip not in self._attempts:
                return 0
            return len(self._attempts[source_ip])

    def get_protocols_targeted(self, source_ip: str) -> list:
        """Return the unique honeypot types targeted by *source_ip*.

        Args:
            source_ip: The IP address to query.

        Returns:
            List of unique honeypot type strings.
        """
        with self._lock:
            if source_ip not in self._attempts:
                return []
            return list({entry[1] for entry in self._attempts[source_ip]})

    def _cleanup(self, source_ip: str) -> None:
        """Remove entries older than *window_seconds* for the given IP.

        Public wrapper that acquires the lock.
        """
        now = time.time()
        with self._lock:
            self._cleanup_locked(source_ip, now)

    def _cleanup_locked(self, source_ip: str, now: float) -> None:
        """Remove stale entries for *source_ip* (caller must hold lock)."""
        if source_ip not in self._attempts:
            return
        cutoff = now - self.window_seconds
        self._attempts[source_ip] = [
            entry for entry in self._attempts[source_ip] if entry[0] >= cutoff
        ]
        # Remove the key entirely if empty to save memory
        if not self._attempts[source_ip]:
            del self._attempts[source_ip]

    def cleanup_all(self) -> None:
        """Remove all stale entries across every tracked IP.

        Intended to be called periodically for maintenance.
        """
        now = time.time()
        cutoff = now - self.window_seconds
        with self._lock:
            stale_ips = []
            for ip, entries in self._attempts.items():
                self._attempts[ip] = [e for e in entries if e[0] >= cutoff]
                if not self._attempts[ip]:
                    stale_ips.append(ip)
            for ip in stale_ips:
                del self._attempts[ip]
