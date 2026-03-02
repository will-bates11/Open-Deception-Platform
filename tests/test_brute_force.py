"""Tests for BruteForceDetector and EventBus brute-force integration."""

import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent))

from core.brute_force_detector import BruteForceDetector  # noqa: E402
from core.event_bus import EventBus  # noqa: E402

# ---------------------------------------------------------------------------
# BruteForceDetector unit tests
# ---------------------------------------------------------------------------


class TestBruteForceDetectorThreshold(unittest.TestCase):
    """Test basic threshold detection logic."""

    def test_below_threshold_returns_false(self):
        """Attempts below threshold should not trigger detection."""
        detector = BruteForceDetector(threshold=5, window_seconds=60)
        for _ in range(4):
            result = detector.record_attempt("10.0.0.1", "ssh")
        self.assertFalse(result)

    def test_at_threshold_returns_true_once(self):
        """The attempt that reaches the threshold should return True."""
        detector = BruteForceDetector(threshold=3, window_seconds=60)
        results = []
        for _ in range(3):
            results.append(detector.record_attempt("10.0.0.1", "ssh"))
        # Only the 3rd attempt (threshold) should return True
        self.assertEqual(results, [False, False, True])

    def test_above_threshold_returns_false(self):
        """Attempts after threshold is already exceeded should return False."""
        detector = BruteForceDetector(threshold=3, window_seconds=60)
        for _ in range(3):
            detector.record_attempt("10.0.0.1", "ssh")
        # 4th and 5th attempts should not re-trigger
        self.assertFalse(detector.record_attempt("10.0.0.1", "ssh"))
        self.assertFalse(detector.record_attempt("10.0.0.1", "ssh"))

    def test_is_brute_force_below(self):
        """is_brute_force should be False below threshold."""
        detector = BruteForceDetector(threshold=5, window_seconds=60)
        detector.record_attempt("10.0.0.1", "ssh")
        self.assertFalse(detector.is_brute_force("10.0.0.1"))

    def test_is_brute_force_at_threshold(self):
        """is_brute_force should be True at or above threshold."""
        detector = BruteForceDetector(threshold=3, window_seconds=60)
        for _ in range(3):
            detector.record_attempt("10.0.0.1", "ssh")
        self.assertTrue(detector.is_brute_force("10.0.0.1"))

    def test_is_brute_force_unknown_ip(self):
        """is_brute_force should be False for an unknown IP."""
        detector = BruteForceDetector(threshold=3, window_seconds=60)
        self.assertFalse(detector.is_brute_force("192.168.1.1"))

    def test_get_attempt_count(self):
        """get_attempt_count should return the correct number of recent attempts."""
        detector = BruteForceDetector(threshold=10, window_seconds=60)
        for _ in range(7):
            detector.record_attempt("10.0.0.1", "ssh")
        self.assertEqual(detector.get_attempt_count("10.0.0.1"), 7)

    def test_get_attempt_count_unknown_ip(self):
        """get_attempt_count should return 0 for an unknown IP."""
        detector = BruteForceDetector(threshold=5, window_seconds=60)
        self.assertEqual(detector.get_attempt_count("1.2.3.4"), 0)

    def test_separate_ips_tracked_independently(self):
        """Each IP should be tracked independently."""
        detector = BruteForceDetector(threshold=3, window_seconds=60)
        for _ in range(3):
            detector.record_attempt("10.0.0.1", "ssh")
        detector.record_attempt("10.0.0.2", "ssh")

        self.assertTrue(detector.is_brute_force("10.0.0.1"))
        self.assertFalse(detector.is_brute_force("10.0.0.2"))
        self.assertEqual(detector.get_attempt_count("10.0.0.2"), 1)


class TestBruteForceDetectorWindow(unittest.TestCase):
    """Test time window expiry behaviour."""

    def test_old_attempts_expire(self):
        """Attempts older than window_seconds should be cleaned up."""
        detector = BruteForceDetector(threshold=3, window_seconds=1)

        for _ in range(3):
            detector.record_attempt("10.0.0.1", "ssh")
        self.assertTrue(detector.is_brute_force("10.0.0.1"))

        # Wait for window to expire
        time.sleep(1.1)

        self.assertFalse(detector.is_brute_force("10.0.0.1"))
        self.assertEqual(detector.get_attempt_count("10.0.0.1"), 0)

    def test_threshold_can_retrigger_after_window_expires(self):
        """After old attempts expire, a new burst should re-trigger."""
        detector = BruteForceDetector(threshold=2, window_seconds=1)

        # First burst
        detector.record_attempt("10.0.0.1", "ssh")
        result = detector.record_attempt("10.0.0.1", "ssh")
        self.assertTrue(result)

        # Wait for window to expire
        time.sleep(1.1)

        # Second burst should re-trigger
        detector.record_attempt("10.0.0.1", "ssh")
        result = detector.record_attempt("10.0.0.1", "ssh")
        self.assertTrue(result)


class TestBruteForceDetectorCrossProtocol(unittest.TestCase):
    """Test cross-protocol tracking."""

    def test_cross_protocol_attempts_aggregate(self):
        """Attempts across different protocols should count towards the same IP."""
        detector = BruteForceDetector(threshold=3, window_seconds=60)
        detector.record_attempt("10.0.0.1", "ssh")
        detector.record_attempt("10.0.0.1", "ftp")
        result = detector.record_attempt("10.0.0.1", "telnet")
        self.assertTrue(result)
        self.assertTrue(detector.is_brute_force("10.0.0.1"))

    def test_protocols_targeted(self):
        """get_protocols_targeted should return unique protocol types."""
        detector = BruteForceDetector(threshold=10, window_seconds=60)
        detector.record_attempt("10.0.0.1", "ssh")
        detector.record_attempt("10.0.0.1", "ftp")
        detector.record_attempt("10.0.0.1", "ssh")
        detector.record_attempt("10.0.0.1", "mysql")

        protocols = detector.get_protocols_targeted("10.0.0.1")
        self.assertEqual(sorted(protocols), ["ftp", "mysql", "ssh"])

    def test_protocols_targeted_unknown_ip(self):
        """get_protocols_targeted should return empty list for unknown IP."""
        detector = BruteForceDetector(threshold=5, window_seconds=60)
        self.assertEqual(detector.get_protocols_targeted("1.2.3.4"), [])


class TestBruteForceDetectorCleanup(unittest.TestCase):
    """Test cleanup methods."""

    def test_cleanup_removes_stale_entries(self):
        """_cleanup should remove entries older than window_seconds."""
        detector = BruteForceDetector(threshold=10, window_seconds=1)
        detector.record_attempt("10.0.0.1", "ssh")
        time.sleep(1.1)
        detector._cleanup("10.0.0.1")
        self.assertEqual(detector.get_attempt_count("10.0.0.1"), 0)

    def test_cleanup_all_removes_all_stale(self):
        """cleanup_all should remove stale entries for all IPs."""
        detector = BruteForceDetector(threshold=10, window_seconds=1)
        detector.record_attempt("10.0.0.1", "ssh")
        detector.record_attempt("10.0.0.2", "ftp")
        time.sleep(1.1)
        detector.cleanup_all()
        self.assertEqual(detector.get_attempt_count("10.0.0.1"), 0)
        self.assertEqual(detector.get_attempt_count("10.0.0.2"), 0)

    def test_cleanup_all_preserves_fresh_entries(self):
        """cleanup_all should keep entries within the window."""
        detector = BruteForceDetector(threshold=10, window_seconds=60)
        detector.record_attempt("10.0.0.1", "ssh")
        detector.record_attempt("10.0.0.2", "ftp")
        detector.cleanup_all()
        self.assertEqual(detector.get_attempt_count("10.0.0.1"), 1)
        self.assertEqual(detector.get_attempt_count("10.0.0.2"), 1)


class TestBruteForceDetectorThreadSafety(unittest.TestCase):
    """Test thread safety of the detector."""

    def test_concurrent_recording(self):
        """Concurrent record_attempt calls should not lose data."""
        detector = BruteForceDetector(threshold=1000, window_seconds=60)
        num_threads = 10
        attempts_per_thread = 100

        def record_attempts():
            for _ in range(attempts_per_thread):
                detector.record_attempt("10.0.0.1", "ssh")

        threads = [threading.Thread(target=record_attempts) for _ in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(
            detector.get_attempt_count("10.0.0.1"),
            num_threads * attempts_per_thread,
        )

    def test_concurrent_different_ips(self):
        """Concurrent recording for different IPs should be independent."""
        detector = BruteForceDetector(threshold=50, window_seconds=60)

        def record_for_ip(ip):
            for _ in range(50):
                detector.record_attempt(ip, "ssh")

        threads = [threading.Thread(target=record_for_ip, args=(f"10.0.0.{i}",)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        for i in range(10):
            self.assertEqual(detector.get_attempt_count(f"10.0.0.{i}"), 50)


# ---------------------------------------------------------------------------
# EventBus integration tests
# ---------------------------------------------------------------------------


class TestEventBusBruteForceIntegration(unittest.TestCase):
    """Test that EventBus correctly integrates with BruteForceDetector."""

    def setUp(self):
        self.bus = EventBus()

    def _make_auth_event(self, event_type="ssh_auth_attempt", source_ip="10.0.0.1", honeypot_type="ssh", **extra):
        event = {
            "honeypot_id": "hp-1",
            "honeypot_type": honeypot_type,
            "event_type": event_type,
            "severity": "medium",
            "source_ip": source_ip,
            "data": {"source_ip": source_ip},
        }
        event.update(extra)
        return event

    def test_auth_events_recorded_in_detector(self):
        """Auth events published to EventBus should be tracked by the detector."""
        for _ in range(3):
            self.bus.publish(self._make_auth_event())
        self.assertEqual(self.bus.brute_force_detector.get_attempt_count("10.0.0.1"), 3)

    def test_non_auth_events_not_recorded(self):
        """Non-auth events should not be tracked by the detector."""
        self.bus.publish(
            {
                "honeypot_id": "hp-1",
                "honeypot_type": "ssh",
                "event_type": "connection_started",
                "source_ip": "10.0.0.1",
                "data": {},
            }
        )
        self.assertEqual(self.bus.brute_force_detector.get_attempt_count("10.0.0.1"), 0)

    def test_brute_force_detected_auto_emitted(self):
        """A brute_force_detected event should be auto-published at threshold."""
        received = []
        self.bus.subscribe(lambda e: received.append(e))

        # Default threshold is 5
        for _ in range(5):
            self.bus.publish(self._make_auth_event())

        # Find the brute_force_detected event
        bf_events = [e for e in received if e["event_type"] == "brute_force_detected"]
        self.assertEqual(len(bf_events), 1)

        bf = bf_events[0]
        self.assertEqual(bf["source_ip"], "10.0.0.1")
        self.assertEqual(bf["severity"], "high")
        self.assertEqual(bf["data"]["source_ip"], "10.0.0.1")
        self.assertEqual(bf["data"]["attempt_count"], 5)
        self.assertIn("ssh", bf["data"]["protocols_targeted"])
        self.assertEqual(bf["data"]["threshold"], 5)
        self.assertEqual(bf["data"]["window_seconds"], 60)

    def test_brute_force_detected_only_emitted_once(self):
        """brute_force_detected should only be emitted once per IP per window."""
        received = []
        self.bus.subscribe(lambda e: received.append(e))

        # Exceed threshold
        for _ in range(10):
            self.bus.publish(self._make_auth_event())

        bf_events = [e for e in received if e["event_type"] == "brute_force_detected"]
        self.assertEqual(len(bf_events), 1)

    def test_no_recursion_on_brute_force_event(self):
        """Publishing a brute_force_detected event should not trigger detection."""
        # This should not cause infinite recursion
        self.bus.publish(
            {
                "honeypot_id": "",
                "honeypot_type": "",
                "event_type": "brute_force_detected",
                "severity": "high",
                "source_ip": "10.0.0.1",
                "data": {},
            }
        )
        # Detector should not have recorded anything
        self.assertEqual(self.bus.brute_force_detector.get_attempt_count("10.0.0.1"), 0)

    def test_multiple_auth_event_types_detected(self):
        """Various auth event types should all trigger detection."""
        event_types = [
            "ssh_auth_attempt",
            "ftp_auth_attempt",
            "mysql_login_attempt",
            "telnet_login_attempt",
        ]
        # Use threshold=4 so exactly 4 events triggers
        self.bus.brute_force_detector.threshold = 4

        received = []
        self.bus.subscribe(lambda e: received.append(e))

        for et in event_types:
            self.bus.publish(
                self._make_auth_event(
                    event_type=et,
                    honeypot_type=et.split("_")[0],
                )
            )

        bf_events = [e for e in received if e["event_type"] == "brute_force_detected"]
        self.assertEqual(len(bf_events), 1)

        protocols = bf_events[0]["data"]["protocols_targeted"]
        self.assertEqual(sorted(protocols), ["ftp", "mysql", "ssh", "telnet"])

    def test_different_ips_independent(self):
        """Different source IPs should be tracked independently."""
        received = []
        self.bus.subscribe(lambda e: received.append(e))

        # IP1: 5 attempts (triggers)
        for _ in range(5):
            self.bus.publish(self._make_auth_event(source_ip="10.0.0.1"))

        # IP2: 3 attempts (below threshold)
        for _ in range(3):
            self.bus.publish(self._make_auth_event(source_ip="10.0.0.2"))

        bf_events = [e for e in received if e["event_type"] == "brute_force_detected"]
        self.assertEqual(len(bf_events), 1)
        self.assertEqual(bf_events[0]["source_ip"], "10.0.0.1")

    def test_brute_force_event_stored_in_bus(self):
        """The auto-published brute_force_detected event should be in the event buffer."""
        for _ in range(5):
            self.bus.publish(self._make_auth_event())

        events = self.bus.get_events(event_type="brute_force_detected")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["source_ip"], "10.0.0.1")

    def test_auth_event_without_source_ip_skipped(self):
        """Auth events without a source_ip should not be tracked."""
        self.bus.publish(
            {
                "honeypot_id": "hp-1",
                "honeypot_type": "ssh",
                "event_type": "ssh_auth_attempt",
                "severity": "medium",
                "source_ip": "",
                "data": {},
            }
        )
        self.assertEqual(self.bus.brute_force_detector.get_attempt_count(""), 0)

    def test_emitted_set_cleared_after_window_expires(self):
        """After the window expires, the same IP should be able to re-trigger."""
        self.bus.brute_force_detector = BruteForceDetector(threshold=2, window_seconds=1)

        received = []
        self.bus.subscribe(lambda e: received.append(e))

        # First burst
        self.bus.publish(self._make_auth_event())
        self.bus.publish(self._make_auth_event())

        bf1 = [e for e in received if e["event_type"] == "brute_force_detected"]
        self.assertEqual(len(bf1), 1)

        # Wait for window to expire
        time.sleep(1.1)

        # Second burst should re-trigger
        self.bus.publish(self._make_auth_event())
        self.bus.publish(self._make_auth_event())

        bf2 = [e for e in received if e["event_type"] == "brute_force_detected"]
        self.assertEqual(len(bf2), 2)


if __name__ == "__main__":
    unittest.main()
