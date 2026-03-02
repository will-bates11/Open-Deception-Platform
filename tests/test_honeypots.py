import socket
import sys
import time
import unittest
from pathlib import Path

# Add the parent directory to the path so we can import modules
sys.path.append(str(Path(__file__).parent.parent))

from honeypots.factory import HoneypotFactory
from honeypots.ftp_honeypot.app import FTPHoneypot
from honeypots.http_honeypot.app import HTTPHoneypot
from honeypots.ssh_honeypot.app import SSHHoneypot


class TestHoneypotFactory(unittest.TestCase):
    """Test cases for the HoneypotFactory class."""

    def setUp(self):
        """Set up test fixtures before each test method."""
        self.factory = HoneypotFactory()

    def tearDown(self):
        """Clean up after each test method."""
        self.factory.cleanup()

    def test_factory_initialization(self):
        """Test that factory initializes correctly."""
        self.assertIsNotNone(self.factory)
        for htype in ("http", "ftp", "ssh", "dns", "smtp", "mysql", "telnet"):
            self.assertIn(htype, self.factory._honeypot_classes)

    def test_create_http_honeypot(self):
        """Test creating an HTTP honeypot."""
        config = {"id": "test-http", "type": "http", "port": 18080, "host": "127.0.0.1"}

        honeypot = self.factory.create_honeypot(config)
        self.assertIsNotNone(honeypot)
        self.assertIsInstance(honeypot, HTTPHoneypot)
        self.assertEqual(honeypot.port, 18080)
        self.assertEqual(honeypot.host, "127.0.0.1")

    def test_create_ftp_honeypot(self):
        """Test creating an FTP honeypot."""
        config = {"id": "test-ftp", "type": "ftp", "port": 12121, "host": "127.0.0.1"}

        honeypot = self.factory.create_honeypot(config)
        self.assertIsNotNone(honeypot)
        self.assertIsInstance(honeypot, FTPHoneypot)
        self.assertEqual(honeypot.port, 12121)

    def test_create_ssh_honeypot(self):
        """Test creating an SSH honeypot."""
        config = {"id": "test-ssh", "type": "ssh", "port": 12222, "host": "127.0.0.1"}

        honeypot = self.factory.create_honeypot(config)
        self.assertIsNotNone(honeypot)
        self.assertIsInstance(honeypot, SSHHoneypot)
        self.assertEqual(honeypot.port, 12222)

    def test_create_all_honeypot_types(self):
        """Test that the factory can create all registered honeypot types."""
        type_ports = {
            "http": 19080,
            "ftp": 19021,
            "ssh": 19022,
            "dns": 19053,
            "smtp": 19025,
            "mysql": 19306,
            "telnet": 19023,
        }
        for htype, port in type_ports.items():
            config = {"id": f"test-{htype}", "type": htype, "port": port, "host": "127.0.0.1"}
            honeypot = self.factory.create_honeypot(config)
            self.assertIsNotNone(honeypot, f"Failed to create {htype} honeypot")
            self.assertEqual(honeypot.port, port)
            status = honeypot.get_status()
            self.assertEqual(status["type"], htype)
            self.assertEqual(status["status"], "stopped")

    def test_create_invalid_honeypot(self):
        """Test creating an invalid honeypot type."""
        config = {"id": "test-invalid", "type": "invalid", "port": 18080}

        honeypot = self.factory.create_honeypot(config)
        self.assertIsNone(honeypot)

    def test_create_honeypot_missing_config(self):
        """Test creating honeypot with missing configuration."""
        # Missing type
        config = {"id": "test-missing-type", "port": 18080}
        honeypot = self.factory.create_honeypot(config)
        self.assertIsNone(honeypot)

        # Missing id
        config = {"type": "http", "port": 18080}
        honeypot = self.factory.create_honeypot(config)
        self.assertIsNone(honeypot)

    def test_get_honeypot(self):
        """Test getting a honeypot by ID."""
        config = {"id": "test-get", "type": "http", "port": 18080, "host": "127.0.0.1"}

        created_honeypot = self.factory.create_honeypot(config)
        retrieved_honeypot = self.factory.get_honeypot("test-get")

        self.assertEqual(created_honeypot, retrieved_honeypot)

    def test_remove_honeypot(self):
        """Test removing a honeypot."""
        config = {"id": "test-remove", "type": "http", "port": 18080, "host": "127.0.0.1"}

        self.factory.create_honeypot(config)
        result = self.factory.remove_honeypot("test-remove")
        self.assertTrue(result)

        # Should not be able to get it anymore
        honeypot = self.factory.get_honeypot("test-remove")
        self.assertIsNone(honeypot)

    def test_get_all_honeypots(self):
        """Test getting all honeypots."""
        # Initially empty
        honeypots = self.factory.get_all_honeypots()
        self.assertEqual(len(honeypots), 0)

        # Create some honeypots
        configs = [
            {"id": "test-1", "type": "http", "port": 18081, "host": "127.0.0.1"},
            {"id": "test-2", "type": "ftp", "port": 12121, "host": "127.0.0.1"},
        ]

        for config in configs:
            self.factory.create_honeypot(config)

        honeypots = self.factory.get_all_honeypots()
        self.assertEqual(len(honeypots), 2)
        self.assertIn("test-1", honeypots)
        self.assertIn("test-2", honeypots)


class TestHTTPHoneypot(unittest.TestCase):
    """Test cases for the HTTP Honeypot."""

    def setUp(self):
        """Set up test fixtures before each test method."""
        self.config = {
            "id": "test-http",
            "type": "http",
            "port": 18080,
            "host": "127.0.0.1",
            "response_type": "default",
        }
        self.honeypot = HTTPHoneypot(self.config)

    def tearDown(self):
        """Clean up after each test method."""
        try:
            self.honeypot.stop()
            self.honeypot.cleanup()
        except Exception:
            pass

    def test_honeypot_initialization(self):
        """Test that HTTP honeypot initializes correctly."""
        self.assertEqual(self.honeypot.port, 18080)
        self.assertEqual(self.honeypot.host, "127.0.0.1")
        self.assertEqual(self.honeypot.response_type, "default")
        self.assertEqual(self.honeypot.status, "stopped")

    def test_response_templates(self):
        """Test that response templates are available."""
        self.assertIn("default", self.honeypot.responses)
        self.assertIn("wordpress", self.honeypot.responses)
        self.assertIn("apache", self.honeypot.responses)
        self.assertIn("nginx", self.honeypot.responses)

    def test_start_stop_honeypot(self):
        """Test starting and stopping the honeypot."""
        # Start honeypot
        try:
            self.honeypot.start()
            self.assertEqual(self.honeypot.status, "running")
            self.assertTrue(self.honeypot.running)

            # Check if port is actually listening
            time.sleep(0.1)  # Give it a moment to start
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            result = sock.connect_ex(("127.0.0.1", 18080))
            sock.close()
            self.assertEqual(result, 0)  # 0 means connection successful

        except OSError as e:
            # Port might be in use, skip this test
            self.skipTest(f"Port 18080 is in use: {e}")

        # Stop honeypot
        self.honeypot.stop()
        self.assertEqual(self.honeypot.status, "stopped")
        self.assertFalse(self.honeypot.running)

    def test_get_status(self):
        """Test getting honeypot status."""
        status = self.honeypot.get_status()
        self.assertIsInstance(status, dict)
        self.assertIn("id", status)
        self.assertIn("type", status)
        self.assertIn("status", status)
        self.assertEqual(status["id"], "test-http")
        self.assertEqual(status["type"], "http")


class TestFTPHoneypot(unittest.TestCase):
    """Test cases for the FTP Honeypot."""

    def setUp(self):
        """Set up test fixtures before each test method."""
        self.config = {"id": "test-ftp", "type": "ftp", "port": 12121, "host": "127.0.0.1"}
        self.honeypot = FTPHoneypot(self.config)

    def tearDown(self):
        """Clean up after each test method."""
        try:
            self.honeypot.stop()
            self.honeypot.cleanup()
        except Exception:
            pass

    def test_honeypot_initialization(self):
        """Test that FTP honeypot initializes correctly."""
        self.assertEqual(self.honeypot.port, 12121)
        self.assertEqual(self.honeypot.host, "127.0.0.1")
        self.assertEqual(self.honeypot.status, "stopped")

    def test_fake_filesystem(self):
        """Test that fake filesystem is set up."""
        self.assertIn("/", self.honeypot.fake_files)
        self.assertIn("/home", self.honeypot.fake_files)
        self.assertIn("/etc", self.honeypot.fake_files)


class TestSSHHoneypot(unittest.TestCase):
    """Test cases for the SSH Honeypot."""

    def setUp(self):
        """Set up test fixtures before each test method."""
        self.config = {"id": "test-ssh", "type": "ssh", "port": 12222, "host": "127.0.0.1"}
        self.honeypot = SSHHoneypot(self.config)

    def tearDown(self):
        """Clean up after each test method."""
        try:
            self.honeypot.stop()
            self.honeypot.cleanup()
        except Exception:
            pass

    def test_honeypot_initialization(self):
        """Test that SSH honeypot initializes correctly."""
        self.assertEqual(self.honeypot.port, 12222)
        self.assertEqual(self.honeypot.host, "127.0.0.1")
        self.assertEqual(self.honeypot.status, "stopped")

    def test_banner_configuration(self):
        """Test SSH banner configuration."""
        self.assertIsNotNone(self.honeypot.banner)
        self.assertIn("SSH", self.honeypot.banner)


if __name__ == "__main__":
    unittest.main()
