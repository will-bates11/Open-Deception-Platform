"""Run one honeypot protocol as a standalone container process."""

import argparse
import importlib
import os
import signal
import socket
import threading
from typing import Any

HONEYPOTS = {
    "dns": ("honeypots.dns_honeypot.app", "DNSHoneypot", 5353, "udp"),
    "ftp": ("honeypots.ftp_honeypot.app", "FTPHoneypot", 2121, "tcp"),
    "http": ("honeypots.http_honeypot.app", "HTTPHoneypot", 8080, "tcp"),
    "mysql": ("honeypots.mysql_honeypot.app", "MySQLHoneypot", 3307, "tcp"),
    "smtp": ("honeypots.smtp_honeypot.app", "SMTPHoneypot", 2525, "tcp"),
    "ssh": ("honeypots.ssh_honeypot.app", "SSHHoneypot", 2222, "tcp"),
    "telnet": ("honeypots.telnet_honeypot.app", "TelnetHoneypot", 2323, "tcp"),
}


def runtime_config() -> tuple[str, int, str]:
    """Return the configured protocol, port, and transport."""
    honeypot_type = os.environ.get("HONEYPOT_TYPE", "").lower()
    if honeypot_type not in HONEYPOTS:
        raise ValueError(f"HONEYPOT_TYPE must be one of: {', '.join(sorted(HONEYPOTS))}")
    default_port = HONEYPOTS[honeypot_type][2]
    port = int(os.environ.get("HONEYPOT_PORT", str(default_port)))
    if not 1 <= port <= 65535:
        raise ValueError("HONEYPOT_PORT must be between 1 and 65535")
    return honeypot_type, port, HONEYPOTS[honeypot_type][3]


def build_honeypot() -> Any:
    """Load and construct only the selected protocol implementation."""
    honeypot_type, port, _ = runtime_config()
    module_name, class_name, _, _ = HONEYPOTS[honeypot_type]
    module = importlib.import_module(module_name)
    honeypot_class = getattr(module, class_name)
    return honeypot_class(
        {
            "id": os.environ.get("HONEYPOT_ID", f"standalone-{honeypot_type}"),
            "type": honeypot_type,
            "host": os.environ.get("HONEYPOT_HOST", "0.0.0.0"),
            "port": port,
        }
    )


def check_health() -> None:
    """Verify that the configured listener responds locally."""
    _, port, transport = runtime_config()
    if transport == "tcp":
        with socket.create_connection(("127.0.0.1", port), timeout=3):
            return

    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06health\x05local\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.sendto(query, ("127.0.0.1", port))
        response, _ = client.recvfrom(512)
        if len(response) < 12 or response[:2] != query[:2]:
            raise RuntimeError("DNS health response was invalid")


def serve() -> None:
    """Start the selected honeypot and stop cleanly on container signals."""
    honeypot = build_honeypot()
    stopped = threading.Event()

    def request_stop(_signum: int, _frame: Any) -> None:
        stopped.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    honeypot.start()
    try:
        stopped.wait()
    finally:
        honeypot.stop()
        honeypot.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--healthcheck", action="store_true")
    args = parser.parse_args()
    if args.healthcheck:
        check_health()
    else:
        serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
