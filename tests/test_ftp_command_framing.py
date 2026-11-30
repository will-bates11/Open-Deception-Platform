"""The FTP control connection must be parsed as lines, not as socket reads."""

import socket
import time

import pytest

from honeypots.ftp_honeypot.app import MAX_COMMAND_LENGTH, FTPHoneypot


@pytest.fixture
def ftp():
    events = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    honeypot = FTPHoneypot(
        {"id": "ftp-framing", "type": "ftp", "port": port, "host": "127.0.0.1"}, event_callback=events.append
    )
    honeypot.start()
    honeypot.events = events
    yield honeypot
    honeypot.stop()


def _session(port, *writes, delay=0.0):
    """Send each item as its own write and return every reply line."""
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.settimeout(3)
        reader = client.makefile("rb")
        replies = [reader.readline().decode().rstrip("\r\n")]
        for data in writes:
            client.sendall(data)
            if delay:
                time.sleep(delay)
        client.shutdown(socket.SHUT_WR)
        while True:
            line = reader.readline()
            if not line:
                break
            replies.append(line.decode().rstrip("\r\n"))
    return replies


def _wait_for_events(honeypot, event_type, count=1, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = [event for event in honeypot.events if event["event_type"] == event_type]
        if len(found) >= count:
            return found
        time.sleep(0.02)
    return [event for event in honeypot.events if event["event_type"] == event_type]


def test_pipelined_commands_each_get_one_reply(ftp):
    replies = _session(ftp.port, b"USER root\r\nPASS toor\r\nSYST\r\nPWD\r\nQUIT\r\n")

    assert [reply[:3] for reply in replies] == ["220", "331", "230", "215", "257", "221"]
    assert replies[1] == "331 Password required for root"
    attempts = _wait_for_events(ftp, "ftp_auth_attempt")
    assert attempts[0]["data"]["username"] == "root"
    assert attempts[0]["data"]["password"] == "toor"


def test_command_split_across_segments_is_reassembled(ftp):
    replies = _session(ftp.port, b"US", b"ER ro", b"ot\r", b"\nPA", b"SS toor\r\nQUIT\r\n", delay=0.05)

    assert [reply[:3] for reply in replies] == ["220", "331", "230", "221"]
    assert _wait_for_events(ftp, "ftp_auth_attempt")[0]["data"]["username"] == "root"


def test_bare_linefeed_and_blank_lines_are_tolerated(ftp):
    replies = _session(ftp.port, b"\n\r\nUSER a\nPASS b\nQUIT\n")

    assert [reply[:3] for reply in replies] == ["220", "331", "230", "221"]


def test_control_characters_are_not_reflected_into_replies(ftp):
    replies = _session(ftp.port, b"USER evil\x00\x08\x1b[31m\x7fname\r\nQUIT\r\n")

    assert replies[1] == "331 Password required for evil[31mname"
    assert len(replies) == 3


def test_overlong_line_is_rejected_and_ends_the_session(ftp):
    replies = _session(ftp.port, b"USER " + b"a" * (MAX_COMMAND_LENGTH + 10) + b"\r\nPASS never\r\n")

    assert replies[-1] == "500 Line too long."
    assert len(replies) == 2
    assert _wait_for_events(ftp, "ftp_auth_attempt", timeout=0.3) == []


def test_unterminated_flood_is_rejected(ftp):
    # One byte over the limit: the server has consumed everything when it closes,
    # so the reply is not lost to a connection reset.
    replies = _session(ftp.port, b"a" * (MAX_COMMAND_LENGTH + 1))

    assert replies[-1] == "500 Line too long."


def test_longest_allowed_line_is_processed(ftp):
    name = "u" * (MAX_COMMAND_LENGTH - len("USER \r"))

    replies = _session(ftp.port, f"USER {name}\r\nQUIT\r\n".encode())

    assert replies[1] == f"331 Password required for {name}"


def test_commands_after_quit_are_ignored(ftp):
    replies = _session(ftp.port, b"QUIT\r\nUSER late\r\n")

    assert [reply[:3] for reply in replies] == ["220", "221"]
