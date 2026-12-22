import json
import os
import socket
import struct
import time
import urllib.request
from http.cookiejar import CookieJar

import paramiko
import pytest

pytestmark = pytest.mark.skipif(
    os.getenv("RUN_CONTAINER_TESTS") != "1",
    reason="set RUN_CONTAINER_TESTS=1 against the running Compose stack",
)

API_BASE = os.getenv("CONTAINER_TEST_API_URL", "http://127.0.0.1:5000")
TARGET_HOST = os.getenv("CONTAINER_TEST_HOST", "127.0.0.1")
DNS_HOST_PORT = int(os.getenv("CONTAINER_TEST_DNS_PORT", "15353"))
CUSTOM_RANGE_PORT = int(os.getenv("CONTAINER_TEST_CUSTOM_PORT", "10000"))
DEFAULT_PORTS = {
    "http": 8080,
    "ftp": 2121,
    "ssh": 2222,
    "telnet": 2323,
    "smtp": 2525,
    "dns": 5353,
    "mysql": 3307,
}


def _request(opener, method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {} if body is None else {"Content-Type": "application/json"}
    request = urllib.request.Request(API_BASE + path, data=data, headers=headers, method=method)
    with opener.open(request, timeout=10) as response:
        payload = json.loads(response.read() or b"{}")
        return response.status, payload


def _probe_tcp(asset_type, port):
    if asset_type == "ssh":
        transport = paramiko.Transport((TARGET_HOST, port))
        try:
            with pytest.raises(paramiko.AuthenticationException):
                transport.connect(username="reachability", password="reachability")
        finally:
            transport.close()
        return

    with socket.create_connection((TARGET_HOST, port), timeout=3) as connection:
        connection.settimeout(3)
        if asset_type == "http":
            connection.sendall(b"GET / HTTP/1.1\r\nHost: reachability.test\r\nConnection: close\r\n\r\n")
        data = connection.recv(512)

    expected = {
        "http": b"HTTP/1.1",
        "ftp": b"220",
        "smtp": b"220",
    }.get(asset_type)
    if expected is not None:
        assert expected in data
    else:
        assert data, f"{asset_type} listener accepted a connection but returned no protocol data"


def _dns_query(port=DNS_HOST_PORT):
    query = (
        struct.pack("!HHHHHH", 0x4F44, 0x0100, 1, 0, 0, 0) + b"\x0breachability\x04test\x00" + struct.pack("!HH", 1, 1)
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.sendto(query, (TARGET_HOST, port))
        response, _ = client.recvfrom(512)
    assert response[:2] == query[:2]


def _wait_for_probe(asset_type, port=None, timeout=15):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            if asset_type == "dns":
                _dns_query(port or DNS_HOST_PORT)
            else:
                _probe_tcp(asset_type, port or DEFAULT_PORTS[asset_type])
            return
        except (AssertionError, OSError) as error:
            last_error = error
            time.sleep(0.25)
    raise AssertionError(f"{asset_type} was not reachable from outside the API container: {last_error}")


def _wait_for_tcp_close(port, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            _probe_tcp("http", port)
        except (AssertionError, OSError):
            return
        time.sleep(0.25)
    raise AssertionError(f"HTTP listener on port {port} remained reachable after the update")


def test_every_supported_protocol_is_reachable_from_the_host():
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
    status, _ = _request(
        opener,
        "POST",
        "/auth/login",
        {
            "username": os.getenv("CONTAINER_TEST_ADMIN_USER", "admin"),
            # The stack has no default password: it is generated into .env.
            "password": os.getenv("CONTAINER_TEST_ADMIN_PASSWORD") or os.getenv("ADMIN_PASSWORD", ""),
        },
    )
    assert status == 200

    asset_ids = []
    asset_ids_by_type = {}
    try:
        for asset_type in DEFAULT_PORTS:
            status, payload = _request(opener, "POST", "/assets", {"type": asset_type, "config": {}})
            assert status == 200
            asset_id = payload.get("data", {}).get("id")
            assert asset_id
            asset_ids.append(asset_id)
            asset_ids_by_type[asset_type] = asset_id
            _wait_for_probe(asset_type)

        # Configuration updates must move the live listener and return the
        # effective runtime configuration, not only change stored metadata.
        status, payload = _request(
            opener,
            "PUT",
            f"/assets/{asset_ids_by_type['http']}/config",
            {"port": CUSTOM_RANGE_PORT + 1, "response_type": "nginx"},
        )
        assert status == 200
        assert payload["data"]["status"] == "running"
        assert payload["data"]["config"]["port"] == CUSTOM_RANGE_PORT + 1
        assert payload["data"]["config"]["response_type"] == "nginx"
        _wait_for_tcp_close(DEFAULT_PORTS["http"])
        _wait_for_probe("http", CUSTOM_RANGE_PORT + 1)

        # The same custom number is valid for one TCP and one UDP listener.
        for asset_type in ("http", "dns"):
            status, payload = _request(
                opener,
                "POST",
                "/assets",
                {"type": asset_type, "config": {"port": CUSTOM_RANGE_PORT}},
            )
            assert status == 200
            asset_id = payload.get("data", {}).get("id")
            assert asset_id
            asset_ids.append(asset_id)
            _wait_for_probe(asset_type, CUSTOM_RANGE_PORT)
    finally:
        for asset_id in reversed(asset_ids):
            _request(opener, "DELETE", f"/assets/{asset_id}")
