"""Path-dependent responses of the HTTP honeypot."""

import socket
import time

import pytest

from honeypots.http_honeypot.app import HTTPHoneypot


def _honeypot(**config):
    return HTTPHoneypot({"id": "http-paths", "type": "http", "port": 8080, **config})


def _split(response):
    head, _, body = response.partition("\r\n\r\n")
    lines = head.split("\r\n")
    headers = dict(line.split(": ", 1) for line in lines[1:])
    return lines[0], headers, body


@pytest.mark.parametrize("response_type", ["default", "wordpress", "apache", "nginx"])
def test_landing_page_is_served_at_the_root(response_type):
    honeypot = _honeypot(response_type=response_type)

    status, text = honeypot._respond("GET", "/")
    status_line, headers, body = _split(text)

    assert status == 200
    assert status_line == "HTTP/1.1 200 OK"
    assert headers["Server"] == honeypot.server_header
    assert int(headers["Content-Length"]) == len(body.encode())
    assert headers["Date"].endswith(" GMT")
    assert honeypot._respond("GET", "/index.html")[0] == 200
    assert honeypot._respond("GET", "/?utm_source=x")[0] == 200


@pytest.mark.parametrize(
    "response_type,expected",
    [
        ("apache", "<address>Apache/2.4.41 (Ubuntu) Server at localhost Port 8080</address>"),
        ("default", "<h1>Not Found</h1>"),
        ("nginx", "<hr><center>nginx/1.18.0</center>"),
    ],
)
def test_unknown_path_gets_the_servers_own_404_page(response_type, expected):
    honeypot = _honeypot(response_type=response_type)

    status, text = honeypot._respond("GET", "/pma/index.php?lang=en")
    status_line, headers, body = _split(text)

    assert status == 404
    assert status_line == "HTTP/1.1 404 Not Found"
    assert expected in body
    assert int(headers["Content-Length"]) == len(body.encode())
    assert "Welcome" not in body


def test_a_random_path_no_longer_answers_like_the_landing_page():
    honeypot = _honeypot()
    landing = honeypot._respond("GET", "/")[1]

    for path in ("/a8f3c2d1", "/wp-login.php", "/index.php", "/cgi-bin/luci", "/index.html/extra"):
        status, text = honeypot._respond("GET", path)
        assert status == 404, path
        assert _split(text)[2] != _split(landing)[2]


@pytest.mark.parametrize("path", ["/.env", "/.git/config", "/.htaccess", "/.htpasswd", "/server-status"])
@pytest.mark.parametrize("response_type", ["default", "wordpress", "apache", "nginx"])
def test_sensitive_paths_are_forbidden_not_missing_and_not_served(response_type, path):
    status, text = _honeypot(response_type=response_type)._respond("GET", path)

    assert status == 403
    assert "403 Forbidden" in text
    assert "DB_PASSWORD" not in text


def test_default_profile_serves_a_login_form_on_admin_paths():
    honeypot = _honeypot()

    for path in ("/admin", "/admin/", "/admin/login.php", "/login"):
        status, text = honeypot._respond("GET", path)
        assert status == 200, path
        assert '<input type="password" name="password"' in text
    assert "Disallow: /admin/" in honeypot._respond("GET", "/robots.txt")[1]


def test_wordpress_profile_answers_the_paths_wordpress_scanners_check():
    honeypot = _honeypot(response_type="wordpress")

    login_status, login = honeypot._respond("GET", "/wp-login.php")
    admin_status, admin = honeypot._respond("GET", "/wp-admin/")
    get_status, get_text = honeypot._respond("GET", "/xmlrpc.php")
    post_status, post_text = honeypot._respond("POST", "/xmlrpc.php")

    assert login_status == 200
    assert 'name="log"' in login and 'name="pwd"' in login
    assert "X-Powered-By: PHP/7.4.3" in login
    assert admin_status == 302
    assert _split(admin)[1]["Location"] == "/wp-login.php"
    assert get_status == 405
    assert "XML-RPC server accepts POST requests only." in get_text
    assert post_status == 200
    assert "<methodResponse>" in post_text
    assert honeypot._respond("GET", "/index.php")[0] == 200
    assert honeypot._respond("GET", "/admin/login.php")[0] == 404


def test_default_server_pages_do_not_invent_applications():
    for response_type in ("apache", "nginx"):
        honeypot = _honeypot(response_type=response_type)
        for path in ("/admin", "/wp-login.php", "/robots.txt", "/login"):
            assert honeypot._respond("GET", path)[0] == 404, (response_type, path)


def test_head_returns_headers_without_a_body():
    honeypot = _honeypot()

    status, text = honeypot._respond("HEAD", "/")
    _, headers, body = _split(text)

    assert status == 200
    assert body == ""
    assert int(headers["Content-Length"]) > 0


def test_encoded_paths_and_query_strings_resolve_to_the_same_document():
    honeypot = _honeypot()

    assert honeypot._respond("GET", "/%2Eenv")[0] == 403
    assert honeypot._respond("GET", "/.env?download=1")[0] == 403
    assert honeypot._respond("GET", "/admin/login.php?next=%2F")[0] == 200


def test_configured_paths_add_to_and_replace_the_built_in_responses():
    honeypot = _honeypot(
        paths={
            "/status.json": {"status": 200, "content_type": "application/json", "body": '{"ok":true}'},
            "/.env": {"status": 200, "content_type": "text/plain", "body": "APP_ENV=production\n"},
            "/old": {"status": 301, "location": "/new"},
            "/gone": {"status": 410},
        }
    )

    status, text = honeypot._respond("GET", "/status.json")
    _, headers, body = _split(text)
    assert (status, body, headers["Content-Type"]) == (200, '{"ok":true}', "application/json")
    assert honeypot._respond("GET", "/.env")[0] == 200
    assert "APP_ENV=production" in honeypot._respond("GET", "/.env")[1]
    moved_status, moved = honeypot._respond("GET", "/old")
    assert moved_status == 301
    assert _split(moved)[1]["Location"] == "/new"
    assert honeypot._respond("GET", "/gone")[1].startswith("HTTP/1.1 410 Gone")
    assert honeypot._respond("GET", "/.git/config")[0] == 403


@pytest.mark.parametrize(
    "paths",
    [
        ["/a"],
        {"relative": {"status": 200}},
        {"/a": "body"},
        {"/a": {"status": 99}},
        {"/a": {"status": 600}},
        {"/a": {"status": True}},
        {"/a": {"status": "200"}},
        {"/a": {"body": 5}},
        {"/a": {"body": "x" * (64 * 1024 + 1)}},
        {"/a": {"content_type": "text/html\r\nSet-Cookie: session=1"}},
        {"/a": {"status": 302, "location": "/b\r\nX-Injected: 1"}},
        {"/a": {"content_type": ""}},
        {"/" + "a" * 512: {"status": 200}},
        {f"/{index}": {"status": 200} for index in range(201)},
    ],
)
def test_invalid_path_configuration_is_rejected(paths):
    with pytest.raises(ValueError):
        _honeypot(paths=paths)


def test_unknown_response_type_falls_back_to_the_default_profile():
    honeypot = _honeypot(response_type="iis")

    assert honeypot.response_type == "default"
    assert honeypot._respond("GET", "/")[0] == 200


def _free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _exchange(port, payload):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
        client.sendall(payload)
        chunks = []
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks).decode()


def test_served_responses_and_recorded_status_over_a_socket():
    events = []
    port = _free_port()
    honeypot = HTTPHoneypot(
        {"id": "http-live", "type": "http", "port": port, "host": "127.0.0.1"}, event_callback=events.append
    )
    honeypot.start()
    try:
        missing = _exchange(port, b"GET /phpmyadmin/ HTTP/1.1\r\nHost: x\r\n\r\n")
        decoy = _exchange(port, b"GET /admin/login.php HTTP/1.1\r\nHost: x\r\n\r\n")
        malformed = _exchange(port, b"NOT-HTTP\r\n\r\n")
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and sum(e["event_type"] == "http_request" for e in events) < 3:
            time.sleep(0.02)
    finally:
        honeypot.stop()

    assert missing.startswith("HTTP/1.1 404 Not Found\r\n")
    assert decoy.startswith("HTTP/1.1 200 OK\r\n")
    assert malformed.startswith("HTTP/1.1 400 Bad Request\r\n")
    statuses = {
        event["data"].get("path"): event["data"]["status"] for event in events if event["event_type"] == "http_request"
    }
    assert statuses == {"/phpmyadmin/": 404, "/admin/login.php": 200, "": 400}
