"""CLI authentication contract tests."""

from types import SimpleNamespace
from unittest.mock import Mock, patch

from cli import cli


def test_cli_login_uses_explicit_api_token_endpoint(tmp_path):
    response = Mock()
    response.json.return_value = {"access_token": "issued-token", "token_type": "bearer", "role": "admin"}
    args = SimpleNamespace(api_url="http://api.example")
    token_path = tmp_path / "odp-token"

    with (
        patch.object(cli, "TOKEN_PATH", token_path),
        patch.object(cli, "input", return_value="admin"),
        patch.object(cli.getpass, "getpass", return_value="secret"),
        patch.object(cli.requests, "post", return_value=response) as post,
    ):
        cli.login(args)

    post.assert_called_once_with(
        "http://api.example/auth/token",
        json={"username": "admin", "password": "secret"},
        timeout=10,
    )
    response.raise_for_status.assert_called_once_with()
    assert token_path.read_text() == "issued-token"
