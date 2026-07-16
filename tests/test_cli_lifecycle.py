from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from cli.cli import deploy_asset, remove_asset


def _response(data):
    response = MagicMock()
    response.json.return_value = {"success": True, "data": data}
    return response


@patch("cli.cli.requests.post")
def test_cli_deploy_uses_canonical_collection_route(request_post):
    request_post.return_value = _response({"id": "asset-1", "status": "running"})
    args = SimpleNamespace(
        api_url="http://api.example",
        token="token",
        type="http",
        port=8080,
        host="127.0.0.1",
    )

    deploy_asset(args)

    request_post.assert_called_once_with(
        "http://api.example/assets",
        json={"type": "http", "config": {"port": 8080, "host": "127.0.0.1"}},
        headers={"Authorization": "Bearer token"},
        timeout=10,
    )


@patch("cli.cli.requests.delete")
def test_cli_remove_uses_canonical_item_route_and_encodes_identifier(request_delete):
    request_delete.return_value = _response({"id": "asset/1", "status": "removed"})
    args = SimpleNamespace(api_url="http://api.example", token="token", id="asset/1")

    remove_asset(args)

    request_delete.assert_called_once_with(
        "http://api.example/assets/asset%2F1",
        headers={"Authorization": "Bearer token"},
        timeout=10,
    )
