import argparse

import requests

API_URL = "http://localhost:5000"


def _unwrap_response(response):
    response.raise_for_status()
    payload = response.json()
    if not payload.get("success", False):
        raise RuntimeError(payload.get("message", "Request failed"))
    return payload.get("data")


def list_assets():
    response = requests.get(f"{API_URL}/assets", timeout=10)
    data = _unwrap_response(response) or {}
    assets = data.get("assets", [])
    print("Deployed Assets:")
    if not assets:
        print("(none)")
        return
    for asset in assets:
        print(f"ID: {asset.get('id')}, Type: {asset.get('type')}, Status: {asset.get('status')}")


def deploy_asset(asset_type, port=None, host="0.0.0.0"):
    config = {}
    if port is not None:
        config["port"] = port
    if host:
        config["host"] = host

    response = requests.post(f"{API_URL}/assets/deploy", json={"type": asset_type, "config": config}, timeout=10)
    asset = _unwrap_response(response)
    print("Deployed Asset:")
    print(asset)


def remove_asset(asset_id):
    response = requests.post(f"{API_URL}/assets/remove", json={"id": asset_id}, timeout=10)
    result = _unwrap_response(response)
    print(result)


def main():
    parser = argparse.ArgumentParser(description="Open Deception Platform CLI")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("list", help="List deployed assets")
    deploy_parser = subparsers.add_parser("deploy", help="Deploy a new asset")
    deploy_parser.add_argument("type", help="Type of asset to deploy (e.g., http, ftp)")
    deploy_parser.add_argument("--port", type=int, help="Optional port for the asset")
    deploy_parser.add_argument("--host", default="0.0.0.0", help="Host bind address (default: 0.0.0.0)")
    remove_parser = subparsers.add_parser("remove", help="Remove an asset")
    remove_parser.add_argument("id", help="ID of the asset to remove")

    args = parser.parse_args()

    if args.command == "list":
        list_assets()
    elif args.command == "deploy":
        deploy_asset(args.type, args.port, args.host)
    elif args.command == "remove":
        remove_asset(args.id)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
