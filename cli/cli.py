import argparse
import requests

API_URL = "http://localhost:5000"

def list_assets():
    response = requests.get(f"{API_URL}/assets")
    assets = response.json()
    print("Deployed Assets:")
    for asset in assets:
        print(f"ID: {asset['id']}, Type: {asset['type']}, Status: {asset['status']}")

def deploy_asset(asset_type):
    response = requests.post(f"{API_URL}/deploy", json={"type": asset_type})
    asset = response.json()
    print("Deployed Asset:")
    print(asset)

def remove_asset(asset_id):
    response = requests.post(f"{API_URL}/remove", json={"id": asset_id})
    result = response.json()
    print(result)

def main():
    parser = argparse.ArgumentParser(description="Open Deception Platform CLI")
    subparsers = parser.add_subparsers(dest="command")
    
    subparsers.add_parser("list", help="List deployed assets")
    deploy_parser = subparsers.add_parser("deploy", help="Deploy a new asset")
    deploy_parser.add_argument("type", help="Type of asset to deploy (e.g., http, ftp)")
    remove_parser = subparsers.add_parser("remove", help="Remove an asset")
    remove_parser.add_argument("id", help="ID of the asset to remove")
    
    args = parser.parse_args()
    
    if args.command == "list":
        list_assets()
    elif args.command == "deploy":
        deploy_asset(args.type)
    elif args.command == "remove":
        remove_asset(args.id)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()