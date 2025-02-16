from flask import Flask, jsonify, request
from core.orchestrator import Orchestrator

app = Flask(__name__)
orchestrator = Orchestrator()

@app.route('/assets', methods=['GET'])
def list_assets():
    assets = orchestrator.list_assets()
    return jsonify(assets)

@app.route('/deploy', methods=['POST'])
def deploy_asset():
    data = request.get_json()
    asset_type = data.get('type')
    result = orchestrator.deploy_asset(asset_type)
    return jsonify(result)

@app.route('/remove', methods=['POST'])
def remove_asset():
    data = request.get_json()
    asset_id = data.get('id')
    result = orchestrator.remove_asset(asset_id)
    return jsonify(result)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)