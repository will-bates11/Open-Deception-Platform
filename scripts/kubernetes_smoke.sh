#!/usr/bin/env bash
# End-to-end smoke test of the Kubernetes deployment.
#
# Applies an overlay to the cluster that kubectl points at, waits for every
# workload, and then checks through the cluster's own Services that the API
# works, state survives a pod replacement, a honeypot listener is reachable
# and records the request, the dashboard serves its runtime configuration,
# and Prometheus can scrape the API with the metrics token.
#
# Usage: scripts/kubernetes_smoke.sh [OVERLAY]   (default: kubernetes/overlays/ci)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
overlay="${1:-$root/kubernetes/overlays/ci}"
namespace="open-deception"
listener_port=10001
forwards=()

cleanup() {
  for pid in "${forwards[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT

# forward SERVICE LOCAL_PORT REMOTE_PORT: start a port-forward and wait for it.
forward() {
  kubectl -n "$namespace" port-forward "service/$1" "$2:$3" >/dev/null 2>&1 &
  forwards+=("$!")
  for _ in $(seq 1 60); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$2") 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  echo "port-forward to $1:$3 did not become ready" >&2
  return 1
}

stop_forwards() {
  cleanup
  forwards=()
}

echo "== Namespace and credentials"
kubectl apply -f "$root/kubernetes/base/namespace.yaml"
"$root/scripts/kubernetes_secret.sh" "$namespace"

echo "== Apply $overlay"
kubectl apply -k "$overlay"

echo "== Wait for workloads"
kubectl -n "$namespace" rollout status statefulset/open-deception-api --timeout=300s
kubectl -n "$namespace" rollout status deployment/open-deception-dashboard --timeout=300s
kubectl -n "$namespace" rollout status deployment/prometheus --timeout=300s
kubectl -n "$namespace" rollout status deployment/grafana --timeout=300s

ADMIN_PASSWORD="$(kubectl -n "$namespace" get secret open-deception-secrets -o jsonpath='{.data.ADMIN_PASSWORD}' | base64 -d)"
export ADMIN_PASSWORD
export ODP_API_URL="http://127.0.0.1:15000"

echo "== API and persistence across a pod replacement"
forward open-deception-api 15000 5000
asset_id="$(python3 "$root/scripts/compose_smoke.py" create)"
test -n "$asset_id"
stop_forwards
kubectl -n "$namespace" delete pod open-deception-api-0 --wait=true
kubectl -n "$namespace" rollout status statefulset/open-deception-api --timeout=300s
forward open-deception-api 15000 5000
python3 "$root/scripts/compose_smoke.py" verify "$asset_id"

echo "== Honeypot listener through its Service"
token="$(curl -fsS -X POST "$ODP_API_URL/auth/token" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
listener_id="$(curl -fsS -X POST "$ODP_API_URL/assets" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d "{\"type\":\"http\",\"config\":{\"port\":$listener_port}}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["id"])')"
forward open-deception-honeypots-tcp 15001 "$listener_port"
marker="/cluster-smoke-$RANDOM"
status="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:15001$marker")"
test "$status" = "404"
recorded=""
for _ in $(seq 1 20); do
  recorded="$(curl -fsS "$ODP_API_URL/alerts?honeypot_id=$listener_id&event_type=http_request&limit=20" -H "Authorization: Bearer $token")"
  if printf '%s' "$recorded" | grep -q "$marker"; then
    break
  fi
  sleep 0.5
done
printf '%s' "$recorded" | grep -q "$marker"
curl -fsS -X DELETE "$ODP_API_URL/assets/$listener_id" -H "Authorization: Bearer $token" >/dev/null

echo "== Management port is not part of the honeypot Services"
if kubectl -n "$namespace" get service open-deception-honeypots-tcp open-deception-honeypots-udp -o jsonpath='{..targetPort}' | tr ' ' '\n' | grep -qx 5000; then
  echo "the management port is published by a honeypot Service" >&2
  exit 1
fi

echo "== Dashboard"
forward open-deception-dashboard 15002 3000
curl -fsS -o /dev/null "http://127.0.0.1:15002/"
expected_api_url="$(kubectl -n "$namespace" get configmap open-deception-config -o jsonpath='{.data.DASHBOARD_API_URL}')"
curl -fsS "http://127.0.0.1:15002/config.js" | grep -q "$expected_api_url"

echo "== Prometheus scrapes the API with the metrics token"
forward prometheus 15003 9090
up=""
for _ in $(seq 1 40); do
  up="$(curl -fsS 'http://127.0.0.1:15003/api/v1/query?query=up%7Bjob%3D%22honeypot-api%22%7D' | python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else "")')"
  if [ "$up" = "1" ]; then
    break
  fi
  sleep 3
done
test "$up" = "1"
# Without the token the API refuses the same request.
test "$(curl -s -o /dev/null -w '%{http_code}' "$ODP_API_URL/metrics")" = "401"

echo "== Pods run under the restricted pod security profile"
test "$(kubectl get namespace "$namespace" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')" = "restricted"

echo "Kubernetes smoke test passed"
