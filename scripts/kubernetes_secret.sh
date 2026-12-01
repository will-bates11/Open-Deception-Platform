#!/usr/bin/env bash
# Create the Secret that the Kubernetes manifests reference, with freshly
# generated values. The values are never printed or written to disk; read
# the administrator password back with:
#
#   kubectl -n open-deception get secret open-deception-secrets \
#     -o jsonpath='{.data.ADMIN_PASSWORD}' | base64 -d
#
# Usage: scripts/kubernetes_secret.sh [NAMESPACE]
set -euo pipefail

namespace="${1:-open-deception}"
generate() { python3 -c "import secrets; print(secrets.token_urlsafe($1))"; }

if kubectl -n "$namespace" get secret open-deception-secrets >/dev/null 2>&1; then
  echo "Secret open-deception-secrets already exists in namespace $namespace; leaving it unchanged." >&2
  exit 0
fi

kubectl -n "$namespace" create secret generic open-deception-secrets \
  --from-literal=JWT_SECRET_KEY="$(generate 48)" \
  --from-literal=ADMIN_PASSWORD="$(generate 24)" \
  --from-literal=VIEWER_PASSWORD="$(generate 24)" \
  --from-literal=METRICS_TOKEN="$(generate 32)" \
  --from-literal=GF_ADMIN_PASSWORD="$(generate 24)" >/dev/null
echo "Created Secret open-deception-secrets in namespace $namespace."
