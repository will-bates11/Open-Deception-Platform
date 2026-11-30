#!/bin/sh
# Render the runtime configuration and start nginx.
#
# API_URL is the address browsers use to reach the API, for example
# https://odp.example.com/api. It is validated because it is written into a
# script and into the Content-Security-Policy header.
set -eu

API_URL="${API_URL:-http://localhost:5000}"
case "$API_URL" in
  http://*|https://*) ;;
  *) echo "API_URL must start with http:// or https://" >&2; exit 1 ;;
esac
if ! printf '%s' "$API_URL" | grep -Eq '^https?://([A-Za-z0-9._-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'; then
  echo "API_URL contains unsupported characters" >&2
  exit 1
fi
API_URL="${API_URL%/}"
API_ORIGIN=$(printf '%s' "$API_URL" | sed -E 's|^(https?://[^/]+).*$|\1|')

printf 'window.__ODP_CONFIG__ = { apiUrl: "%s" };\n' "$API_URL" > /tmp/config.js
sed "s|__API_ORIGIN__|$API_ORIGIN|g" /etc/nginx/nginx.conf.template > /tmp/nginx.conf

exec nginx -c /tmp/nginx.conf -g 'daemon off;'
