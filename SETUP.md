# Open Deception Platform setup guide

This guide covers the supported development setup, Docker Compose stack, verification flow, and current production constraints.

## Supported toolchain

- Python 3.12 or 3.15. The container images use Python 3.15.
- Node.js 26 and npm for dashboard development.
- Docker Engine or Docker Desktop with Docker Compose v2 for the full stack. Docker Desktop does not pass client addresses through to the listeners; see [Client addresses](docs/networking.md#client-addresses) before capturing real traffic.
- Git and curl for the command examples.

Python 3.11 and older are not supported because the package metadata requires Python 3.12 or newer. CI verifies Python 3.12 and 3.15 and Node.js 26.

## Local Python setup on Linux or macOS

```bash
git clone https://github.com/will-bates11/Open-Deception-Platform.git
cd Open-Deception-Platform
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install --require-hashes -r requirements.lock
python scripts/configure_env.py
python -m uvicorn api.app:app --host 127.0.0.1 --port 5000
```

The environment generator creates `.env` with a random JWT signing secret. It preserves an existing `.env` unless `--force` is supplied.

## Local Python setup on Windows PowerShell

```powershell
git clone https://github.com/will-bates11/Open-Deception-Platform.git
Set-Location Open-Deception-Platform
py -3.15 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.lock
.\.venv\Scripts\python.exe scripts\configure_env.py
.\.venv\Scripts\python.exe -m uvicorn api.app:app --host 127.0.0.1 --port 5000
```

Use `py -3.12` or an explicit Python executable if Python 3.15 is not installed. Activating the environment is optional when commands use `.\.venv\Scripts\python.exe` directly.

## Dashboard development

Start the API first. In another terminal:

```bash
cd dashboard
npm ci
npm start
```

The dashboard is available at `http://localhost:3000` and calls the API at `http://localhost:5000`.

## Docker Compose

Docker Compose is the supported full-stack evaluation path on Windows and Linux:

```bash
git clone https://github.com/will-bates11/Open-Deception-Platform.git
cd Open-Deception-Platform
python scripts/configure_env.py
docker compose up -d --build --wait --wait-timeout 180
docker compose ps
```

PowerShell uses the same commands. If `python` is not registered, run `py -3.15 scripts\configure_env.py`.

| Service | Host URL | Exposure |
| --- | --- | --- |
| API | `http://127.0.0.1:5000` | Management loopback only |
| Dashboard | `http://127.0.0.1:3000` | Management loopback only |
| Prometheus | `http://127.0.0.1:9090` | Monitoring loopback only |
| Grafana | `http://127.0.0.1:3001` | Monitoring loopback only |

Compose loads development defaults from `.env.example` and overlays `.env` when it exists. Passing `--env-file .env.example` is unnecessary and does not replace the service environment configuration.

Stop the stack without deleting persistent volumes:

```bash
docker compose down
```

Add `-v` only when you intentionally want to delete API, Prometheus, and Grafana data.

## Verify the running platform

### Bash

```bash
curl --fail http://127.0.0.1:5000/health

# Use the administrator password generated in .env.
ADMIN_PASSWORD=$(grep '^ADMIN_PASSWORD=' .env | cut -d= -f2-)

TOKEN=$(curl --fail --silent -X POST http://127.0.0.1:5000/auth/token \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" \
  | python -c "import json,sys; print(json.load(sys.stdin)['access_token'])")

curl --fail -H "Authorization: Bearer $TOKEN" http://127.0.0.1:5000/assets

ASSET_ID=$(curl --fail --silent -X POST http://127.0.0.1:5000/assets \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"type":"http","config":{"port":10000}}' \
  | python -c "import json,sys; print(json.load(sys.stdin)['data']['id'])")

curl --fail http://127.0.0.1:10000/setup-check
curl --fail -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:5000/alerts?protocol=http&event_type=http_request'
curl --fail -X DELETE -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:5000/assets/$ASSET_ID"
```

### Windows PowerShell

```powershell
$base = 'http://127.0.0.1:5000'
Invoke-RestMethod -Uri "$base/health"
# Use the administrator password generated in .env.
$adminPassword = (Select-String -Path .env -Pattern '^ADMIN_PASSWORD=(.*)$').Matches[0].Groups[1].Value
$login = Invoke-RestMethod -Method Post -Uri "$base/auth/token" `
  -ContentType 'application/json' `
  -Body (@{ username = 'admin'; password = $adminPassword } | ConvertTo-Json)
$headers = @{ Authorization = "Bearer $($login.access_token)" }
Invoke-RestMethod -Uri "$base/assets" -Headers $headers
$body = @{ type = 'http'; config = @{ port = 10000 } } | ConvertTo-Json -Depth 3
$asset = Invoke-RestMethod -Method Post -Uri "$base/assets" -Headers $headers `
  -ContentType 'application/json' -Body $body
curl.exe --fail http://127.0.0.1:10000/setup-check
Invoke-RestMethod -Uri "$base/alerts?protocol=http&event_type=http_request" -Headers $headers
Invoke-RestMethod -Method Delete -Uri "$base/assets/$($asset.data.id)" -Headers $headers
```

The accounts are `admin` and `viewer`. Their initial passwords are the `ADMIN_PASSWORD` and `VIEWER_PASSWORD` values that `scripts/configure_env.py` generated in `.env`; they are applied only when the user database is first created. If the API was started without those values, it generated passwords and wrote them to `data/initial_credentials.txt`. Delete or migrate an existing development database if you intentionally need to reseed users.

## Published honeypot listeners

Compose publishes the built-in TCP listener ports 2121, 2222, 2323, 2525, 3307, and 8080. It publishes custom TCP and UDP ports 10000 through 10009 by default. DNS listens on container UDP 5353 and maps to host UDP 15353 by default.

Changing a custom range requires editing `.env` and recreating the API container. Docker cannot add published ports to a running container. See [listener networking](docs/networking.md) for firewall, collision, and Kubernetes details.

## Configuration truth

Environment variables control security, persistence, listener networking, and integrations. The YAML configuration currently consumes only the root `log_level` key. [Runtime configuration status](docs/configuration.md) identifies every implemented, Compose-only, standalone, and parsed-only variable.

The canonical lifecycle endpoints are:

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/auth/login` | Start an HTTP-only browser cookie session. |
| GET | `/auth/session` | Read safe metadata for the active session. |
| POST | `/auth/token` | Issue a bearer token for a supported API client. |
| POST | `/auth/logout` | Revoke the current cookie or bearer session. |
| GET | `/health` | Check API health. |
| GET | `/assets` | List assets. |
| POST | `/assets` | Deploy an asset. |
| DELETE | `/assets/{asset_id}` | Remove an asset. |
| POST | `/assets/{asset_id}/actions/{action}` | Start, stop, or restart an asset. |
| PUT | `/assets/{asset_id}/config` | Replace configuration with rollback protection. |
| GET | `/capacity` | Show administrator-only quota and host-resource admission status. |
| GET | `/alerts` | Query events. |

The former `POST /assets/deploy` and `POST /assets/remove` compatibility routes were removed after their October 15, 2026 sunset date. Use `POST /assets` and `DELETE /assets/{asset_id}`. See the [deprecation policy](docs/deprecations.md) for migration examples.

List and analytics endpoints validate their query parameters. Invalid timestamps, severities, protocols, source addresses, or an inverted time range return 422 with the offending parameter instead of an empty result. Timestamps are ISO 8601; a value without an offset is interpreted as UTC.

Deployment admission enforces global, role, and optional per-user asset limits plus deployment health, host CPU, available memory, free disk space, and file descriptors where the operating system reports them. The defaults in `.env.example` and `.env.template` are suitable for local and Compose evaluation. A rejected deployment returns a structured capacity reason, and administrators can inspect the same decision data at `GET /capacity`. Tune thresholds only after measuring the target host or container, and keep the memory and disk minimums below the resources actually assigned to the API process.

## Local verification commands

After installing `dev-requirements.lock`:

```bash
python -m pip install --require-hashes -r dev-requirements.lock
python scripts/validate_docs.py
python -m ruff check .
python -m ruff format --check .
python -m mypy core api honeypots
python -m bandit -r core api honeypots -ll -q --skip B104,B608
python -m pytest tests
```

For a running Compose stack:

```bash
python scripts/compose_smoke.py create
python scripts/monitoring_smoke.py
```

The Compose persistence smoke has a two-step interface because CI recreates the API container between `create` and `verify`. Follow the exact sequence in `.github/workflows/ci.yml` when testing persistence manually.

## Production constraints

1. Start from `.env.template`, not the development defaults.
2. Replace every placeholder, including distinct administrator and viewer passwords.
3. Use `API_ENVIRONMENT=production`, `API_DEBUG=false`, a signing secret of at least 32 characters, and explicit HTTPS CORS origins.
4. Terminate TLS at a trusted reverse proxy. Production cookies include `Secure`, `HttpOnly`, `SameSite=Lax`, and path `/` by default. Override the cookie domain only when trusted subdomains must share a session.
5. Use persistent storage and a tested backup process. PostgreSQL is supported for users, assets, and token revocation. Every API replica must use the same `DATABASE_URL`. Events currently use SQLite only when `DATABASE_URL` selects SQLite.
6. Isolate deception listeners from management and internal application networks.
7. Review [SECURITY.md](SECURITY.md) and [container policy](docs/CONTAINERS.md).

The Kubernetes manifests demonstrate the current single-node, host-networked API listener topology only. They do not provide the dashboard, monitoring, storage, backup, ingress, immutable image selection, or complete production security controls. Production-ready Kubernetes work is tracked in issue #49.

## Troubleshooting

- **Port conflict**: stop the conflicting service or deploy on an available published port.
- **A deployed Compose listener is unreachable**: confirm the requested port is built in or inside the configured published range, then recreate the stack after range changes.
- **Login returns 401 after changing `.env` passwords**: credentials seed only into an empty user database. Existing users are not overwritten at restart. Change the password with `python cli/cli.py passwd`, or reset it offline with `python scripts/reset_password.py USERNAME`.
- **Dashboard returns 401**: sign in through the dashboard. Browser sessions use an HTTP-only cookie and should not depend on a manually copied token.
- **Python command is missing on Windows**: use the Python launcher, such as `py -3.15`, or the virtual environment executable directly.
- **Docker reports an unhealthy service**: run `docker compose ps` and `docker compose logs SERVICE`.
