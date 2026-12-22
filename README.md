# Open Deception Platform

A self-hosted framework for deploying, managing, and monitoring honeypots. Capture attacker behaviour across 7 protocol types, stream real-time alerts, and visualise attack patterns through a built-in dashboard.

![Overview for the past hour: seven running assets, 47,863 events from 36 sources, and an activity trend with a steady trickle and one spike](docs/images/overview-1h.png)

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Quick Start](#quick-start)
  - [Local (Python)](#local-python)
  - [Docker Compose](#docker-compose)
- [Configuration](#configuration)
- [Honeypot Listener Networking](#honeypot-listener-networking)
- [CLI Usage](#cli-usage)
- [API Reference](#api-reference)
- [Dashboard](#dashboard)
- [Monitoring and Alerting](#monitoring-and-alerting)
- [Plugins](#plugins)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

---

## Overview

Open Deception Platform lets you spin up realistic honeypot services, collect connection and credential data from attackers, and forward events to SIEM tools or Prometheus/Grafana. It is designed to be self-contained, easy to deploy with Docker Compose, and extensible via a plugin API.

### Supported Honeypot Types

| Type    | Protocol | Default Port | Notes                                    |
|---------|----------|-------------|------------------------------------------|
| HTTP    | TCP      | 8080        | Fake web server, captures request data  |
| FTP     | TCP      | 2121        | Fake file server, logs credential attempts |
| SSH     | TCP      | 2222        | Banner and auth simulation              |
| DNS     | UDP      | 5353        | Logs query types and detects tunneling  |
| SMTP    | TCP      | 2525        | ESMTP with AUTH; captures credentials and messages |
| MySQL   | TCP      | 3307        | Logs queries and credential probes      |
| Telnet  | TCP      | 2323        | Shell simulation with command logging   |

### Key Features

- Deploy and remove honeypots via REST API or CLI
- Real-time event streaming (Server-Sent Events)
- SQLite-backed event persistence with time-range filtering
- Credential and source IP analytics
- Brute-force detection across protocols
- JWT authentication with role-based access (admin / viewer)
- Prometheus metrics endpoint
- Grafana dashboards included
- Plugin system for SIEM/webhook forwarding

---

## Architecture

```
Open-Deception-Platform/
  api/              FastAPI REST API and authentication
  core/             Orchestrator, asset manager, event bus, plugin manager
  honeypots/        Honeypot implementations (7 types)
  plugins/          Plugin system (SIEM integration example)
  cli/              Command-line interface
  dashboard/        React web dashboard
  tests/            Test suite
  config/           YAML configuration
  monitoring/       Prometheus and Grafana configuration
  kubernetes/       Kubernetes deployment (Kustomize base, monitoring, overlays)
```

### Component Overview

| Component | File | Role |
|-----------|------|------|
| Orchestrator | `core/orchestrator.py` | Honeypot lifecycle management |
| AssetManager | `core/asset_manager.py` | Tracks deployed assets (JSON or database) |
| EventBus | `core/event_bus.py` | In-process event routing, SQLite persistence |
| PluginManager | `core/plugin_manager.py` | Dynamic plugin loading and fan-out |
| ReactorManager | `core/reactor_manager.py` | Shared Twisted reactor for Twisted-based honeypots |
| HoneypotFactory | `honeypots/factory.py` | Creates honeypot instances by type |
| BruteForceDetector | `core/brute_force_detector.py` | Cross-protocol auth-failure tracking |

---

## Quick Start

### Local (Python)

**Prerequisites:** Python 3.12 or 3.15 and pip. CI verifies both versions.

```bash
# 1. Clone the repo
git clone https://github.com/will-bates11/Open-Deception-Platform.git
cd Open-Deception-Platform

# 2. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate

# 3. Install dependencies
python -m pip install --require-hashes -r requirements.lock

# 4. Create your environment file
python scripts/configure_env.py

# 5. Start the API
python -m uvicorn api.app:app --host 127.0.0.1 --port 5000
```

Verify the API is running:

```bash
curl http://localhost:5000/health
# {"status":"healthy","service":"Open Deception Platform API"}
```

### Docker Compose

**Prerequisites:** Docker Engine or Docker Desktop with Docker Compose v2

Docker Desktop is suitable for evaluating the platform, but it delivers every connection from the gateway of the Compose network, so events do not carry the addresses of the clients. To capture real traffic, run the stack on Docker Engine for Linux. See [Client addresses](docs/networking.md#client-addresses).

```bash
# 1. Clone the repo
git clone https://github.com/will-bates11/Open-Deception-Platform.git
cd Open-Deception-Platform

# 2. Create your environment file
python scripts/configure_env.py

# 3. Start all services
docker compose up -d --build --wait --wait-timeout 180
```

| Service    | URL                         |
|------------|-----------------------------|
| API        | http://localhost:5000       |
| Dashboard  | http://localhost:3000       |
| Prometheus | http://localhost:9090       |
| Grafana    | http://localhost:3001       |

To stop all services:

```bash
docker compose down
```

The Compose stack publishes every built-in honeypot port plus bounded custom TCP and UDP ranges. See [Honeypot listener networking](docs/networking.md) before exposing a deception host to untrusted networks.

---

### Kubernetes

`kubernetes/` contains a Kustomize deployment of the whole platform: the API with persistent storage, the dashboard, Prometheus and Grafana, honeypot listener Services, an Ingress for management traffic, and network policies. The manifests contain no credentials and reference images by digest.

```text
kubectl apply -f kubernetes/base/namespace.yaml
scripts/kubernetes_secret.sh
kubectl apply -k kubernetes/overlays/YOUR-OVERLAY
```

Start from `kubernetes/overlays/example` and follow [kubernetes/README.md](kubernetes/README.md) for the topology, image and host name settings, storage and backup, and validation.

## Configuration

Runtime settings use environment variables, plus one supported YAML logging key. Run `python scripts/configure_env.py` to create `.env` without replacing an existing file. [Runtime configuration status](docs/configuration.md) distinguishes implemented, Compose-only, standalone, and parsed-only settings.

### Core Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `JWT_SECRET_KEY` | generated | Secret used to sign JWT tokens. `scripts/configure_env.py` writes a random value. If it is unset or a placeholder, the API generates a key and stores it in `data/jwt_secret` outside production, and refuses to start in production. |
| `API_ENVIRONMENT` | `development` | Runtime mode: `development`, `testing`, or `production`. Invalid values stop startup. |
| `API_DEBUG` | `false` | Show internal error details only in development. Production requires `false`. |
| `ADMIN_PASSWORD` | generated | Initial password for the admin account, applied when the user database is first created (required in production). |
| `VIEWER_PASSWORD` | generated | Initial password for the read-only viewer account, applied when the user database is first created (required in production). |
| `DATABASE_URL` | `sqlite:///data/open_deception.db` | SQLite or PostgreSQL URL for users and assets. SQLite also enables persistent events. |
| `EVENTS_DB_PATH` | next to the SQLite database | Path of the SQLite event store. Set it explicitly to persist events when `DATABASE_URL` is PostgreSQL. |
| `EVENT_RETENTION_DAYS`, `EVENT_MAX_ROWS` | unset | Optional event retention limits by age and by row count. Without them the event store grows without bound. |
| `CORS_ORIGINS` | `http://localhost:3000` | Comma-separated list of allowed CORS origins. |
| `LOG_FORMAT` | plain text | Set to `json` for structured JSON logging. |
| `CONFIG_PATH` | `config/config.yaml` | Path to YAML configuration. Only the root `log_level` key is consumed. |
| `HONEYPOT_TCP_PORT_RANGE` | `10000-10009` | Custom TCP listener range published by Compose and enforced by the API. |
| `HONEYPOT_UDP_PORT_RANGE` | `10000-10009` | Custom UDP listener range published by Compose and enforced by the API. |
| `HONEYPOT_FTP_HOST_PORT`, `HONEYPOT_SSH_HOST_PORT`, `HONEYPOT_TELNET_HOST_PORT`, `HONEYPOT_SMTP_HOST_PORT`, `HONEYPOT_MYSQL_HOST_PORT`, `HONEYPOT_HTTP_HOST_PORT` | `2121`, `2222`, `2323`, `2525`, `3307`, `8080` | Host TCP ports that Compose maps to the built-in listeners. Set one to the standard port of its service to receive traffic there; see [Standard service ports](docs/networking.md#standard-service-ports). |
| `HONEYPOT_DNS_HOST_PORT` | `15353` | Host UDP port mapped to DNS port 5353, avoiding common mDNS conflicts. |
| `HONEYPOT_BIND_HOST` | `0.0.0.0` in containers | Listener bind address forced by the container deployment. |
| `EVENT_TRUSTED_PROXY_CIDRS` | empty | Comma-separated proxy addresses allowed to provide the canonical client address through `Forwarded` or `X-Forwarded-For`. |

## Honeypot Listener Networking

Docker Compose uses bounded published TCP and UDP ranges. Kubernetes publishes the same bounded ranges through load balancer Services that preserve client addresses, or, as an alternative, runs the API pod on the network of a dedicated, firewalled deception node. Management ports must remain restricted to administrator and monitoring networks.

The complete architecture, firewall guidance, range configuration, collision behavior, and host-side protocol test are documented in [docs/networking.md](docs/networking.md).

Asset configuration updates use restart-based application for every field. No honeypot field currently supports in-place live reload. `PUT /assets/{asset_id}/config` validates the merged configuration, replaces the listener, and persists the effective configuration only after the replacement starts. If startup or persistence fails, the previous listener and stored record are restored.

Each honeypot presents a configurable identity so that deployments do not share recognizable defaults. Set these fields in the asset configuration:

| Type | Field | Default | Effect |
|------|-------|---------|--------|
| Telnet | `hostname` | `ubuntu-srv01` | Host name in the prompt, `hostname`, and `uname` |
| MySQL | `server_version` | `5.7.42-0ubuntu0.18.04.1` | Version announced in the handshake |
| DNS | `answer_address`, `answer_address_v6` | `10.20.30.40`, `fd00:10:20:30::40` | Addresses returned for A and AAAA queries |
| DNS | `version_string` | `9.18.18-0ubuntu0.22.04.2-Ubuntu` | Answer to a `version.bind` TXT query |
| DNS | `tcp` | `false` | Also answer DNS over TCP on the same port number |
| SMTP | `hostname`, `software` | `mail01.localdomain`, `Postfix` | Greeting and EHLO identity |
| SSH | `banner` | `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` | Protocol banner |
| FTP | `banner` | `220 FTP Server ready.` | Greeting |
| FTP | `passive_ports` | unset | Port range for passive data connections, as `START-END`, at most 100 ports |
| FTP | `passive_address` | address the client connected to | IPv4 address announced in the `PASV` reply, for servers behind address translation |
| FTP | `max_upload_bytes` | `1048576` | Largest upload that is read in full, capped at 16 MiB |
| HTTP | `response_type` | `default` | Page and `Server` header (`default`, `apache`, `nginx`, `wordpress`) |
| HTTP | `paths` | built-in decoys | Responses for specific request paths, described below |

The HTTP honeypot answers by path, the way the server it imitates would. The landing page is served at `/` and its index document. Every unknown path gets that server's own `404 Not Found` page, because a host that returns `200` for any path is recognised as a trap. `/.env`, `/.git/config`, `/.htaccess`, `/.htpasswd`, and `/server-status` return `403 Forbidden`. The `default` profile serves a login form at `/admin`, `/admin/login.php`, and `/login`; the `wordpress` profile serves `/wp-login.php`, redirects `/wp-admin/` to it, and answers `/xmlrpc.php`; the `apache` and `nginx` profiles imitate a fresh install and serve nothing else. Each request is recorded with the status that was returned.

`paths` adds responses or replaces built-in ones. It maps a request path to `status` (200 to 599, default 200), `body` (text, at most 64 KiB), `content_type` (default `text/html`), and an optional `location` for redirects, for up to 200 paths:

```json
{"type": "http", "config": {"port": 8080, "response_type": "nginx", "paths": {
  "/api/health": {"status": 200, "content_type": "application/json", "body": "{\"status\":\"ok\"}"},
  "/old-portal": {"status": 301, "location": "/portal/"}
}}}
```

DNS MX and NS answers are derived from the queried zone. DNS responses return the recursion-desired flag as the query sent it. With `tcp` set to `true` the DNS honeypot also listens on TCP; in a deployment with a bounded published range that port has to be inside `HONEYPOT_TCP_PORT_RANGE` as well as the UDP range, and it may not be used by another TCP asset. TCP connections are limited by `max_connections` (default 50) and closed after 15 seconds. SSH host keys (RSA, ECDSA, and Ed25519) are stored per asset under `runtime/` in the data directory, so the key fingerprint stays the same across restarts and is deleted with the asset.

The Telnet honeypot presents a small Linux shell after login. It keeps a working directory and a per-session filesystem, so `cd /tmp && ls`, `touch`, `chmod`, redirection, command lists (`;`, `&&`, `||`), and simple pipelines behave as expected. `busybox` runs its applets and answers an unknown applet with `applet not found`, the reply that botnet loaders test for. `wget`, `curl`, `tftp`, and `ftpget` never open a connection: the requested address is recorded as a `telnet_download_attempt` event (high severity) and the output of a completed transfer is printed, so the session continues to the next step. A host name in such an address is not looked up and is reported as unresolvable.

The FTP honeypot supports passive mode (`PASV` and `EPSV`), so clients can list directories and upload. Each data connection uses its own short-lived listener and is accepted only from the address of the control connection. An upload is read up to `max_upload_bytes`, and its size and SHA-256 hash are recorded in the `ftp_file_upload` event; the content is not written to disk, parsed, or executed, and it is not available through the API or the dashboard. Downloads are recorded and refused. Active mode (`PORT`, `EPRT`) is refused, so the honeypot never opens a connection to an address chosen by a client.

Where the deployment publishes a bounded TCP range (`HONEYPOT_TCP_PORT_RANGE`, as Docker Compose does), set `passive_ports` to ports inside that range, for example `"passive_ports": "10005-10009"`; without it passive mode stays off, because a port chosen by the operating system would not be reachable. The API rejects a range that is not published or that overlaps another asset. Without a bounded range the operating system assigns the data port.

The SMTP honeypot accepts `HELO`, `EHLO`, `AUTH PLAIN`, `AUTH LOGIN`, `MAIL`, `RCPT`, and `DATA`. It records submitted credentials as `smtp_auth_attempt` events and accepted messages as `smtp_message_received` events. Optional SMTP asset configuration: `hostname` (default `mail01.localdomain`), `software` (default `Postfix`), `accept_auth` (default `true`; `false` answers every AUTH with 535), and `max_message_bytes` (stored message content cap, default 65536, bounded to 1024 through 1048576). TLS is not offered.

Honeypot listeners are restored when the API starts. Every persisted asset that was not stopped by an operator is started again from its stored configuration, and stopped assets stay stopped until they are started. An asset that cannot be restored (for example because its port is taken) is reported with status `error` and a `status_reason`. A periodic health check marks an asset `unhealthy` when its listener is expected to run but does not, and returns it to `running` when it recovers. Stopped assets are never counted as unhealthy.

### Production Checklist

- [ ] Set `JWT_SECRET_KEY` to a random 32-byte secret (`python -c "import secrets; print(secrets.token_urlsafe(32))"`)
- [ ] Set `API_ENVIRONMENT=production` and `API_DEBUG=false`
- [ ] Set `ADMIN_PASSWORD` and `VIEWER_PASSWORD` to strong passwords
- [ ] Set `DATABASE_URL` to a persistent SQLite path or a PostgreSQL connection string
- [ ] Set `CORS_ORIGINS` to your actual dashboard domain
- [ ] Set `EVENT_RETENTION_DAYS` or `EVENT_MAX_ROWS` to bound event storage, and include the data directory in your backups
- [ ] Set `METRICS_TOKEN` (and configure the same token in Prometheus) or `ENABLE_METRICS=false` if the management port is reachable by anything other than your Prometheus server

Production startup fails closed when debug mode is enabled, the JWT secret is a known placeholder or shorter than 32 characters, account passwords are missing, shared, default, or shorter than 12 characters, or CORS origins are not explicit HTTPS origins. `ADMIN_PASSWORD` and `VIEWER_PASSWORD` are bootstrap values: they are applied only when the user database is first created, and changing them later does not change an existing account. Change a password with `POST /auth/password` (your own), `PUT /users/{username}/password` (administrators), the matching CLI commands, or offline with `python scripts/reset_password.py USERNAME`, which works on the database directly when no administrator can sign in. A password change, reset, or deactivation ends every existing session of that account. New passwords must be at least 12 characters. Production refuses to start while an active account still has a well-known default password.

There are no default credentials in any mode. `scripts/configure_env.py` generates `JWT_SECRET_KEY`, `ADMIN_PASSWORD`, `VIEWER_PASSWORD`, and `GF_ADMIN_PASSWORD` into `.env` (readable by the owner only). If the API starts outside production without configured account passwords, it generates them once and writes them to `data/initial_credentials.txt`; the log names that file and never contains the passwords. Docker Compose refuses to start until `.env` provides these values.

When TLS terminates at nginx or another trusted reverse proxy, users must access the dashboard over HTTPS. Production authentication cookies always include the `Secure` attribute, so the proxy must forward requests from an HTTPS browser origin and pass `X-Forwarded-Proto` as shown in `nginx/nginx.conf`.

---

## CLI Usage

The CLI communicates with the API over HTTP. Authenticate once and the token is saved to `~/.odp-token`, readable by your user only. `ODP_TOKEN` supplies a token without a file; prefer it to `--token`, because command-line arguments are visible to other local users. API errors are printed as a single message and the command exits with status 1.

```bash
# Authenticate, and later revoke the token and delete the saved copy
python cli/cli.py login
python cli/cli.py logout

# Check API health and deployment capacity
python cli/cli.py status
python cli/cli.py capacity

# List deployed assets with their listener, or show one
python cli/cli.py list
python cli/cli.py show <asset-id>

# Deploy a honeypot
python cli/cli.py deploy http --port 8080
python cli/cli.py deploy ssh --port 2222

# Operate an asset
python cli/cli.py stop <asset-id>
python cli/cli.py start <asset-id>
python cli/cli.py restart <asset-id>
python cli/cli.py config <asset-id> --port 10001 --set hostname=mx.example.org

# Remove a honeypot
python cli/cli.py remove <asset-id>

# Recent alerts, optionally filtered
python cli/cli.py alerts --limit 20
python cli/cli.py alerts --severity high --protocol ssh --from 2026-01-01T00:00:00Z

# Analytics and plugins
python cli/cli.py credentials
python cli/cli.py sources
python cli/cli.py sessions
python cli/cli.py plugins
python cli/cli.py plugins disable siem_connector

# Accounts (administrators), and your own password
python cli/cli.py users list
python cli/cli.py users create alice --role viewer
python cli/cli.py users passwd alice
python cli/cli.py users deactivate alice
python cli/cli.py passwd

# Machine-readable output for any command
python cli/cli.py --json list
```

Use `--api-url` to target a non-local API:

```bash
python cli/cli.py --api-url https://your-server:5000 status
```

Use `--token` to provide a token inline instead of reading from `~/.odp-token`:

```bash
python cli/cli.py --token <jwt> list
```

---

## API Reference

Interactive API documentation is available at runtime:

- Swagger UI: http://localhost:5000/docs
- ReDoc: http://localhost:5000/redoc
- OpenAPI schema: http://localhost:5000/openapi.json

The two viewers load their scripts from cdn.jsdelivr.net. In a browser without internet access they show a notice that points to the schema, which the API serves itself.

### Authentication

```bash
# Get an explicit API-client token
curl -X POST http://localhost:5000/auth/token \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "your-password"}'

# Use the token
curl http://localhost:5000/assets \
  -H "Authorization: Bearer <token>"
```

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/auth/login` | Start an HTTP-only browser cookie session |
| GET | `/auth/session` | Read safe metadata for the active session |
| POST | `/auth/token` | Issue a bearer token for a supported API client |
| POST | `/auth/logout` | Revoke the current session and clear its cookie |
| GET | `/assets` | List all deployed honeypots |
| POST | `/assets` | Deploy a new honeypot |
| DELETE | `/assets/{asset_id}` | Remove a honeypot by ID |
| POST | `/assets/{asset_id}/actions/{action}` | Start, stop, or restart a honeypot runtime |
| GET | `/users` | List accounts (admin) |
| POST | `/users` | Create an account (admin) |
| PUT | `/users/{username}/password` | Reset an account password and end its sessions (admin) |
| POST | `/users/{username}/{state}` | Activate or deactivate an account; `state` is `activate` or `deactivate` (admin) |
| POST | `/auth/password` | Change your own password |
| PUT | `/assets/{asset_id}/config` | Validate and atomically replace an asset configuration |
| GET | `/alerts` | Query recorded events (supports filtering) |
| GET | `/alerts/stream` | Server-Sent Events stream of live alerts, with a `heartbeat` event every 15 seconds |
| GET | `/alerts/{event_id}` | One event by its identifier |
| GET | `/analytics/credentials` | Top username/password combinations |
| GET | `/analytics/sources` | Top source IPs by event count |
| GET | `/analytics/assets` | Event count and latest event time for each asset |
| GET | `/analytics/sessions` | Session summaries |
| GET | `/system/status` | Version, uptime, state of each dependency (including whether events still carry client addresses), storage, session policy, and monitoring settings |
| GET | `/plugins` | Loaded plugins with their status and delivery counters |
| POST | `/plugins/{plugin_name}/test` | Ask a plugin to test the external system it delivers to (administrators) |
| GET | `/metrics` | Prometheus metrics |
| GET | `/health` | Health check |

### Alert Filtering

The `/alerts` endpoint accepts the following query parameters:

| Parameter | Type | Description |
|-----------|------|-------------|
| `limit` | int | Max results (default: 50, max: 500) |
| `offset` | int | Pagination offset |
| `event_type` | string | Filter by event type |
| `honeypot_type` | string | Filter by honeypot type |
| `protocol` | string | Filter by canonical protocol |
| `severity` | string | Filter by severity |
| `time_from` | ISO8601 | Events from this timestamp |
| `time_to` | ISO8601 | Events up to this timestamp |
| `source_ip` | string | Filter by attacker IP |
| `source_port` | int | Filter by canonical source port |
| `session_id` | string | Filter by session |

Responses for roles without `credentials:read` (the viewer role) retain investigation context such as event type, severity, source, session, and usernames, but replace captured secrets with `[redacted]`. This covers fields named password, credential, token, cookie, authorization, and secret, and also attacker-supplied free text in which credentials commonly appear: HTTP request bodies and query strings, shell command text and output, SQL text, FTP command arguments, matched attack patterns, and SMTP message content. Administrators receive the original event payload. The same rule applies to `/alerts`, `/dashboard/activity`, and the live event stream.

---

## Dashboard

The React dashboard (served on port 3000 with Docker Compose) provides:

- **Overview:** asset coverage, event volume, high-severity activity, and distinct sources for a selectable time range (1h, 6h, 24h, 7d, 30d)
- **Activity trend:** events over time with a text summary and a data table holding the same values
- **Severity, protocol, and technique breakdowns:** where captured activity lands and how it is classified, each state labelled in text
- **High-priority activity:** the newest high-severity events with a link into the investigation queue
- **Attacker intelligence:** the most active source addresses and, for administrators, the most frequently attempted credentials
- **Asset management:** deploy, inspect, filter, clone, export, start, stop, restart, and remove honeypots
- **Alert investigation:** searchable and restorable views, severity and protocol filtering, pagination, correlation timelines, source/session/asset/protocol pivots, exact timestamps, and safe JSON evidence export
- **Settings:** personal preferences (theme, density, time zone, refresh interval, own password) kept apart from the platform sections: platform health with a connection test and the state of each dependency, integrations with delivery status and a webhook test, and, for administrators, accounts and the session policy

#### Keyboard and accessibility

Every workflow can be completed with the keyboard. `Ctrl+K` (or `Cmd+K`) opens the command palette for navigation, the first Tab stop on each page is a link that skips to the main content, `Escape` closes dialogs, drawers, and menus and returns focus to the control that opened them, and the settings sections follow the arrow, Home, and End keys. The interface reflows down to 320 pixels wide, supports 200 percent zoom, honors the reduced motion and forced colors settings of the operating system, and never conveys a state by color alone.

The dashboard targets WCAG 2.2 level AA. The automated checks that enforce it, and the manual keyboard and screen reader scripts, are described in [dashboard/ACCESSIBILITY.md](dashboard/ACCESSIBILITY.md).

#### Live updates and refresh

The alert queue opens the `/alerts/stream` Server-Sent Events stream with the session cookie and reloads its current page when an event arrives, so new activity appears within about a second. While the stream is connected the queue does not poll.

If the stream fails it is reopened after 1 second, then 2, 4, and so on up to 30 seconds. After three failed attempts in a row the queue reports that the stream is unavailable and polls instead, while reconnect attempts continue; when one succeeds the queue reloads once and returns to the stream. The server sends a heartbeat every 15 seconds, and a stream that stays silent for 45 seconds is treated as failed. The state (live, connecting, reconnecting, polling, paused, or refresh failed) and the time of the last received event are shown next to the queue controls.

The refresh interval in Settings (10, 30, or 60 seconds) applies to every view that polls: the overview, assets, capacity, the platform status indicator, and the alert queue when it is polling. The alert queue polls three times as often as the selected interval, but not more often than every 5 seconds.

### Screenshots

These were captured from a running Docker Compose stack with all seven honeypot types deployed. The events are real: for about thirty minutes, scripted clients in 36 containers connected to every listener and behaved like common scanners and brute-force tools, at a steady rate with one burst in the middle. Every address shown is a private Docker network address and every credential is a test value.

![Sign-in page with username and password fields](docs/images/sign-in.png)

![Overview for the past hour: seven running assets, 47,863 events from 36 sources, and an activity trend with a steady trickle and one spike](docs/images/overview-1h.png)

![Overview in the dark theme](docs/images/overview-dark.png)

![Asset list with seven running honeypots, their listeners, and event counts](docs/images/assets.png)

![Topology view of the platform and its seven listeners](docs/images/assets-topology.png)

![Deployment dialog, step one: choosing one of seven protocols](docs/images/deploy-protocol.png)

![Asset details with runtime configuration and recent traffic](docs/images/asset-inspect.png)

![Alert queue with totals, search, and filters for severity, protocol, time range, and sort](docs/images/alerts.png)

![Alert queue in the dark theme](docs/images/alerts-dark.png)

![Investigation detail for an FTP sign-in attempt: normalized evidence, correlation pivots, and the masked captured password](docs/images/detail-summary.png)

![Timeline tab listing the events of the same session in order](docs/images/detail-timeline.png)

![Preferences: theme, density, time zone, refresh interval, and changing your own password](docs/images/settings-preferences.png)

![Platform health: API connection, dependencies, event storage, monitoring, and deployment capacity](docs/images/settings-health.png)

![Integrations: delivery counters and the SIEM webhook](docs/images/settings-integrations.png)

![Accounts: the account list, the form for a new account, and the session policy](docs/images/settings-accounts.png)

![Search dialog listing every destination](docs/images/search.png)

<img src="docs/images/mobile-overview.png" alt="Overview at 390 pixels wide" width="390">

## Monitoring and Alerting

### Prometheus

Prometheus scrapes metrics from the API at `http://api:5000/metrics` every 15 seconds.

Available metrics include connection counts per honeypot type, event totals, and error rates. See `monitoring/prometheus.yml` for the full scrape configuration.

### Grafana

Grafana is pre-provisioned at `http://localhost:3001` (default login: admin / value of `GF_ADMIN_PASSWORD`).

Dashboards are loaded from `monitoring/grafana/dashboards/`. Alert rules can be configured in `monitoring/rules/`.

### Alerting Rules

Drop your Prometheus alerting rule files into `monitoring/rules/`. They are mounted read-only into the Prometheus container. Example rule to alert on high connection rate:

```yaml
groups:
  - name: honeypot_alerts
    rules:
      - alert: HighConnectionRate
        expr: rate(honeypot_connections_total[5m]) > 10
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: High connection rate on {{ $labels.honeypot_type }}
```

---

## Plugins

Plugins live in the `plugins/` directory and are loaded automatically at startup. Each plugin extends `core.plugin_manager.Plugin`. Two optional methods feed the Integrations section of the dashboard: `describe()` returns the plugin's status (never a credential), and `test_connection()` checks the external system it delivers to and returns `target`, `ok`, `detail`, and `tested_at`.

The bundled `siem_integration` plugins forward events to a SIEM in two ways. The webhook plugin posts each event as JSON to any HTTP receiver that accepts a JSON body. It sends an optional shared secret in the `X-Webhook-Secret` header and no other credential, so a receiver that requires its own `Authorization` header needs a collector in between. Configure it via environment variables:

```bash
SIEM_WEBHOOK_URL=https://your-siem/collector
SIEM_WEBHOOK_SECRET=your-shared-secret
```

The plugin reports its destination as scheme, host, and port only, because webhook addresses often carry a token in the path or query string. `POST /plugins/siem_connector/test` sends one marked test event to the configured webhook and returns the outcome; the request cannot name a different destination.

The syslog plugin sends each event as an RFC 5424 message over UDP, TCP, or TLS, with the event as JSON or as a CEF line:

```bash
SIEM_SYSLOG_HOST=logs.example.com
SIEM_SYSLOG_PROTOCOL=tls
SIEM_SYSLOG_FORMAT=cef
```

[Syslog forwarding](docs/event-schema.md#syslog-forwarding) describes the message layout, the CEF fields, and how delivery failures are handled. Both plugins can run at the same time.

Enable or disable plugins via the API:

```bash
curl -X POST http://localhost:5000/plugins/siem_integration/enable \
  -H "Authorization: Bearer <token>"
```

---

## Development

```bash
# Run tests
make test

# Lint (ruff)
make lint

# Format code
make format

# Run lint and tests together
make check
```

The test suite targets `core/`, `api/`, and `honeypots/` with a 60% minimum coverage threshold.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to submit issues and pull requests.

---

## Security

See [SECURITY.md](SECURITY.md) for security best practices and the process for reporting vulnerabilities.

---

## License

This project is open source. See the [LICENSE](LICENSE) file for details.
