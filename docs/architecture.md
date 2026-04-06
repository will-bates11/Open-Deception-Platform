# Architecture

## System Overview

The Open Deception Platform is a modular framework for deploying, managing, and monitoring network honeypots. It is built around a central REST API backed by a plugin-driven event system. Components communicate through an internal event bus rather than direct coupling, making it straightforward to add new honeypot types or integration plugins without touching existing code.

## Technology Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| API | FastAPI + Uvicorn | REST API and interactive docs |
| Async networking | Twisted | DNS, SMTP, MySQL, and Telnet honeypots |
| SSH protocol | Paramiko | SSH honeypot key exchange and auth simulation |
| ORM | SQLAlchemy + Alembic | Database access and schema migrations |
| Database | SQLite (default) / PostgreSQL | Event and asset persistence |
| Auth | python-jose + passlib | JWT token signing and password hashing |
| Rate limiting | slowapi | Per-endpoint request throttling |
| Metrics | Prometheus Client | Operational metrics and alerting |
| Frontend | React | Dashboard and analytics UI |
| Monitoring | Prometheus + Grafana | Metrics collection and visualisation |
| Containers | Docker + Kubernetes | Deployment and orchestration |

## Component Architecture

### Core System

```
core/
  orchestrator.py        # Honeypot lifecycle management
  asset_manager.py       # Asset inventory and status tracking
  plugin_manager.py      # Dynamic plugin loading and event fanout
  event_bus.py           # Internal event distribution with SQLite persistence
  brute_force_detector.py # Credential-stuffing and brute-force detection
  reactor_manager.py     # Shared Twisted reactor for multi-honeypot support
  logging_service.py     # Structured JSON logging (structlog)
  monitoring.py          # Prometheus metrics registration
```

**Orchestrator** is the central coordinator. It accepts deploy and remove requests from the REST API, instantiates honeypot objects via `HoneypotFactory`, registers them with the `AssetManager`, and wires their event callbacks to the `EventBus`.

**AssetManager** maintains the authoritative list of deployed assets. It persists to SQLite by default and falls back to a JSON file when no database is configured.

**EventBus** receives raw events from honeypots, persists them to the database, and fans them out to registered subscribers (plugins, the brute-force detector, and any real-time consumers).

**PluginManager** loads plugins from the configured plugin directory at startup and forwards relevant events to each plugin's `handle_event` method.

**ReactorManager** ensures only one Twisted reactor is started regardless of how many Twisted-based honeypots are active, preventing thread and lifecycle conflicts.

### Honeypot System

All honeypots extend `BaseHoneypot` (`honeypots/base.py`), which provides standardised:
- Connection tracking and session ID generation
- Event callback interface (`on_event`)
- Severity classification
- Structured logging

| Type | Protocol | Default Port | Implementation |
|------|----------|-------------|----------------|
| HTTP | TCP | 8080 | Socket-based; multiple response templates (default, WordPress, Apache, Nginx); detects SQL injection, XSS, path traversal, command injection, and common scanners |
| FTP | TCP | 2121 | Socket-based; fake filesystem with directory operations and file access tracking |
| SSH | TCP | 2222 | Paramiko-based; proper SSH handshake, banner grabbing, and auth attempt logging |
| DNS | UDP | 5353 | Twisted-based; query logging and DNS tunnel detection |
| SMTP | TCP | 2525 | Twisted-based; email interception and auth attempt tracking |
| MySQL | TCP | 3307 | Twisted-based; full MySQL handshake framing, query logging, and attack detection |
| Telnet | TCP | 2323 | Twisted-based; shell simulation, command logging, and suspicious command detection |

Honeypots are created by `HoneypotFactory` (`honeypots/factory.py`), which maps type strings to the appropriate class.

### REST API

```
api/
  app.py        # FastAPI application: routes, middleware, startup/shutdown
  auth.py       # JWT token creation and validation; role checks
  database.py   # SQLAlchemy engine and session factory
  config.py     # Configuration loading from environment and YAML
  routers/
    health.py   # /health endpoint
```

Key endpoints:

| Method | Path | Description |
|--------|------|-------------|
| POST | `/login` | Obtain a JWT token |
| GET | `/assets` | List deployed assets |
| POST | `/assets/deploy` | Deploy a new honeypot |
| POST | `/assets/remove` | Remove a deployed honeypot |
| GET | `/assets/{id}` | Get asset status |
| GET | `/events` | Query captured events |
| GET | `/analytics/credentials` | Top credential attempts |
| GET | `/analytics/sources` | Top source IPs |
| GET | `/analytics/sessions` | Recent sessions |
| GET | `/health` | API health check |
| GET | `/metrics` | Prometheus metrics |

All endpoints except `/health` and `/login` require a valid JWT `Authorization: Bearer` header.

### Plugin System

Plugins live in the `plugins/` directory. Each plugin is a Python package with a `plugin.json` manifest and a class implementing `handle_event(event)`. The `PluginManager` discovers and loads plugins at startup, then delivers events as they arrive.

The bundled `siem_integration` plugin (`plugins/siem_integration/`) demonstrates forwarding events to an external SIEM or log aggregation endpoint.

## Data Flow

### Deployment

```
Client request
  -> FastAPI /assets/deploy
  -> Orchestrator.deploy_asset()
  -> HoneypotFactory.create()
  -> Honeypot.start()
  -> AssetManager.add_asset()
  -> Response with asset ID
```

### Event capture

```
Attacker connection
  -> Honeypot (raw protocol handler)
  -> on_event callback
  -> EventBus.publish()
  -> [SQLite persistence, BruteForceDetector, PluginManager fanout]
  -> SIEM plugin / Prometheus metrics / API /events endpoint
```

## Deployment Architecture

### Docker Compose (recommended for development and small deployments)

```
docker-compose.yml
  api          # FastAPI on port 5000
  dashboard    # React on port 3000
  prometheus   # Metrics collection on port 9090
  grafana      # Dashboards on port 3001
```

The API container exposes honeypot ports at runtime as each honeypot is deployed.

### Kubernetes

Basic manifests are provided in `kubernetes/`:
- `deployment.yaml`: Single-replica API deployment
- `service.yaml`: ClusterIP service (port 80 to container 5000)

For production, consider adding:
- A `HorizontalPodAutoscaler` for the API
- Separate `Deployment` objects for honeypots so they can be scaled independently
- A `PersistentVolumeClaim` for the SQLite database (or switch to PostgreSQL)
- An `Ingress` with TLS termination in front of the API

### Bare Metal

Run the API with `uvicorn api.app:app --host 0.0.0.0 --port 5000` behind an nginx reverse proxy. Use a process supervisor (systemd, supervisor) to manage the process lifecycle. Store logs in a directory readable by your log aggregation stack.

## Security Architecture

1. **Authentication**: JWT HS256 tokens with configurable expiry. Two roles: `admin` (full access) and `viewer` (read-only).
2. **Rate limiting**: slowapi applies per-IP request limits on all endpoints.
3. **Input validation**: Pydantic models enforce types, lengths, and patterns on all request bodies.
4. **Network isolation**: Honeypots should be deployed in a separate network segment from the management API. Use firewall rules to prevent honeypot processes from reaching internal infrastructure.
5. **Least privilege**: The API process does not require root. Honeypots use high ports (> 1024) by default.

## Monitoring and Observability

- **Prometheus** scrapes `/metrics` from the API; alert rules are defined in `monitoring/rules/alerts.yml`
- **Grafana** is pre-provisioned with a dashboard (`monitoring/grafana/dashboards/open-deception.json`) showing event rates, top attackers, and honeypot status
- **Structured logging** via structlog writes JSON lines to the configured `LOG_DIR`; each log entry includes a trace ID, component name, and severity
