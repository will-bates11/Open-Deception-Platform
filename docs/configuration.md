# Runtime configuration status

Open Deception Platform reads `.env` from the repository root. Docker Compose first loads `.env.example` for development defaults, then overlays an optional `.env` file. Run `python scripts/configure_env.py` to create `.env` without replacing an existing file.

Configuration status has these meanings:

- **Implemented**: the runtime consumes and enforces the value.
- **Compose**: Docker Compose consumes the value before the container starts.
- **Standalone**: only the standalone honeypot container runner consumes the value.
- **Parsed only**: the settings model accepts the value, but current runtime behavior does not use it. Do not rely on it for enforcement.

## Implemented and deployment settings

| Variable | Status | Consumer and behavior |
| --- | --- | --- |
| `API_ENVIRONMENT` | Implemented | Selects `development`, `testing`, or `production` security behavior. |
| `API_DEBUG` | Implemented | Allows detailed errors only in development. Production requires `false`. |
| `JWT_SECRET_KEY` | Implemented | Signs session tokens. Production requires a nondefault value of at least 32 characters. Outside production an unset or placeholder value is replaced by a generated key stored in `jwt_secret` next to the SQLite database. |
| `JWT_ALGORITHM` | Implemented | Selects the JWT signing algorithm. The supported deployment uses `HS256`. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Implemented | Controls session-token lifetime. |
| `AUTH_COOKIE_NAME` | Implemented | Selects the HTTP-only browser session cookie name. |
| `AUTH_COOKIE_PATH` | Implemented | Restricts the browser session cookie path. The supported default is `/`. |
| `AUTH_COOKIE_DOMAIN` | Implemented | Optionally shares the browser session cookie across trusted subdomains. Leave unset for host-only cookies. |
| `AUTH_COOKIE_SAMESITE` | Implemented | Selects `lax`, `strict`, or `none` for browser session cookies. The supported default is `lax`. |
| `ADMIN_PASSWORD` | Implemented | Seeds the administrator password when the user database is empty. When unset outside production, a random password is generated and written to `initial_credentials.txt` next to the SQLite database. |
| `VIEWER_PASSWORD` | Implemented | Seeds the viewer password when the user database is empty, with the same generated fallback. |
| `DATABASE_URL` | Implemented | Selects shared SQLite or PostgreSQL storage for users, assets, and token revocations. SQLite also enables the separate `data/events.db` event store. |
| `EVENTS_DB_PATH` | Implemented | Path of the SQLite event store. Defaults to `events.db` in the directory of the SQLite `DATABASE_URL`, so all persistent state moves together. With a PostgreSQL `DATABASE_URL` and no explicit path, events are kept only in a 1000-entry memory buffer and analytics endpoints return empty results. |
| `EVENT_RETENTION_DAYS` | Implemented | Deletes persisted events older than this many days. `0` or unset keeps events indefinitely. Applied at startup and hourly. |
| `EVENT_MAX_ROWS` | Implemented | Keeps at most this many of the newest persisted events. `0` or unset applies no limit. Applied at startup and hourly. |
| `CORS_ORIGINS` | Implemented | Comma-separated browser origins. Production requires explicit HTTPS origins. |
| `LOG_FORMAT` | Implemented | Set to `json` for structured application logs. Any other value uses plain text. |
| `CONFIG_PATH` | Implemented | Selects the YAML file. Only the root `log_level` key is currently consumed. |
| `HONEYPOT_BIND_HOST` | Implemented | Overrides the bind address used for deployed honeypot listeners. |
| `HONEYPOT_TCP_PORT_RANGE` | Implemented and Compose | Enforces and publishes the bounded custom TCP range. |
| `HONEYPOT_UDP_PORT_RANGE` | Implemented and Compose | Enforces and publishes the bounded custom UDP range. |
| `HONEYPOT_FTP_HOST_PORT` | Compose | Maps a host TCP port to the FTP listener on container port 2121. |
| `HONEYPOT_SSH_HOST_PORT` | Compose | Maps a host TCP port to the SSH listener on container port 2222. |
| `HONEYPOT_TELNET_HOST_PORT` | Compose | Maps a host TCP port to the Telnet listener on container port 2323. |
| `HONEYPOT_SMTP_HOST_PORT` | Compose | Maps a host TCP port to the SMTP listener on container port 2525. |
| `HONEYPOT_MYSQL_HOST_PORT` | Compose | Maps a host TCP port to the MySQL listener on container port 3307. |
| `HONEYPOT_HTTP_HOST_PORT` | Compose | Maps a host TCP port to the HTTP listener on container port 8080. |
| `HONEYPOT_DNS_HOST_PORT` | Compose | Maps a host UDP port to container port 5353. |
| `MAX_ASSETS_GLOBAL` | Implemented | Sets the platform-wide asset ceiling. Must be at least 1. |
| `MAX_ASSETS_ADMIN` | Implemented | Sets the combined asset ceiling for administrator-owned assets. |
| `MAX_ASSETS_VIEWER` | Implemented | Sets the viewer role ceiling. Viewers cannot deploy through the current authorization policy, and the safe default is 0. |
| `MAX_ASSETS_PER_USER` | Implemented | Sets the optional per-user asset ceiling. Use `disabled` to turn off only this limit. |
| `ASSET_MAX_CPU_PERCENT` | Implemented | Refuses deployment at or above this host CPU percentage. |
| `ASSET_MIN_MEMORY_AVAILABLE_MB` | Implemented | Refuses deployment below this available-memory threshold. |
| `ASSET_MIN_DISK_FREE_MB` | Implemented | Refuses deployment below this free-disk threshold. |
| `ASSET_MIN_FILE_DESCRIPTORS` | Implemented | Refuses deployment below this remaining descriptor threshold on operating systems that expose descriptor limits. |
| `MAX_UNHEALTHY_ASSETS` | Implemented | Refuses deployment when the number of unhealthy assets exceeds this threshold. The safe default requires unhealthy assets to be repaired or removed first. |
| `EVENT_TRUSTED_PROXY_CIDRS` | Implemented | Allows listed proxies to provide canonical client addresses through forwarding headers. |
| `ENABLE_METRICS` | Implemented | Serves Prometheus metrics at `/metrics` (default `true`). `false` makes the endpoint return 404. |
| `METRICS_TOKEN` | Implemented | When set, `/metrics` requires `Authorization: Bearer <token>`. Unset leaves the endpoint open to anything that can reach the management port. |
| `API_DOCS_ENABLED` | Implemented | Serves `/docs`, `/redoc`, and `/openapi.json`. Defaults to enabled outside production and disabled in production. |
| `SIEM_WEBHOOK_URL` | Implemented | Enables event delivery by the bundled SIEM plugin. |
| `PLUGIN_QUEUE_SIZE` | Implemented | Capacity of the plugin delivery queue (default `10000`). Plugin hooks run on a dedicated worker; when the queue is full, new notifications are dropped and counted in `honeypot_plugin_dispatch_total{outcome="dropped"}`. |
| `SIEM_WEBHOOK_SECRET` | Implemented | Adds the shared secret to SIEM webhook requests. |
| `SIEM_SYSLOG_HOST` | Implemented | Enables syslog forwarding to this host name or address. |
| `SIEM_SYSLOG_PORT` | Implemented | Port of the syslog receiver. Defaults to 514, or 6514 when the protocol is `tls`. |
| `SIEM_SYSLOG_PROTOCOL` | Implemented | `udp`, `tcp` (default), or `tls`. |
| `SIEM_SYSLOG_FORMAT` | Implemented | Message body: `json` (default) or `cef`. |
| `SIEM_SYSLOG_CA_FILE` | Implemented | CA bundle that the TLS certificate of the receiver must chain to. Defaults to the system trust store. |
| `DASHBOARD_API_URL` | Compose | Address browsers use to reach the API, passed to the dashboard container as `API_URL` and applied at container start (default `http://localhost:5000`). |
| `GF_ADMIN_PASSWORD` | Compose | Sets the Grafana administrator password. Required by Compose; generated by `scripts/configure_env.py`. |
| `OPEN_DECEPTION_API_URL` | Implemented | Changes the default API URL used by the CLI. |
| `HONEYPOT_TYPE` | Standalone | Selects the protocol for a standalone honeypot container. |
| `HONEYPOT_ID` | Standalone | Sets the standalone honeypot identifier. |
| `HONEYPOT_HOST` | Standalone | Sets the standalone listener bind address. |
| `HONEYPOT_PORT` | Standalone | Sets the standalone listener port. |

## Parsed but not enforced

These names exist in the settings model for compatibility or planned work. Setting them does not currently change the corresponding runtime behavior.

| Variable | Status | Current behavior |
| --- | --- | --- |
| `API_HOST` | Parsed only | Start commands explicitly bind the API. |
| `API_PORT` | Parsed only | Start commands explicitly select port 5000. |
| `LOG_LEVEL` | Parsed only | Use the root `log_level` key in `CONFIG_PATH`. |
| `METRICS_PORT` | Parsed only | Metrics are served by the API on its own port. |
| `ASSET_DEPLOYMENT_TIMEOUT` | Parsed only | No deployment timeout currently consumes this value. |
| `PLUGIN_DIR` | Implemented | Directory the plugin manager loads plugins from. Defaults to the bundled `plugins` directory, which is also copied into the API image at `/app/plugins`. |
| `ENABLED_PLUGINS` | Parsed only | Plugins are discovered by the plugin manager instead. |

Keys previously shown for Redis, database pools, application TLS certificate paths, file logging, nested YAML sections, email, and dashboard features are not implemented. They have been removed from active templates. Terminate TLS at the documented reverse proxy, and use the platform features that are explicitly described as implemented.

## YAML configuration

Both `config/config.yaml` and the packaged fallback `api/config/config.yaml` contain the same supported schema. Only this root key is consumed:

```yaml
log_level: INFO
```

All security, database, listener, and integration settings use the environment variables above. Unknown YAML keys may load without an error, but they have no runtime effect.
