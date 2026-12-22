# Changelog

All notable changes to the Open Deception Platform project.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- A syslog plugin forwards events as RFC 5424 messages over UDP, TCP, or TLS, with the event as JSON or as a CEF line. It is configured with `SIEM_SYSLOG_HOST`, `SIEM_SYSLOG_PORT`, `SIEM_SYSLOG_PROTOCOL`, `SIEM_SYSLOG_FORMAT`, and `SIEM_SYSLOG_CA_FILE`, reports its state and undelivered events in the Integrations section, and supports the connection test. `docs/event-schema.md` describes the message layout and the CEF fields.
- Compose maps each built-in TCP listener from a configurable host port: `HONEYPOT_FTP_HOST_PORT`, `HONEYPOT_SSH_HOST_PORT`, `HONEYPOT_TELNET_HOST_PORT`, `HONEYPOT_SMTP_HOST_PORT`, `HONEYPOT_MYSQL_HOST_PORT`, and `HONEYPOT_HTTP_HOST_PORT`. The defaults are unchanged. Setting them to 21, 22, 23, 25, 3306, and 80 receives traffic on the standard ports, as `docs/networking.md` describes.
- `GET /system/status` and the platform health section report a `client_addresses` dependency. It is degraded when every event of the past 24 hours came from the default gateway of the API container, which is what a host that replaces client addresses, such as Docker Desktop, produces.
- `docs/networking.md` states for each host platform whether client addresses reach the listeners, which of those results were verified, and how to check a deployment. The README and `SETUP.md` say that Docker Desktop is for evaluation.
- `GET /capacity` reports the listener ports the deployment accepts in `published_ports`: for each of `tcp` and `udp`, the default service ports and the published range, or `null` when the transport is unrestricted.
- Release images for `linux/amd64` are published to the GitHub Container Registry as `ghcr.io/will-bates11/open-deception-api` and `ghcr.io/will-bates11/open-deception-dashboard`. The example Kubernetes overlay references the 1.0.0 images by digest, so a cluster deployment no longer has to build them first.

### Fixed
- Tests that need a port free for both TCP and UDP no longer fail intermittently on Windows. They asked the operating system for a UDP port and tried the same number for TCP, which fails for every try while the UDP port counter is inside a block of TCP ports that Windows reserves for Hyper-V and WSL.
- The container reachability test signs in with the generated `ADMIN_PASSWORD`. It still used a default password that no longer exists, so the documented command failed with 401.
- Typing in a field of a dialog or drawer no longer moves focus to the close button after the first keystroke. A port could only be entered by pasting it or using the arrow keys, because every keystroke re-ran the focus logic of the dialog.
- The deployment dialog rejects a port the deployment does not publish in its network step, where it used to report that preflight passed and leave the refusal of the platform on the page behind the dialog. A refusal from the platform now replaces the preflight result inside the dialog.
- The edit dialog flags a port that another asset uses or that the deployment does not publish before saving, and shows a refusal from the platform inside the dialog.
- Keyboard focus stays inside a dialog or drawer whose content changed after it opened; the first and last controls were remembered from the moment it opened.

## [1.0.0] - 2026-12-21

### Removed
- Python 3.11 support. The lockfiles are compiled for Python 3.15 and the supported versions are Python 3.12 and 3.15.
- The `mysql_connection`, `smtp_connection`, and `telnet_connection` events and their `_connection_lost` counterparts. They duplicated `connection_started` and `connection_closed`, which every protocol emits once per connection. The SMTP envelope that `smtp_connection_lost` carried is now part of `connection_closed`. Integrations that matched the removed names should match `connection_started` or `connection_closed` together with the `protocol` field
- Python 3.10 support. It reached end of life in October 2026, and security fixes for development tooling (`filelock` 4.2 and newer) require Python 3.11. The supported versions are Python 3.11 and 3.12, and both lockfiles are compiled on Python 3.11
- `POST /assets/deploy` and `POST /assets/remove`, deprecated with a sunset date of October 15, 2026; use `POST /assets` and `DELETE /assets/{asset_id}`

### Added
- SQLite-backed event persistence in the EventBus with time-range and source IP filtering
- Per-connection session ID generation and session tracking across all honeypot types
- Brute force detection module: cross-protocol auth failure tracking with configurable thresholds and alerting
- Analytics API endpoints: `/analytics/credentials`, `/analytics/sources`, `/analytics/sessions`
- `time_from` query parameter on all analytics endpoints for time-range filtering
- Full-stack dashboard analytics panel with time-range selector (1 h, 6 h, 24 h, 7 d, 30 d)
- Source IP and credential attempt tables on the dashboard
- Comprehensive project documentation: README, SETUP, architecture reference, CHANGELOG, and design notes
- The Telnet, SMTP, MySQL, and DNS honeypots record `honeypot_started` and `honeypot_stopped`, as HTTP, SSH, and FTP already did, so the event history shows when every listener came up and went down.
- Accessibility is checked against WCAG 2.2 A and AA on every route, state, role, and dialog in both themes, together with page structure, reflow from 320 pixels, 200 percent zoom, text spacing, keyboard operation, and focus visibility. The checks run in CI and block a failing build. `dashboard/ACCESSIBILITY.md` documents the coverage, the manual keyboard and screen reader test scripts, and their execution record
- Settings is now an administration workspace with four sections. Preferences holds personal settings stored in the browser (theme, density, time zone, refresh interval) and changing your own password. Platform health tests the API connection and shows each dependency as healthy, degraded, stale, or unavailable, with version, storage, monitoring, and, for administrators, deployment capacity. Integrations lists plugins with delivery counters, the masked destination, and a test that reports target, result, and time. Accounts, for administrators only, lists, creates, activates, and deactivates accounts, sets passwords, and shows the session policy
- `GET /system/status` reports version, uptime, the state of each dependency, storage, session policy, and monitoring settings; `GET /plugins` includes each plugin's status; `POST /plugins/{name}/test` runs a plugin's connection test
- Density (comfortable or compact) and time zone (browser or UTC) preferences; every timestamp in the dashboard follows the time zone preference
- A complete Kubernetes deployment under `kubernetes/`: Kustomize base for the API with persistent storage, the dashboard, honeypot listener Services that preserve client addresses, an Ingress for management traffic, and network policies; a monitoring layer with Prometheus and Grafana that reuses the repository's alert rules and dashboards; a host-network component for dedicated deception nodes; and example overlays with images pinned by digest. Every container has probes, resource bounds, and a restricted security context, and no credentials are part of the manifests. `scripts/validate_kubernetes.py` checks the rendered overlays, and CI validates them against the Kubernetes schemas and runs `scripts/kubernetes_smoke.sh` in a disposable cluster
- The SSH honeypot offers an Ed25519 host key next to its RSA and ECDSA keys, stored per asset like the others
- The DNS honeypot can answer over TCP on the same port number with the asset setting `tcp`, subject to the same published range and conflict checks as other listeners
- FTP passive mode (`PASV`, `EPSV`): clients can list directories and upload. Uploads are read up to a size limit and recorded with their size and SHA-256 hash without being stored. The asset settings `passive_ports`, `passive_address`, and `max_upload_bytes` control it, and the API checks the passive range against the published range and other assets. The honeypot also answers `FEAT`, `OPTS`, `NOOP`, `CDUP`, and `SIZE`, resolves relative paths, and no longer writes listings to the control connection or with one fixed date
- The Telnet shell tracks a working directory and a per-session filesystem, supports command lists, pipelines, and redirection, emulates `busybox` and its applets, and records the address passed to `wget`, `curl`, `tftp`, or `ftpget` as a `telnet_download_attempt` event without making any outbound request. BusyBox applet probes such as `busybox MIRAI` are classified as suspicious
- The alert queue receives new events over the `/alerts/stream` live stream, reconnects with exponential backoff, falls back to polling after repeated failures, and shows the connection state and the time of the last received event
- `/alerts/stream` sends a `heartbeat` event when it opens and every 15 seconds while idle so that clients can detect a stalled connection
- `GET /alerts/{event_id}` returns one event, and `GET /analytics/assets` returns the event count and latest event time for each asset in a time range
- `GET /alerts` accepts `q` (text search over event type, source address, session, and asset) and `sort` (`newest`, `oldest`, `severity`), and returns a `summary` with the number of high-priority events and unique sources among all matching events
- User management: `GET /users`, `POST /users`, `PUT /users/{username}/password`, `POST /users/{username}/activate|deactivate`, and `POST /auth/password`, with matching `users` and `passwd` CLI commands and an offline `scripts/reset_password.py`
- Event retention by age (`EVENT_RETENTION_DAYS`) and row count (`EVENT_MAX_ROWS`), applied at startup and hourly; both are off by default
- Metrics `honeypot_event_store_rows`, `honeypot_event_store_bytes`, and `honeypot_event_persist_failures_total`
- CLI commands `logout`, `show`, `start`, `stop`, `restart`, `config`, `capacity`, `plugins`, `credentials`, `sources`, and `sessions`, alert filters, a `--json` output flag, and the `ODP_TOKEN` environment variable

### Changed
- Analytics queries optimised to eliminate N+1 database round trips
- `SECURITY.md` names GitHub private vulnerability reporting as the reporting channel and states the expected acknowledgement time.
- A DNS query raises at most one `dns_tunnel_suspected` event. Its `indicators` field lists every matched rule and `reason` joins them, where each rule used to raise its own high severity event.
- The DNS honeypot returns no records for query types it does not know, where it used to return an A record that did not answer the question.
- Runtime and toolchain versions: Python 3.15 and Node.js 26 in the container images and CI, with Python 3.12 still tested. All Python lockfiles are recompiled under Python 3.15, which moves SQLAlchemy to 2.1 and FastAPI, Pydantic, and the development tools to their current releases. Dashboard dependencies move to current releases, including lucide-react 1, vitest 5, jsdom 31, recharts 3.11, and Playwright 1.66 with its pinned container image.
- The HTTP honeypot answers by path instead of returning the same page with status 200 for every request: unknown paths get the imitated server's 404 page, sensitive files return 403, and each profile serves the decoy paths its software would have. Responses carry a `Date` header, a malformed request line gets 400, `HEAD` omits the body, and `http_request` events record the returned `status`. The asset setting `paths` adds or replaces responses for specific paths
- Events are written to the event store in batches by one writer thread. `publish` returns the final event ID without waiting for the database, queries wait for pending writes so they stay consistent, and a clean shutdown writes everything that is queued. Sustained throughput rose from about 2,460 to about 21,000 events per second in `scripts/benchmark_event_queries.py`
- The platform status indicator in the dashboard header uses the refresh interval from Settings, like every other polling view
- Dashboard activity and credential analytics over long ranges read hourly and daily summary tables that are maintained with each event, session analytics stops after finding the most recent sessions, and alert totals over a plain time range use the indexes directly. With 500,000 events every measured query answers in under 150 ms; 30-day activity went from about 790 ms to 80 ms and all-time credential analytics from about 960 ms to 120 ms. Existing event stores are upgraded in place when opened
- The dashboard loads each route on demand. The sign-in page downloads 199 kB of JavaScript instead of the whole 650 kB bundle, and the charting library loads only with the overview
- The overview requests its source and credential tables once per refresh, after the activity window is known, and identical API reads that are in flight share one request
- `npm run quality:budgets` also limits the JavaScript needed before sign-in and the largest single chunk, and the browser suite fails when the overview requests an endpoint more than once per load
- The alert investigation page filters, orders, and pages in the API, so every event in the selected range is reachable and its counts describe all matching events instead of the newest 500. The session timeline is loaded for the whole session, and a shared link opens an event that is not on the current page
- The alert page no longer shows the Critical severity option, the status filter, or the Status and Owner columns, none of which had data behind them
- The asset page counts events for the past 24 hours with an aggregate query instead of sampling the newest 500 events, and loads an asset's latest events when its detail panel opens
- Honeypot responses no longer contain the word "honeypot": the MySQL version, Telnet host name, and DNS answers have realistic, configurable defaults, and DNS MX and NS answers are derived from the queried zone
- The Telnet shell presents a consistent identity (`root` is uid 0 with `/root` and a `#` prompt and appears once in `/etc/passwd`)
- SSH honeypots keep their RSA and ECDSA host keys per asset across restarts
- The dashboard reads the API address at container start (`API_URL`, set through `DASHBOARD_API_URL` in Compose) instead of only at build time; assets are gzip compressed and content-hashed files are cached as immutable
- Alert rule `AssetDown` is renamed `APIDown` to match what it measures; new rules `UnhealthyAssets`, `SilentSensors`, `EventPersistenceFailing`, and `PluginDeliveryFailing`
- `honeypot_assets` reports `unhealthy` assets under their own status label instead of `other`; the Grafana service has CPU and memory limits
- The event store uses `synchronous=NORMAL` in WAL mode, removing a filesystem sync per event
- `/alerts` and `/analytics/*` reject invalid query parameters with 422 (unparseable or inverted time bounds, unknown severity, protocol, or honeypot type, malformed source address) instead of returning an empty result
- Event severities are assigned from a complete catalog: authentication attempts, file transfers, and submitted content are `medium` on every protocol
- Plugin notifications, including SIEM webhook delivery, run on a dedicated worker fed by a bounded queue (`PLUGIN_QUEUE_SIZE`, default 10000) instead of the honeypot, reactor, and API threads; delivery outcomes are exported as `honeypot_plugin_dispatch_total` and `honeypot_plugin_queue_depth` and returned by `GET /plugins`
- Event time-range filters compare canonical UTC timestamps directly, so they use the timestamp index; `Z`, numeric offset, and naive UTC bounds behave identically on `/alerts`, `/dashboard/*`, and `/analytics/*`
- Dashboard activity and credential analytics aggregate in SQL instead of loading rows into Python
- Event reads use a dedicated SQLite connection and API handlers that touch storage run in the worker thread pool, so slow queries no longer stall `/health`, other requests, or event capture
- Added `scripts/benchmark_event_queries.py` to measure query latency against a synthetic event history
- DNS queries are recorded as `dns_query` events only and no longer emit `connection_started`

### Security
- Development dependencies no longer carry known advisories: `virtualenv`, `filelock`, `msgpack`, `pytest`, and `mkdocs-material` in the Python development lock, and `vite`, `vitest`, `undici`, `zod`, `postcss`, `nanoid`, `browserslist`, `minimatch`, `brace-expansion`, and `cross-spawn` in the dashboard lockfile. CI now audits the development sets as well as the runtime sets
- Container images build on Python 3.15.2, nginx 1.31.10, and Node 26.15.0 base images and apply pending Debian security updates during the build, so operating system fixes published after a base image digest was pinned are included
- Dashboard CSV exports quote every field and neutralize values that start with a spreadsheet formula trigger (`=`, `+`, `-`, `@`, tab, carriage return), since exported usernames, passwords, and similar values are attacker-controlled
- A password change, administrative reset, or deactivation ends every existing session of the account; new passwords must be at least 12 characters and not a known default
- Production refuses to start while an active account still has a well-known default password
- The dashboard container sends a Content-Security-Policy and other security headers, forbids framing, and no longer discloses the nginx version
- Application logs record a one-line summary per event; payloads, which contain captured credentials, are logged only at DEBUG
- The CLI stores its token in a file readable by the owner only
- `/docs`, `/redoc`, and `/openapi.json` are disabled in production unless `API_DOCS_ENABLED=true`
- `/metrics` honors `ENABLE_METRICS`, can require a bearer token (`METRICS_TOKEN`), and is rate limited
- API responses carry `X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy`, and API data is sent with `Cache-Control: no-store`
- Failed logins take the same time for known and unknown usernames and are written to the audit log (without the password)
- Tokens of deactivated or deleted accounts are rejected
- Removed all default credentials: the API no longer signs tokens with a placeholder `JWT_SECRET_KEY` (a key is generated and stored in `data/jwt_secret` outside production) and no longer seeds `admin123`/`viewer123` (missing passwords are generated once into `data/initial_credentials.txt`)
- `scripts/configure_env.py` generates the admin, viewer, and Grafana passwords in addition to the JWT secret and creates `.env` readable by the owner only; Docker Compose refuses to start without them
- Updated locked dependencies with published advisories: Twisted 26.10.0, PyJWT 2.15.1, cryptography 50.0.2, urllib3 2.8.0, certifi 2026.11.20, and react-router 7.x in the dashboard; `pip-audit --strict -r requirements.lock` and `npm audit --omit=dev --audit-level=high` pass again
- Removed the unused `aiohttp` runtime dependency and its transitive packages
- Roles without `credentials:read` no longer receive captured secrets through free-text event fields (HTTP bodies and query strings, shell commands, SQL, FTP arguments, SMTP message content) in `/alerts`, `/dashboard/activity`, or the event stream
- The FTP honeypot no longer repeats the submitted password in `ftp_command` events

### Fixed
- The navigation menu button no longer appears on desktop widths, where it opened nothing. It is shown only on narrow screens, where it opens the navigation panel.
- The protocol list in the top sources and top credentials tables wraps, so the last seen time is no longer pushed out of view on the overview.
- The search dialog starts empty each time it opens. It used to keep the previous query, so reopening it after a search with no match showed no destinations.
- On the overview, each high-priority event opens that event in the alert queue and the high-severity total opens the queue filtered to high severity. Both used to open the unfiltered queue.
- `/docs` and `/redoc` no longer render blank in a browser without internet access. They show a notice that points to `/openapi.json`, and both pages carry a Content Security Policy that allows only the CDN their viewer loads from.
- DNS queries of type ANY are answered with address, name server, and mail records and recorded as `dns_query` events. They used to get SERVFAIL and leave no event. Queries of unknown types are recorded as well.
- DNS tunnel detection ignores service labels that begin with an underscore, so Active Directory lookups such as `_ldap._tcp.dc._msdcs.corp.example` are no longer flagged.
- The command search button, the session menu button, alert rows, and the account "Set password" button have accessible names that contain their visible text (WCAG 2.5.3), so speech input users can activate them by the words on screen. The shell buttons keep their names at narrow widths where the visible label is hidden.
- DNS responses echo the recursion-desired flag of the query instead of always clearing it
- The dashboard finishes reading API responses it only checks for a status, such as the anonymous session check on the login page, so those requests no longer stay open in the browser
- The dashboard bundles the Inter typeface it is designed around instead of naming it without loading it, so text no longer falls back to a different system font on each machine
- The alert investigation header keeps its status and refresh controls on one row at desktop widths
- Visual regression baselines are rendered in a pinned Playwright container, locally and in CI, so they are reproducible across machines
- Standalone honeypot images include `core/event_schema.py`, which the shared honeypot base imports; without it every standalone image exited at startup
- The refresh interval chosen in Settings now controls dashboard, asset, capacity, and alert polling (the alert queue refreshes three times as often, at least every 5 seconds) and applies immediately in every open view
- The dashboard overview no longer refetches source and credential analytics on every render while the activity summary is loading
- The alert investigation page applies severity, protocol, search, and sort on the server, so filters cover the whole selected range instead of the newest 500 events; its summary tiles show totals for all matching events, and a notice states when more events match than are loaded
- Analytics table columns can be sorted from the keyboard (Enter or Space); CSV exports are UTF-8 with a byte order mark and use ISO 8601 timestamps
- Dashboard analytics requests encode their time bound, so a timestamp with a `+00:00` offset is no longer corrupted in the query string
- The CLI prints the API error message and exits with status 1 instead of a traceback, lists the listener of each asset, and no longer forces `host: 0.0.0.0` on deployments
- The FTP honeypot parses its control connection line by line: pipelined and fragmented commands are handled correctly, credentials sent in one segment are recorded, overlong lines end the session, and control characters are no longer reflected into replies
- Assets deployed without an explicit port persist and report their effective `host` and `port`; assets stored without them are backfilled at startup, so the dashboard no longer shows the listener as "Not set"
- The CPU deployment gate evaluates utilization averaged over 15 seconds instead of an instantaneous sample, so short bursts no longer block deployments; `GET /capacity` reports `cpu_window_seconds`
- The API image contains the bundled plugins, so SIEM forwarding works outside Docker Compose; `PLUGIN_DIR` is honored and `GET /plugins` warns when `SIEM_WEBHOOK_URL` is set without the SIEM plugin loaded
- The API can be started again in the same process after a shutdown: the event store and the health check are reopened
- Enabling or disabling an unknown plugin returns 404 `plugin_not_found` instead of success; the enabled state of plugins persists across restarts
- The event store is created next to the configured SQLite database (or at `EVENTS_DB_PATH`) instead of a fixed `data/events.db`, the orchestrator and API share one default `DATABASE_URL`, and the test suite no longer writes into the repository `data/` directory
- An `Authorization: Bearer` token is authoritative over a stale session cookie
- SMTP honeypot completes real sessions: `EHLO`, `AUTH PLAIN`/`AUTH LOGIN`, and `DATA` are accepted, credentials are recorded as `smtp_auth_attempt`, and messages as `smtp_message_received` with bounded content
- Honeypots release tracked connections when clients disconnect: FTP and SSH no longer refuse all clients after `max_connections` total connections, and `honeypot_active_connections` returns to zero
- `max_connections` limits concurrent connections; connection IDs stay unique; every TCP honeypot emits `connection_closed`
- Telnet events carry their own session ID instead of the most recent connection's
- DNS honeypot events record the source address and port of the querying client
- Event IDs are the persisted row IDs, so an event keeps one identifier across endpoints and restarts; `/alerts` without filters now lists and paginates the full persisted history
- Persisted assets are restored with working listeners when the API starts; assets that cannot be restored are reported as `error` with a `status_reason` instead of `running`
- Lifecycle and configuration actions rebuild a missing honeypot runtime instead of failing
- Stopped assets are no longer reported as `unhealthy` and no longer block new deployments; unhealthy assets return to `running` when they recover
- Closing the event store no longer races with in-flight event writes during shutdown
- Honeypot events are stored as JSON-native values, so protocol library objects in SMTP events can no longer break `/alerts`, the event stream, or persistence
- Asset routes return structured `asset_not_found` (404) and `asset_runtime_unavailable` (409) errors instead of 500

## [0.9.0] - 2026-03-01

### Added
- GitHub Actions CI pipeline: lint (ruff), test (pytest), coverage reporting, and pre-commit hook validation
- Parametrized honeypot tests covering all 7 types with a shared fixture
- Integration tests for the full API request/response cycle
- Negative-case tests for invalid inputs, missing assets, and auth failures
- Coverage reporting with a minimum threshold enforced in CI

## [0.8.0] - 2026-02-10

### Added
- Prometheus metrics endpoint (`/metrics`) with counters for requests, events, and errors
- Alert rules for honeypot event rate spikes and API error rate anomalies
- Grafana dashboard provisioned automatically via Docker Compose
- Prometheus scrape configuration targeting the API metrics endpoint

## [0.7.0] - 2025-11-12

### Added
- Multi-stage Dockerfiles for the API and dashboard to minimise image size
- Docker Compose stack: API, dashboard, Prometheus, and Grafana services with health checks
- Kubernetes deployment manifest and ClusterIP service for the API
- Volume mounts for persistent SQLite storage and plugin configuration in Docker Compose

## [0.6.0] - 2025-10-22

### Added
- React dashboard with login UI, route-level authentication gating, and logout
- Asset manager view: deploy and remove honeypots from the browser
- Alert list with live polling and event detail display
- Chart components for event volume over time
- Dark mode support and responsive layout
- CLI interface with `login`, `status`, `list`, `deploy`, `remove`, and `alerts` commands
- CLI token persistence to `~/.odp-token` for session reuse
- `--api-url` and `--token` flags for targeting remote or headless deployments

## [0.5.0] - 2025-07-29

### Added
- FastAPI REST API with JWT authentication (HS256, admin and viewer roles)
- Rate limiting on all endpoints via slowapi
- Asset endpoints: deploy, remove, list, and status
- Alerts endpoint with time-range and source IP filtering
- SIEM integration plugin: webhook forwarding with retry logic, batching, and configurable timeout
- Interactive API docs at `/docs` (Swagger UI) and `/redoc`

## [0.4.0] - 2025-05-24

### Added
- SSH honeypot: Paramiko-based server with proper SSH handshake, banner grabbing, and credential extraction
- DNS honeypot: query type logging, domain tracking, and tunneling pattern detection (Twisted-based)
- SMTP honeypot: auth capture, MAIL/RCPT envelope logging, and message body recording (Twisted-based)
- MySQL honeypot: full MySQL handshake framing, auth capture, query logging, and attack pattern detection (Twisted-based)
- Telnet honeypot: fake interactive shell with command logging and suspicious command detection (Twisted-based)
- ReactorManager for sharing a single Twisted reactor across all Twisted-based honeypot instances

## [0.3.0] - 2025-05-03

### Added
- HTTP honeypot: request logging, POST body capture, scanner detection (Nmap, Nikto, sqlmap, Burp), and attack pattern detection (SQL injection, XSS, path traversal, command injection)
- FTP honeypot: credential capture, fake filesystem with directory operations, and session tracking

## [0.2.0] - 2025-02-15

### Added
- Orchestrator: central honeypot lifecycle manager handling deploy, start, stop, and remove operations
- AssetManager: asset inventory with JSON file persistence
- EventBus: in-process event routing from honeypots to subscribers
- PluginManager: dynamic plugin discovery and loading from a configurable directory
- BaseHoneypot abstract class with standardised event callbacks, connection tracking, and session ID generation
- HoneypotFactory for creating honeypot instances by type string
- Structured JSON logging via structlog

## [0.1.0] - 2025-02-15

### Added
- Initial project scaffold: directory layout, Python packaging, and base configuration
- YAML configuration system with environment variable overrides via python-dotenv
- SQLAlchemy ORM setup with Alembic migration support
- Root `requirements.txt` and per-service dependency files
- `.env.example` template with documented configuration options
