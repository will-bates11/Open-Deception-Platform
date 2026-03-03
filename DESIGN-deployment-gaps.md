# Design: Complete Stack Deployment Gaps

## Target: Local Docker Compose with SQLite

This document covers all 14 identified deployment gaps, grouped into
independent implementation tasks suitable for parallel subagent execution.

---

## Task 1 — Dashboard Login UI

**Gap:** Auth API (`POST /auth/login`) exists but there is no login page in the
React dashboard. Users cannot authenticate through the UI.

**Design:**
- Create `dashboard/src/components/LoginPage.js`
  - Simple form: username + password fields, submit button, error display
  - On success: store `access_token` in `localStorage` as `auth_token`
  - On failure: show error message from API
- Create `dashboard/src/components/LoginPage.css` with dark-theme support
- Modify `dashboard/src/App.js`:
  - Add auth state: `const [isAuthenticated, setIsAuthenticated] = useState(!!localStorage.getItem('auth_token'))`
  - Add `/login` route pointing to LoginPage
  - Wrap `AppLayout` in an auth check: if not authenticated, redirect to /login
  - Add logout button in sidebar that clears `auth_token` and sets `isAuthenticated=false`
- API URL comes from `process.env.REACT_APP_API_URL || 'http://localhost:5000'`

**Files changed:** `App.js`, new `LoginPage.js`, new `LoginPage.css`

---

## Task 2 — All 7 Honeypot Types in Asset Dropdown

**Gap:** `AssetManager.js` only lists HTTP, FTP, SSH (3 types) but the factory
supports 7 types: http, ftp, ssh, dns, smtp, mysql, telnet.

**Design:**
- Update `assetTypes` array in `dashboard/src/components/AssetManager.js`:
  ```js
  const assetTypes = [
    { value: 'http', label: 'HTTP Honeypot', defaultPort: 8080 },
    { value: 'ftp', label: 'FTP Honeypot', defaultPort: 2121 },
    { value: 'ssh', label: 'SSH Honeypot', defaultPort: 2222 },
    { value: 'dns', label: 'DNS Honeypot', defaultPort: 5353 },
    { value: 'smtp', label: 'SMTP Honeypot', defaultPort: 2525 },
    { value: 'mysql', label: 'MySQL Honeypot', defaultPort: 3307 },
    { value: 'telnet', label: 'Telnet Honeypot', defaultPort: 2323 },
  ];
  ```

**Files changed:** `AssetManager.js`

---

## Task 3 — Real Chart Data from Alerts API

**Gap:** Dashboard charts use `Math.random()` mock data. The `/alerts` API
returns real events with timestamps, event_type, honeypot_type, and severity.

**Design:**
- Modify `dashboard/src/components/Dashboard.js`:
  - Remove `generateConnectionData()` and `attackTypeData` mock constants
  - Add `fetchAlerts()` that calls `GET /alerts?limit=200`
  - Process alert data into time-series format:
    - Group by hour for last 24h
    - Count per honeypot_type (ssh, http, ftp, etc.)
  - Process alert data into attack-type distribution:
    - Group by `event_type`, count occurrences
  - Keep auth headers from localStorage
  - Graceful fallback: if no alerts, show empty charts (not errors)
  - If API unreachable, show "No data available" message in chart area

**Files changed:** `Dashboard.js`

---

## Task 4 — React Error Boundary

**Gap:** No error boundary — a single component crash kills the entire app.

**Design:**
- Create `dashboard/src/components/ErrorBoundary.js`:
  - Class component implementing `componentDidCatch` and `getDerivedStateFromError`
  - Renders fallback UI with "Something went wrong" message and "Reload" button
  - Logs error info to console
- Wrap routes in `App.js` with `<ErrorBoundary>`

**Files changed:** new `ErrorBoundary.js`, `App.js`

---

## Task 5 — SQLite Persistence (Replace JSON File)

**Gap:** `AssetManager` uses `assets.json` for persistence. The `api/database.py`
has SQLAlchemy models but they are never used. For Docker Compose with SQLite,
we wire SQLite as the backing store.

**Design:**
- Modify `api/config.py`:
  - Change default `DATABASE_URL` to `sqlite:///data/open_deception.db`
  - Keep PostgreSQL support via env var override
- Modify `api/database.py`:
  - Remove/simplify `_resolve_db_url()` — just return URL as-is
  - Add `connect_args={"check_same_thread": False}` for SQLite
- Modify `api/app.py` lifespan:
  - Call `init_db()` on startup to create tables
- Modify `core/asset_manager.py`:
  - Add optional `db_url` parameter
  - If `db_url` is provided, use SQLAlchemy Asset model for persistence
  - If not, fall back to JSON file (backward compat)
  - Add methods: `_load_from_db()`, `_save_to_db()`, `_delete_from_db()`
- Update `docker-compose.yml`:
  - Add volume for SQLite data: `./data:/app/data`
  - Set `DATABASE_URL=sqlite:///data/open_deception.db` in environment
- Add `data/` to `.gitignore`
- Update `.env.example` with SQLite default

**Files changed:** `config.py`, `database.py`, `app.py`, `asset_manager.py`,
`docker-compose.yml`, `.env.example`, `.gitignore`

---

## Task 6 — SIEM Plugin Webhook Integration

**Gap:** `SIEMConnector` just prints to stdout — no actual SIEM integration.

**Design:**
- Rewrite `plugins/siem_integration/siem_connector.py`:
  - Add `on_event(event)` method (wired through EventBus → PluginManager)
  - Use `requests.post()` to forward events to configurable webhook URL
  - Configurable via env vars: `SIEM_WEBHOOK_URL`, `SIEM_WEBHOOK_SECRET`
  - If no URL configured, log a warning but don't crash
  - Add retry logic (max 2 retries with 1s backoff)
  - Format events as JSON with timestamp, event_type, severity, source_ip
  - Keep `on_deploy` / `on_remove` methods but also forward to webhook
  - Add `on_event()` to forward live honeypot events

**Files changed:** `siem_connector.py`

---

## Task 7 — Docker Deployment Fixes

**Gap:** Multiple Docker issues: missing deps in requirements, no .env, Grafana
hardcoded password, Node 16 in dashboard Dockerfile.

**Design:**

### 7a — API requirements.txt
- Add missing: `slowapi>=0.1.9`, `bcrypt>=4.0.1`
- Remove unnecessary: `gunicorn` (we use uvicorn), `PyJWT` (we use python-jose)

### 7b — Dashboard Dockerfile
- Update FROM `node:16` to `node:18-slim`
- Add multistage build:
  - Stage 1: build with `npm ci && npm run build`
  - Stage 2: serve with `serve` or nginx

### 7c — Docker Compose updates
- Add `dashboard` service building from `dashboard/Dockerfile`
- Set `REACT_APP_API_URL=http://api:5000` as build arg
- Add `GF_SECURITY_ADMIN_PASSWORD` from `.env` variable (not hardcoded)
- Add data volume for SQLite persistence

### 7d — .env file generation
- Copy `.env.example` to `.env` if not exists during `make setup`
- Add `make setup` target to Makefile
- Generate random JWT secret in the make target

**Files changed:** `api/requirements.txt`, `dashboard/Dockerfile`,
`docker-compose.yml`, `Makefile`, `.env.example`

---

## Task 8 — Configurable CLI with Auth

**Gap:** CLI has hardcoded `API_URL = "http://localhost:5000"` and no auth.

**Design:**
- Modify `cli/cli.py`:
  - Read API URL from `OPEN_DECEPTION_API_URL` env var with localhost fallback
  - Add `--api-url` CLI argument that overrides env var
  - Add `login` subcommand that calls `/auth/login` and saves token to `~/.odp-token`
  - Add auth header to all requests: read token from `~/.odp-token`
  - Add `--token` CLI argument for one-off token override
  - Add `alerts` subcommand to list recent alerts
  - Add `status` subcommand for health check

**Files changed:** `cli/cli.py`

---

## Task 9 — Hardcoded Credentials Cleanup

**Gap:** USER_STORE in `app.py` has hardcoded admin/admin123 passwords.

**Design:**
- Keep hardcoded users as dev-mode defaults (DEV_MODE=true)
- When DEV_MODE=false, load users from env vars:
  - `ADMIN_PASSWORD` — if set, override admin password hash
  - `VIEWER_PASSWORD` — if set, override viewer password hash
- Add warning log if running in production with default passwords
- Update `.env.example` with password env vars

**Files changed:** `app.py`, `.env.example`

---

## Dependency Order

Tasks 1-4 (frontend) and Tasks 5-9 (backend/infra) are independent groups.
Within each group, tasks are independent and can run in parallel.

- **Parallel Group A (Frontend):** Tasks 1, 2, 3, 4
- **Parallel Group B (Backend):** Tasks 5, 6, 8, 9
- **Sequential after both:** Task 7 (Docker — touches docker-compose which both groups may modify)
