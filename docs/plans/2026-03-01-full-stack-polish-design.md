# Full-Stack Polish Design

**Date:** 2026-03-01
**Scope:** Comprehensive (15-20+ changes) across all layers
**Approach:** Vertical feature slices delivering end-to-end value

## Slice 1: Event Pipeline & Alerts

The core gap: honeypot events currently vanish into Python logs.

- Add `event_callback` to `BaseHoneypot` so events flow out of honeypots
- Create `EventBus` in `core/` that collects events and forwards to plugins + in-memory ring buffer
- Add `GET /alerts` endpoint with pagination and filtering
- Add `GET /alerts/stream` SSE endpoint for real-time event streaming
- Replace mock data in dashboard AlertList with real API calls
- Tests for event flow end-to-end

## Slice 2: Authentication & Security

JWT validation is a placeholder; auth is bypassed.

- Implement real JWT token creation/validation in `auth.py`
- Add `POST /auth/login` endpoint
- Add rate limiting middleware (slowapi)
- Add typed Pydantic request/response models for all endpoints
- Add login page to dashboard with token storage
- Validate secrets at startup, fail if defaults used in production mode

## Slice 3: Dashboard Upgrade

Currently a basic shell with mock data.

- Add React Router for navigation (Dashboard, Assets, Alerts, Settings)
- Add recharts for metrics visualization (connections over time, attack types)
- Add asset detail view showing connection history
- Add dark mode toggle with CSS variables
- Responsive design
- Connect AlertList to real `/alerts` endpoint

## Slice 4: Honeypot Improvements

Increase realism and data capture.

- SSH: Log credential attempts (username/password pairs)
- HTTP: Attack pattern detection (SQLi, XSS, path traversal)
- FTP: Log file access attempts and commands
- All: Port availability check before binding
- All: Enforce `max_connections` limit

## Slice 5: Core Infrastructure

Reliability and observability.

- Asset health monitoring with periodic heartbeat
- Port conflict detection in orchestrator
- Graceful shutdown cleanup
- Structured JSON logging
- Database integration for asset persistence (use existing SQLAlchemy models)

## Slice 6: Testing & CI

Expand coverage and confidence.

- Add pytest-cov with coverage reporting
- Parametrized tests for all 7 honeypot types
- Negative test cases (invalid ports, duplicates, auth failures)
- API integration tests with real orchestrator
- CI coverage threshold

## Slice 7: Operational Polish

Docker, docs, deployment readiness.

- Docker healthchecks
- Resource limits in docker-compose
- Grafana dashboard configuration
- Pre-commit hooks config
