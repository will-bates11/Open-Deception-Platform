# Changelog

All notable changes to the Open Deception Platform project.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

## [1.0.0] - 2026-03-01

### Added
- Full-stack dashboard with React frontend and analytics panel
- Time-range selector for the analytics dashboard (1 hour, 6 hours, 24 hours, 7 days, 30 days)
- Source IP table on the dashboard showing top attacker addresses
- Credential table showing the most commonly attempted usernames and passwords
- Analytics API endpoints: `/analytics/credentials`, `/analytics/sources`, `/analytics/sessions`
- `time_from` query parameter support on all analytics endpoints
- Brute force detection module (`core/brute_force_detector.py`)
- EventBus with SQLite persistence for durable event storage
- ReactorManager for sharing a single Twisted reactor across honeypot instances
- SIEM integration plugin (`plugins/siem_integration/`)
- Prometheus metrics endpoint and Grafana dashboard provisioning
- Docker Compose stack with API, dashboard, Prometheus, and Grafana services
- Kubernetes manifests for API deployment and service
- JWT authentication with role-based access (admin and viewer roles)
- Rate limiting on all API endpoints via slowapi
- Alembic database migrations

### Changed
- SSH honeypot rewritten using Paramiko for proper SSH protocol support
- MySQL honeypot now logs full query text and correctly frames the MySQL handshake
- Default database changed to SQLite (`sqlite:///data/open_deception.db`); PostgreSQL remains supported
- Asset storage unified: SQLAlchemy ORM primary, JSON file fallback for environments without a database
- Dashboard analytics queries optimised to eliminate N+1 query patterns
- FastAPI updated from 0.95.0 to 0.109.1 (ReDoS fix in Content-Type header parsing)
- Twisted updated from 21.7.0 to 22.4.0 (SSH handshake DoS and HTTP request parsing fixes)

### Fixed
- Duplicate unreachable code block removed from `core/orchestrator.py`
- Missing `httpx` and `aiohttp` dependencies added to `requirements.txt`
- Invalid `react-scripts` version corrected in `dashboard/package.json`
- Broken symlink in `api/plugins/plugins/` removed
- Deprecated `datetime.utcnow()` replaced with `datetime.now(timezone.utc)` throughout

### Security
- FastAPI >= 0.109.1 addresses a ReDoS vulnerability in Content-Type parsing
- Twisted >= 22.4.0 addresses an SSH handshake denial-of-service vulnerability
- Input validation tightened with Pydantic pattern matching and length constraints
- JWT secret generation automated via `make setup`

## [0.1.0] - 2025-01-01

### Added
- Initial honeypot framework with HTTP and FTP implementations
- Core orchestrator for honeypot lifecycle management
- REST API built with FastAPI
- CLI for deploy, remove, and list operations
- Plugin system with dynamic loading
- Base honeypot class with standardised event callbacks and session tracking
- DNS, SMTP, MySQL, and Telnet honeypot implementations (Twisted-based)
- Structured JSON logging via structlog
- Configuration system using YAML and environment variables
- Test suite covering orchestrator, asset manager, and honeypot behaviour
