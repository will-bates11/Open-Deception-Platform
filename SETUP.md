# Open Deception Platform - Setup Guide

This guide covers installation and initial configuration for development and production use.

## Prerequisites

- Python 3.9 or higher
- pip
- Node.js 16 or higher (only needed to run the dashboard)
- Docker and Docker Compose (optional, recommended for production)

## Quick Start

### 1. Clone and install

```bash
git clone https://github.com/will-bates11/Open-Deception-Platform.git
cd Open-Deception-Platform
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install --require-hashes -r requirements.lock
```

### 2. Configure

```bash
# Copies .env.example to .env and generates a random JWT secret
make setup
```

Review `.env` and adjust any values (ports, log level, database URL) before starting the server.

### 3. Start the API

```bash
make run
# Equivalent: uvicorn api.app:app --host 0.0.0.0 --port 5000 --reload
```

### 4. Start the dashboard (optional)

```bash
cd dashboard
npm ci
npm start
```

The dashboard is available at `http://localhost:3000`. The API is at `http://localhost:5000`.

## Docker Compose

The easiest way to run the full stack (API, dashboard, Prometheus, Grafana):

```bash
make setup          # generate .env with a random JWT secret
docker-compose up -d
```

Services:
- API: `http://localhost:5000`
- Dashboard: `http://localhost:3000`
- Prometheus: `http://localhost:9090`
- Grafana: `http://localhost:3001`

## Testing the Setup

```bash
# Health check
curl http://localhost:5000/health

# Get an auth token (default dev credentials)
TOKEN=$(curl -s -X POST http://localhost:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "admin123"}' \
  | python -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# List assets
curl -H "Authorization: Bearer $TOKEN" http://localhost:5000/assets

# Deploy an HTTP honeypot
curl -X POST http://localhost:5000/assets/deploy \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"type": "http", "config": {"port": 8080, "host": "0.0.0.0"}}'
```

### Test Honeypots Directly

After deploying, probe the honeypot ports to confirm they are listening:

```bash
# HTTP honeypot
curl http://localhost:8080

# FTP honeypot
telnet localhost 2121

# SSH honeypot
ssh -p 2222 test@localhost
```

## Configuration

All configuration is read from environment variables (`.env` file) and `config/config.yaml`. Key settings:

| Variable | Default | Description |
|----------|---------|-------------|
| `API_HOST` | `0.0.0.0` | API bind address |
| `API_PORT` | `5000` | API listen port |
| `API_ENVIRONMENT` | `development` | Runtime mode: `development`, `testing`, or `production` |
| `API_DEBUG` | `false` | Internal error details in development only |
| `JWT_SECRET_KEY` | (generated) | HS256 signing secret |
| `DATABASE_URL` | `sqlite:///data/open_deception.db` | SQLAlchemy connection string |
| `LOG_LEVEL` | `INFO` | Logging verbosity |
| `ENABLE_METRICS` | `true` | Expose Prometheus `/metrics` |

See `.env.example` for the full list.

## Development

```bash
# Run tests
make test

# Lint
make lint

# Format code
make format

# Run all checks
make check
```

## Windows Notes

On Windows with Python from the Microsoft Store, long path names may cause issues. Use a short-path virtual environment to avoid this:

```powershell
python -m venv C:\venv-odp
C:\venv-odp\Scripts\python.exe -m pip install --upgrade pip setuptools wheel
C:\venv-odp\Scripts\python.exe -m pip install --require-hashes -r requirements.lock
C:\venv-odp\Scripts\uvicorn.exe api.app:app --host 0.0.0.0 --port 5000 --reload
```

If you see an execution policy error when activating the virtualenv, use the python.exe path directly as shown above.

## Troubleshooting

**Port conflicts**: Change the port in the deploy request or set alternative ports in `.env`.

**Permission errors**: Use ports above 1024 or run with appropriate OS-level permissions.

**Module import errors**: Ensure the virtual environment is activated and `pip install --require-hashes -r requirements.lock` completed without errors.

**Dashboard not loading**: Confirm both the API (`localhost:5000/health`) and the dashboard dev server (`localhost:3000`) are running.

**Logs**: API logs appear on stdout by default. Set `LOG_DIR` in `.env` to write JSON logs to a file.

## Production Deployment

1. Run `make setup` to generate a secure JWT secret, then edit `.env` to set strong admin and viewer passwords.
2. Set `API_ENVIRONMENT=production` and `API_DEBUG=false`.
3. Set distinct `ADMIN_PASSWORD` and `VIEWER_PASSWORD` values of at least 12 characters.
4. Set `CORS_ORIGINS` to the HTTPS origin used to access the dashboard.
5. Use PostgreSQL for the database (`DATABASE_URL=postgresql://...`).
6. Place the API behind an nginx reverse proxy with TLS termination. Production cookies are always marked `Secure`, so users must access the dashboard over HTTPS and the proxy must pass `X-Forwarded-Proto`.
7. Deploy honeypots in a network segment isolated from your internal infrastructure.
8. Review [SECURITY.md](SECURITY.md) for the full hardening checklist.

Production startup rejects invalid environment names, debug mode, placeholder or short JWT secrets, missing or default passwords, shared account passwords, and non-HTTPS or wildcard CORS origins before accepting traffic.

The Kubernetes manifest reads production credentials from an `open-deception-secrets` Secret. Create it before applying the deployment:

```bash
kubectl create secret generic open-deception-secrets \
  --from-literal=jwt-secret-key="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')" \
  --from-literal=admin-password='replace-with-a-strong-admin-password' \
  --from-literal=viewer-password='replace-with-a-different-viewer-password'
```
