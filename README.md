# Open Deception Platform

A platform for deploying and managing deception technologies and honeypots.

## Overview

Open Deception Platform is an open-source framework for deploying, managing, and monitoring honeypots. It provides a REST API, CLI, and plugin system for managing multiple honeypot types and collecting attack data.

### Supported Honeypot Types

| Type | Protocol | Default Port | Implementation |
|------|----------|-------------|----------------|
| HTTP | TCP | 8080 | Socket-based, multiple response templates |
| FTP | TCP | 2121 | Socket-based, fake filesystem |
| SSH | TCP | 2222 | Socket-based, banner + auth simulation |
| DNS | UDP | 5353 | Twisted-based |
| SMTP | TCP | 2525 | Twisted-based |
| MySQL | TCP | 3307 | Twisted-based |
| Telnet | TCP | 2323 | Twisted-based |

## Quick Start

### Prerequisites

- Python 3.9+
- pip

### Install & Run

```bash
# Clone and install
git clone https://github.com/will-bates11/Open-Deception-Platform.git
cd Open-Deception-Platform
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt

# Configure
cp .env.example .env  # Edit as needed

# Run the API server
make run
# Or directly: uvicorn api.app:app --host 0.0.0.0 --port 5000 --reload
```

### Verify

```bash
curl http://localhost:5000/health
# {"status":"healthy","service":"Open Deception Platform API"}
```

### Run with Docker

```bash
cp .env.example .env
docker-compose up -d
```

## Usage

### Deploy a honeypot via API

```bash
# Deploy an HTTP honeypot
curl -X POST http://localhost:5000/assets/deploy \
  -H "Content-Type: application/json" \
  -d '{"type": "http", "config": {"port": 8080, "host": "0.0.0.0"}}'

# List deployed assets
curl http://localhost:5000/assets

# Remove an asset
curl -X POST http://localhost:5000/assets/remove \
  -H "Content-Type: application/json" \
  -d '{"id": "ASSET_ID_HERE"}'
```

### CLI

```bash
python cli/cli.py list
python cli/cli.py deploy http --port 8080
python cli/cli.py remove ASSET_ID
```

### API Documentation

Once running, interactive docs are available at:
- Swagger UI: http://localhost:5000/docs
- ReDoc: http://localhost:5000/redoc

## Development

```bash
# Run tests
make test

# Lint
make lint

# Format code
make format

# Run all checks (lint + test)
make check
```

## Architecture

```
Open-Deception-Platform/
  api/          # FastAPI REST API
  core/         # Orchestrator, asset manager, plugin manager
  honeypots/    # Honeypot implementations (7 types)
  plugins/      # Plugin system (SIEM integration example)
  cli/          # Command-line interface
  tests/        # Test suite (43 tests)
  config/       # Configuration files
  monitoring/   # Prometheus config
```

### Key Components

- **Orchestrator** (`core/orchestrator.py`): Manages honeypot deployment lifecycle
- **HoneypotFactory** (`honeypots/factory.py`): Creates honeypot instances by type
- **AssetManager** (`core/asset_manager.py`): Tracks deployed assets (JSON storage)
- **PluginManager** (`core/plugin_manager.py`): Dynamic plugin loading and notification
- **ReactorManager** (`core/reactor_manager.py`): Shared Twisted reactor for multi-honeypot support

## Troubleshooting

**Port conflicts**: Use `--port` flag or configure alternative ports in the deploy request.

**Import errors**: Ensure virtual environment is activated and dependencies installed.

**API not responding**: Check `curl http://localhost:5000/health` and review terminal output.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## Security

See [SECURITY.md](SECURITY.md) for security best practices and vulnerability reporting.

## License

This project is open source. See the [LICENSE](LICENSE) file for details.
