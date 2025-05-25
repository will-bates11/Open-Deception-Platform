# Open Deception Platform

A powerful, extensible platform for deploying and managing deception technologies and honeypots.

## Overview

The Open Deception Platform is an open-source framework designed to help organizations deploy, manage, and monitor deception technologies and honeypots. It provides a unified interface for managing multiple types of honeypots, collecting attack data, and integrating with existing security infrastructure.

### Key Features

- **Modular Architecture**: Easily extensible through plugins
- **Multiple Honeypot Types**: Support for various honeypot implementations
- **Centralized Management**: Web-based dashboard for monitoring and control
- **Integration Ready**: Built-in support for SIEM and other security tools
- **Scalable**: Deployable in containerized environments

## Installation

### Prerequisites

- Python 3.8+
- Docker and Docker Compose
- Node.js 14+ (for dashboard)
- Kubernetes (optional, for production deployments)

### Quick Start

1. Clone the repository:
```bash
git clone https://github.com/will-bates11/Open-Deception-Platform.git
cd Open-Deception-Platform
```

2. Set up the environment:
```bash
# Create and activate virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

3. Start the platform:
```bash
# Using Docker Compose
docker-compose up -d

# Or run directly
python -m core.orchestrator
```

4. Access the dashboard:
- Open your browser and navigate to `http://localhost:3000`

## Architecture

The platform consists of several key components:

1. **Core System**
   - Orchestrator: Manages honeypot deployment and lifecycle
   - Plugin Manager: Handles plugin loading and execution
   - Asset Manager: Tracks and manages deployed assets

2. **Honeypots**
   - HTTP Honeypot
   - FTP Honeypot
   - Additional honeypots (coming soon)

3. **Dashboard**
   - Web-based interface for monitoring and management
   - Real-time attack visualization
   - Configuration management

4. **Plugins**
   - SIEM Integration
   - Custom plugin support

## Documentation

For detailed documentation, please visit our [documentation site](docs/README.md).

## Contributing

We welcome contributions! Please see our [Contributing Guidelines](CONTRIBUTING.md) for details.

## Security

Please report security issues to security@your-org.com.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Support

- Documentation: [docs/](docs/)
- Issues: [GitHub Issues](https://github.com/your-org/Open-Deception-Platform/issues)
- Discussions: [GitHub Discussions](https://github.com/your-org/Open-Deception-Platform/discussions)

## Roadmap

See our [Roadmap](ROADMAP.md) for planned features and improvements.
