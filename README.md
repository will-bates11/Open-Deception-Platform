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

## Troubleshooting

### Common Issues

1. **Missing Dependencies**
   ```bash
   # Install missing Python dependencies
   pip install -r requirements.txt
   
   # Install dashboard dependencies
   cd dashboard && npm install
   ```

2. **Port Conflicts**
   - Use different ports if defaults are taken
   - Check what's using a port: `lsof -i :PORT_NUMBER`
   - Configure alternative ports in `config/config.yaml`

3. **Permission Errors**
   - Use ports > 1024 to avoid requiring root
   - Or run with appropriate permissions: `sudo python -m core.orchestrator`

4. **Module Import Errors**
   - Ensure virtual environment is activated
   - Verify all dependencies installed: `pip list`
   - Check Python version: `python --version` (requires 3.8+)

5. **Dashboard Not Loading**
   - Ensure both API and dashboard are running
   - Check API is accessible: `curl http://localhost:5000/health`
   - Verify CORS settings in `api/app.py`

6. **Honeypot Deployment Fails**
   - Check available ports
   - Review logs for specific errors
   - Ensure proper configuration in deployment request

7. **Database Connection Issues**
   - Verify database connection string in `.env`
   - Check database service is running
   - Review database logs

### Getting Help

- Check the [documentation](docs/README.md)
- Review [closed issues](https://github.com/will-bates11/Open-Deception-Platform/issues?q=is%3Aissue+is%3Aclosed)
- Open a new issue with:
  - Error messages
  - Steps to reproduce
  - Environment details (OS, Python version, etc.)


## Contributing

We welcome contributions! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to contribute to this project.

## Security

Security is a top priority. Please see [SECURITY.md](SECURITY.md) for:
- Security best practices
- How to report vulnerabilities
- Deployment security guidelines

## License

This project is open source. See the [LICENSE](LICENSE) file for details.

## Support

- Documentation: [docs/](docs/)
- Issues: [GitHub Issues](https://github.com/will-bates11/Open-Deception-Platform/issues)
- Discussions: [GitHub Discussions](https://github.com/will-bates11/Open-Deception-Platform/discussions)

## Acknowledgments

Thanks to all contributors who help improve this project!
