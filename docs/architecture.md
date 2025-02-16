# Architecture Design

The Open Deception Platform is composed of the following layers:

- **User Interface Layer**: 
  - Web Dashboard (React)
  - CLI tool
- **API & Orchestration Layer**: 
  - RESTful API (Flask) that interfaces with the core engine.
  - Core Engine (Python) for orchestration and asset lifecycle management.
  - Plugin Manager to integrate SIEM and other tools.
- **Container Orchestration Layer**: 
  - Container runtime (Docker) and orchestration (Kubernetes/Docker Compose) for deploying honeypots.
- **External Systems Integration**:
  - SIEM integration via plugins.
  - (Future) Threat intelligence feeds.