# Kubernetes manifest status

The files in this directory are an architecture example for a single API pod on one dedicated deception node. They are not a complete production deployment.

## Implemented in the example

- one API replica with `Recreate` rollout behavior
- host networking for dynamic TCP and UDP listeners
- secret references for the JWT key and seeded account passwords
- production environment selection
- built-in listener declarations
- a ClusterIP Service for the management API

## Required before production

- replace `open-deception-api:latest` with a reviewed immutable registry image
- create the referenced Secret and environment-specific configuration
- add a dedicated-node selector or affinity rule
- add startup, readiness, and liveness probes
- add resource requests, limits, restrictive security context, and persistent storage
- deploy the dashboard and monitoring services
- define backup, ingress, management TLS, node firewall, and host-network isolation policy
- validate the finished overlay in a real cluster

The production-ready manifest set is tracked by issue #49. See [listener networking](../docs/networking.md) for the required host-network topology and firewall constraints. Do not apply these example files unchanged to a production cluster.
