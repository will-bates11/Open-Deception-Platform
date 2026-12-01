# Honeypot listener networking

Open Deception Platform separates the management plane from deception listeners. The API and dashboard are management services. Honeypot TCP and UDP sockets are untrusted data-plane endpoints and should be the only services exposed broadly.

## Docker Compose architecture

Compose uses a bridge network and publishes a bounded set of listener ports from the API container to the host:

- TCP defaults: 2121, 2222, 2323, 2525, 3307, and 8080
- UDP DNS: container port 5353 mapped from `HONEYPOT_DNS_HOST_PORT`, default 15353
- TCP custom range: `HONEYPOT_TCP_PORT_RANGE`, default `10000-10009`
  - FTP passive data connections also use this range. Give an FTP asset a `passive_ports` range inside it, for example `10005-10009`, and leave those ports unused by other assets.
- UDP custom range: `HONEYPOT_UDP_PORT_RANGE`, default `10000-10009`

Docker cannot add a published port to a running container. Change either range in `.env`, recreate the Compose stack, and then deploy assets inside the new range. The API rejects a custom port that Docker did not publish, so a successful deployment cannot silently create an unreachable listener.

DNS still listens on UDP 5353 inside the container. Compose maps host UDP 15353 to that listener because Windows and macOS commonly reserve host port 5353 for mDNS. Set `HONEYPOT_DNS_HOST_PORT=5353` when that host port is available and the conventional external port is required.

The management API, dashboard, Prometheus, and Grafana mappings bind to `127.0.0.1` by default. Do not expose those ports to untrusted networks. For remote administration, place them behind an authenticated TLS reverse proxy or change the bindings only on a dedicated management interface protected by a host firewall.

Example host firewall policy:

- allow untrusted inbound TCP only to the six default TCP ports and the configured TCP custom range
- allow untrusted inbound UDP only to the configured DNS host port and UDP custom range
- allow TCP 5000, 3000, 3001, and 9090 only from administrator or monitoring networks
- deny lateral traffic from the deception host to internal application networks unless explicitly required for log export

## Kubernetes architecture

The manifests in `kubernetes/` support two listener topologies. Both keep the management API on a ClusterIP Service behind the Ingress and never publish it with the honeypot listeners. The full deployment guide is [kubernetes/README.md](../kubernetes/README.md).

**Load balancer Services (default).** A Kubernetes Service has to list each port, so the deployment publishes a bounded set: the standard service ports, mapped to the unprivileged ports the honeypots listen on, and the custom TCP and UDP ranges. The API enforces the same ranges through `HONEYPOT_TCP_PORT_RANGE` and `HONEYPOT_UDP_PORT_RANGE`, and a network policy admits those ports from anywhere and the management port only from the ingress controller and Prometheus.

- the Services use `externalTrafficPolicy: Local` so that events carry the address of the client instead of a cluster node; the load balancer has to support it
- to change the custom range, change the ConfigMap, both Services, and the `api-deception` network policy together; `scripts/validate_kubernetes.py` reports a mismatch
- the API pod may only resolve names, so a process behind a listener cannot reach the cluster or other networks; add an egress rule for an event export destination when one is needed

**Host network on a dedicated node.** The component `kubernetes/components/host-network` runs the API pod on the network of a dedicated deception node. Honeypot sockets bind that node directly, which keeps client addresses without a load balancer and allows listeners on any configured port.

- label and taint the node so that only this workload is scheduled on it, and keep one replica per node
- open the configured TCP and UDP listener ranges in the node firewall or cloud security group
- restrict node TCP port 5000 to the management network: with host networking it is bound on the node even though its Service is not public
- do not use HTTP Ingress for honeypot traffic; expose the node addresses through L4 routing
- NetworkPolicy does not apply to host-network traffic, so enforce isolation at the node firewall, security group, or CNI host-policy layer

For multiple sensors, run one deployment per node or cluster with distinct external addresses. Do not schedule two API pods with overlapping listener ranges on the same node.

## Port policy and collisions

The orchestrator classifies DNS as UDP and all other built-in honeypots as TCP. It permits each protocol's built-in default ports and its configured custom range. A TCP listener and UDP listener may share the same numeric port, but two listeners using the same protocol and port are rejected.

Before starting an asset, the orchestrator also attempts to bind the requested socket. This catches collisions with operating-system services or processes outside the platform. The final honeypot bind remains authoritative if another process races for the port.

`HONEYPOT_BIND_HOST` is set to `0.0.0.0` in the container manifests so published or host-network listeners accept external traffic. Local Python deployments leave port-range enforcement disabled unless the range variables are set.

## Container reachability test

Start the production Compose build, then run the opt-in host-side test:

```bash
docker compose up -d --build
RUN_CONTAINER_TESTS=1 pytest tests/test_container_reachability.py -v
docker compose down -v
```

The test authenticates to the API, deploys all seven default protocols, then deploys TCP and UDP listeners on the same numeric custom-range port. It connects from outside the API container, validates protocol data for TCP services and DNS responses over UDP, and removes every test asset.
