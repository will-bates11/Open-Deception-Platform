# Honeypot listener networking

Open Deception Platform separates the management plane from deception listeners. The API and dashboard are management services. Honeypot TCP and UDP sockets are untrusted data-plane endpoints and should be the only services exposed broadly.

## Docker Compose architecture

Compose uses a bridge network and publishes a bounded set of listener ports from the API container to the host:

- TCP defaults: 2121, 2222, 2323, 2525, 3307, and 8080. The host port of each can be changed; see [Standard service ports](#standard-service-ports)
- UDP DNS: container port 5353 mapped from `HONEYPOT_DNS_HOST_PORT`, default 15353
- TCP custom range: `HONEYPOT_TCP_PORT_RANGE`, default `10000-10009`
  - FTP passive data connections also use this range. Give an FTP asset a `passive_ports` range inside it, for example `10005-10009`, and leave those ports unused by other assets.
- UDP custom range: `HONEYPOT_UDP_PORT_RANGE`, default `10000-10009`

Docker cannot add a published port to a running container. Change either range in `.env`, recreate the Compose stack, and then deploy assets inside the new range. The API rejects a custom port that Docker did not publish, so a successful deployment cannot silently create an unreachable listener.

DNS still listens on UDP 5353 inside the container. Compose maps host UDP 15353 to that listener because Windows and macOS commonly reserve host port 5353 for mDNS. Set `HONEYPOT_DNS_HOST_PORT=5353` when that host port is available and the conventional external port is required.

The management API, dashboard, Prometheus, and Grafana mappings bind to `127.0.0.1` by default. Do not expose those ports to untrusted networks. For remote administration, place them behind an authenticated TLS reverse proxy or change the bindings only on a dedicated management interface protected by a host firewall.

Example host firewall policy:

- allow untrusted inbound TCP only to the six built-in TCP host ports, as configured, and the configured TCP custom range
- allow untrusted inbound UDP only to the configured DNS host port and UDP custom range
- allow TCP 5000, 3000, 3001, and 9090 only from administrator or monitoring networks
- deny lateral traffic from the deception host to internal application networks unless explicitly required for log export

## Standard service ports

Most unsolicited traffic goes to the standard port of a service: 22 for SSH, 80 for HTTP, and so on. The built-in listeners use unprivileged ports inside the container, and by default Compose publishes those same numbers on the host, so a default deployment sees only the scanners that try alternative ports. To receive traffic on the standard ports, change the host side of each mapping in `.env` and recreate the stack:

```text
HONEYPOT_FTP_HOST_PORT=21
HONEYPOT_SSH_HOST_PORT=22
HONEYPOT_TELNET_HOST_PORT=23
HONEYPOT_SMTP_HOST_PORT=25
HONEYPOT_MYSQL_HOST_PORT=3306
HONEYPOT_HTTP_HOST_PORT=80
HONEYPOT_DNS_HOST_PORT=53
```

```bash
docker compose up -d
docker compose port api 2222
```

The second command prints the host address and port that now reach the SSH listener. Set only the variables you need; the others keep their defaults.

This was verified on Docker Engine 29 for Linux with all seven variables set as above: each service answered on its standard port, and the events carried the address of the client.

What stays the same:

- Only the host port changes. The listener still binds its own port inside the container, so the dashboard and the API keep showing 2222 for SSH, and an asset is still deployed on 2222.
- The custom ranges and FTP passive ports are separate mappings and are not affected.

Before you change a port:

- **Free the port on the host.** Docker cannot publish a port that another process holds, and the stack will fail to start. This matters most for port 22: move the SSH service of the host to another port, confirm that you can sign in on the new port in a second session, restrict the new port in the host firewall to administrator networks, and only then publish 22.
- **Port 53** is often held by a local resolver on Linux distributions that run one on the loopback interface. Disable its listener or leave DNS on another host port. This case was not part of the verification.
- **Ports below 1024** need a Docker installation that may publish them. The default rootful Docker Engine can. Rootless Docker cannot without extra host configuration.
- **Docker Desktop** publishes the standard ports as well, but it does not pass client addresses through; see the next section.

## Client addresses

An event is only as useful as its source address, and whether Docker passes the address of the client through to the listener depends on the host platform. Docker Compose publishes ports the same way everywhere, but the platforms forward them differently.

| Host platform | Address recorded for a remote client | Verified |
| --- | --- | --- |
| Docker Engine on Linux | The address of the client, for TCP and UDP | Yes, Docker Engine 29 |
| Docker Desktop for Windows (WSL 2) | The gateway of the Compose network, for every client | Yes, Docker Desktop with Docker Engine 29 |
| Docker Desktop for macOS | Expected to be the gateway, as on Windows: both run the engine in a virtual machine and relay published ports into it | No |
| Rootless Docker | Depends on its port driver; the default one is documented to replace the address | No |

On Docker Engine for Linux, a connection that the host makes to its own published port, for example `curl localhost:8080` on the Docker host, is also recorded from the gateway. That is correct: the client is the host.

Use Docker Desktop to evaluate the platform. To capture real traffic, run the stack on Docker Engine for Linux, or on Kubernetes with one of the topologies below.

**How to check.** Connect to a listener from a second machine and compare the recorded source with the address of that machine:

1. From another machine, run `curl http://DOCKER-HOST:8080/` against a deployed HTTP honeypot.
2. Open **Alerts** in the dashboard, or call `GET /analytics/sources`, and read the source of the new events.
3. The source is the address of the second machine when client addresses are preserved. It is the gateway of the Compose network, `172.18.0.1` or similar, when they are not. `docker network inspect` on the Compose network shows the gateway.

**What the platform reports.** The platform cannot recover an address that the host replaced, but it notices the pattern. **Settings**, **Platform health** shows a **Client addresses** entry, and `GET /system/status` returns it as the `client_addresses` dependency. It is `degraded` when at least 10 events were stored in the past 24 hours and every one of them came from the default gateway of the API container. Traffic generated only from the Docker host itself produces the same report, because those connections do come from the gateway. The check needs persistent event storage and the Linux routing table, so it reports `healthy` without assessing anything when the API runs outside a container on another operating system.

Behind a reverse proxy or load balancer that terminates HTTP, the platform takes the client address of an HTTP event from `Forwarded` or `X-Forwarded-For` only when the proxy is listed in `EVENT_TRUSTED_PROXY_CIDRS`.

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
set -a; . ./.env; set +a
RUN_CONTAINER_TESTS=1 pytest tests/test_container_reachability.py -v
docker compose down -v
```

The second line loads the generated administrator password, which the test reads from `ADMIN_PASSWORD`. The test uses the default host ports; set `CONTAINER_TEST_DNS_PORT` when the DNS host port was changed. The test authenticates to the API, deploys all seven default protocols, then deploys TCP and UDP listeners on the same numeric custom-range port. It connects from outside the API container, validates protocol data for TCP services and DNS responses over UDP, and removes every test asset.
