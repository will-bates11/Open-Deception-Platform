# Kubernetes deployment

These manifests deploy the complete platform: the API with its honeypot listeners, the dashboard, Prometheus and Grafana, persistent storage, an Ingress for management traffic, and network policies. They are Kustomize bases and overlays and need only `kubectl` 1.27 or newer.

## Topology

| Component | Workload | Storage | Reached through |
| --- | --- | --- | --- |
| API and honeypot listeners | StatefulSet `open-deception-api`, one replica | 5 Gi volume claim at `/app/data` | Ingress (management port 5000); `LoadBalancer` Services (honeypot listeners) |
| Dashboard | Deployment `open-deception-dashboard`, two replicas | none | Ingress |
| Prometheus | Deployment `prometheus`, one replica | 5 Gi volume claim | inside the cluster only |
| Grafana | Deployment `grafana`, one replica | 2 Gi volume claim | `kubectl port-forward` unless an overlay publishes it |

The API runs as a single replica. It keeps its state in SQLite files on the volume and binds the honeypot listeners inside its own pod, so it cannot be scaled horizontally. The dashboard is stateless.

Management and deception traffic are separate:

- **Management** (dashboard and API on port 5000) enters through the Ingress `open-deception-management` over TLS. A network policy admits the management port only from the ingress controller namespace and from Prometheus.
- **Deception** traffic enters through the Services `open-deception-honeypots-tcp` and `open-deception-honeypots-udp`. They publish the standard service ports and map them to the unprivileged ports the honeypots listen on (22 to 2222, 21 to 2121, 23 to 2323, 25 to 2525, 80 to 8080, 3306 to 3307, 53/UDP to 5353), plus the custom range 10000-10009 for TCP and UDP. The management port is not part of these Services or of the deception network policy.

Both honeypot Services set `externalTrafficPolicy: Local`. This keeps the address of the client, which a honeypot exists to record; with the default policy every event would show the address of a cluster node. Your load balancer has to support that policy.

### Host network alternative

Where no load balancer can preserve client addresses, or listeners on arbitrary ports are needed, the component `components/host-network` runs the API pod on the network of a dedicated node and removes the two honeypot Services. `overlays/host-network` shows its use. Label and taint the node:

```text
kubectl label node NODE open-deception.io/deception-node=true
kubectl taint node NODE open-deception.io/deception-node=true:NoSchedule
```

With host networking the management port 5000 is bound on that node and network policies do not apply to the pod, so the node needs its own firewall that admits only the honeypot ports from outside. The namespace then enforces the `privileged` pod security level instead of `restricted`. See [listener networking](../docs/networking.md).

## Layout

| Path | Content |
| --- | --- |
| `base/` | Namespace, configuration, API, dashboard, honeypot Services, Ingress, network policies |
| `monitoring/` | Prometheus and Grafana, using the alert rules and dashboards from `monitoring/` in this repository |
| `components/host-network/` | Host network listener topology |
| `overlays/example/` | Template for a production deployment |
| `overlays/host-network/` | Template for a deployment on a dedicated deception node |
| `overlays/ci/` | Used by the cluster smoke test in CI |

## Deploying

1. **Choose the images.** Each release is published to the GitHub Container Registry for `linux/amd64`:

   | Image | Release 1.0.0 digest |
   | --- | --- |
   | `ghcr.io/will-bates11/open-deception-api` | `sha256:d7166b88a47a22944d4832a96075cf0a13b4b9f5c71a9ce98dc8d20e102e5385` |
   | `ghcr.io/will-bates11/open-deception-dashboard` | `sha256:53cdc7c60569ddcfa6f7e8e0706b0ffbc271c2109980da4adefb9b7666b5fd0d` |

   `overlays/example` already references these. To run your own build, or to run on another architecture, build and publish the images to your registry and note their digests:

   ```text
   docker build -f api/Dockerfile -t registry.example.com/open-deception/api:1.0.0 .
   docker build -f dashboard/Dockerfile -t registry.example.com/open-deception/dashboard:1.0.0 dashboard/
   docker push registry.example.com/open-deception/api:1.0.0
   docker push registry.example.com/open-deception/dashboard:1.0.0
   ```

2. **Copy `overlays/example`** and edit its `kustomization.yaml`: the dashboard and API host names (in the ConfigMap patch and the Ingress patch), and the storage class and size, plus the registry and digest of both images if you built your own. Images are referenced by digest so that a deployment is reproducible and a tag cannot be moved underneath it.

3. **Create the namespace and the credentials.** The manifests contain no credentials. They reference a Secret named `open-deception-secrets` with the keys `JWT_SECRET_KEY`, `ADMIN_PASSWORD`, `VIEWER_PASSWORD`, `METRICS_TOKEN`, and `GF_ADMIN_PASSWORD`:

   ```text
   kubectl apply -f kubernetes/base/namespace.yaml
   scripts/kubernetes_secret.sh
   ```

   The script generates random values and does not print them. To manage the Secret with an external secret store instead, create a Secret with the same name and keys.

4. **Create the TLS Secret** `open-deception-tls` for the two host names, or let your certificate controller create it.

5. **Apply the overlay** and wait for the workloads:

   ```text
   kubectl apply -k kubernetes/overlays/YOUR-OVERLAY
   kubectl -n open-deception rollout status statefulset/open-deception-api
   ```

6. **Sign in** at the dashboard host as `admin` with the generated password:

   ```text
   kubectl -n open-deception get secret open-deception-secrets -o jsonpath='{.data.ADMIN_PASSWORD}' | base64 -d
   ```

The Ingress assumes the ingress-nginx controller in the namespace `ingress-nginx`: `ingressClassName`, the two annotations that keep the live alert stream unbuffered, and the namespace selector of the `api-management` and `dashboard` network policies. Patch those four places for another controller.

## Configuration

Non-secret settings are in the ConfigMap `open-deception-config` (`base/config.yaml`); every variable in [the configuration reference](../docs/configuration.md) can be added there. Three groups of values have to stay consistent, and `scripts/validate_kubernetes.py` checks them:

- `HONEYPOT_TCP_PORT_RANGE` and `HONEYPOT_UDP_PORT_RANGE` must be published by the honeypot Services and admitted by the `api-deception` network policy. To change the custom range, change all three.
- `CORS_ORIGINS` must be the HTTPS origin of the dashboard host, and `DASHBOARD_API_URL` the HTTPS address of the API host.
- The admission thresholds (`ASSET_MIN_MEMORY_AVAILABLE_MB` and the others) should fit the resource limits of the API pod. Check the live decision with the administrator-only `GET /capacity` endpoint.

An FTP asset that should offer passive mode needs `passive_ports` inside the custom TCP range, for example `10005-10009`.

## Security posture

- Every container runs as a non-root user with a read-only root filesystem, no added capabilities, no privilege escalation, and the `RuntimeDefault` seccomp profile. The namespace enforces the `restricted` pod security level.
- No pod mounts a service account token.
- Every container has startup, readiness, and liveness probes and CPU and memory requests and limits.
- The namespace denies all ingress by default. The API pod may only resolve names: a process behind a honeypot listener cannot open connections into the cluster or to other networks. An integration that sends events out, such as the SIEM webhook plugin, needs an additional egress rule for its destination in your overlay.
- The API requires `METRICS_TOKEN` for `/metrics`; Prometheus reads it from the Secret.

Network policies take effect only where the cluster network plugin enforces them.

## Storage and backup

The API volume holds everything that is not reproducible: the asset and account database (`open_deception.db`), the event store (`events.db`), the token signing state, and the SSH host keys of each asset under `runtime/`. Losing it loses the captured events and changes the fingerprints attackers have seen.

- Use a storage class with a `Retain` reclaim policy for this claim, so that deleting the StatefulSet or the namespace does not delete the data.
- Take volume snapshots on a schedule if your storage driver supports `VolumeSnapshot`.
- For a consistent file-level copy while the API runs, use the SQLite online backup, which is safe against concurrent writes, and copy the result out:

  ```text
  kubectl -n open-deception exec open-deception-api-0 -- python -c "
  import sqlite3
  for name in ('open_deception.db', 'events.db'):
      source = sqlite3.connect('/app/data/' + name)
      target = sqlite3.connect('/tmp/' + name)
      source.backup(target)
      target.close(); source.close()
  "
  kubectl -n open-deception cp open-deception-api-0:/tmp/events.db ./events.db
  kubectl -n open-deception cp open-deception-api-0:/tmp/open_deception.db ./open_deception.db
  ```

  `/tmp` in the pod is a 32 Mi memory volume. For larger databases use a volume snapshot.

- To restore, scale the StatefulSet to zero, put the files back on the volume from a temporary pod that mounts the claim, and scale up again.
- `EVENT_RETENTION_DAYS` (30 in the base) or `EVENT_MAX_ROWS` keep the event store within the volume. Prometheus keeps 15 days of metrics.

## Validation

```text
python scripts/validate_kubernetes.py     # policy checks on every rendered overlay
scripts/kubernetes_smoke.sh               # deploy to the current cluster and exercise it
```

CI runs both, validates every rendered overlay against the Kubernetes schemas, and runs the smoke test in a disposable cluster: it deploys `overlays/ci`, waits for all workloads, deploys an asset through the API, replaces the API pod and checks that the asset is still there, sends a request to a honeypot listener through its Service and finds the recorded event, checks the dashboard configuration, and confirms that Prometheus scrapes the API with the metrics token.
