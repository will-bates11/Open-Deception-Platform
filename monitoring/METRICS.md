# Metrics reference

The API exports Prometheus metrics at `/metrics`. Prometheus scrapes that endpoint every 15 seconds, and Grafana reads the resulting time series. The machine-readable inventory is [`metrics.yml`](metrics.yml).

The inventory also includes Prometheus's built-in `up{job,instance}` scrape-health gauge because the alert rules use it to detect an unavailable API target.

## Label policy

Labels are deliberately bounded. Asset types, lifecycle states, severities, event categories, attack categories, outcomes, and HTTP methods use fixed allowlists. Unknown values are grouped under `other` or `unknown`. API paths use FastAPI route templates such as `/assets/{asset_id}`, never raw request paths, asset IDs, session IDs, source addresses, usernames, or arbitrary event names.

## API metrics

| Metric | Type | Labels | Unit | Meaning |
| --- | --- | --- | --- | --- |
| `http_requests_total` | Counter | `method`, `route`, `status` | requests | Completed API requests by templated route and HTTP status |
| `http_request_duration_seconds` | Histogram | `method`, `route` | seconds | API request latency |

Histogram queries must aggregate buckets before calling `histogram_quantile`, for example `histogram_quantile(0.95, sum by (le) (rate(http_request_duration_seconds_bucket[5m])))`.

## Honeypot metrics

| Metric | Type | Labels | Unit | Meaning |
| --- | --- | --- | --- | --- |
| `honeypot_assets` | Gauge | `asset_type`, `status` | assets | Current asset inventory by status: `pending`, `running`, `stopped`, `unhealthy` (listener expected but not running), `error` (could not be restored or started), or `other` |
| `active_honeypots` | Gauge | none | assets | Assets with running status |
| `honeypot_deployments_total` | Counter | `asset_type`, `outcome` | deployments | Deployment attempts |
| `honeypot_deployment_duration_seconds` | Histogram | `asset_type`, `outcome` | seconds | Deployment latency |
| `honeypot_events_total` | Counter | `asset_type`, `event_category`, `severity` | events | Events published to the central event bus |
| `honeypot_alerts_total` | Counter | `severity` | events | Published security events by severity |
| `honeypot_connections_total` | Counter | `asset_type` | connections | Connections started |
| `honeypot_active_connections` | Gauge | `asset_type` | connections | Connections currently open. Every TCP honeypot releases its connection when the client disconnects. DNS queries are datagram exchanges and are not counted as connections |
| `honeypot_attack_attempts_total` | Counter | `asset_type`, `attack_type` | attacks | Authentication attempts and detected attacks |
| `honeypot_event_persist_failures_total` | Counter | none | events | Events that could not be written to the event store |
| `honeypot_event_store_rows` | Gauge | none | events | Approximate number of persisted events (derived from the ID range) |
| `honeypot_event_store_bytes` | Gauge | none | bytes | Size of the event store and its write-ahead log on disk |
| `honeypot_plugin_dispatch_total` | Counter | `outcome` | notifications | Plugin notifications by outcome: `delivered`, `failed` (the plugin raised), or `dropped` (the delivery queue was full) |
| `honeypot_plugin_queue_depth` | Gauge | none | notifications | Plugin notifications waiting for the delivery worker |

## Resource metrics

| Metric | Type | Unit | Meaning |
| --- | --- | --- | --- |
| `honeypot_process_cpu_usage_percent` | Gauge | percent | API process CPU utilization |
| `honeypot_process_memory_usage_bytes` | Gauge | bytes | API process resident memory |
| `honeypot_memory_limit_bytes` | Gauge | bytes | Container memory limit, or host memory when no container limit is available |
| `honeypot_disk_usage_bytes` | Gauge | bytes | Used bytes on the API working filesystem |
| `honeypot_disk_total_bytes` | Gauge | bytes | Capacity of the API working filesystem |

Resource gauges and the current asset inventory are refreshed when `/metrics` is scraped. Counters and connection state update at the point where the activity occurs.

## Validation

Run static catalog and query validation with:

```shell
python scripts/validate_monitoring.py
```

With the Compose stack running, execute every alert and dashboard expression against Prometheus and generate real traffic:

```shell
python scripts/validate_monitoring.py --prometheus-url http://localhost:9090
python scripts/monitoring_smoke.py
```

Prometheus configuration and rule syntax are checked in CI with `promtool`.

## Access control

`/metrics` is served on the management port. It reveals the asset inventory, event and attack rates, API usage, and host resource figures, so restrict who can reach it:

- Docker Compose binds the management port to loopback and Prometheus scrapes it over the internal network.
- Set `METRICS_TOKEN` to require a bearer token, and give Prometheus the same value through `authorization.credentials_file` (or `credentials`) in the `honeypot-api` scrape job of `monitoring/prometheus.yml`.
- Set `ENABLE_METRICS=false` to disable the endpoint.

The endpoint is rate limited to 120 requests per minute per client.

## Alert rules and notification routing

`monitoring/rules/alerts.yml` defines the alert rules that Prometheus evaluates:

| Alert | Fires when |
| --- | --- |
| `APIDown` | Prometheus cannot scrape the API for 5 minutes |
| `UnhealthyAssets` | Any asset has been `unhealthy` or in `error` for 5 minutes |
| `SilentSensors` | Assets are running but no event of any kind was recorded for 24 hours |
| `EventPersistenceFailing` | Events could not be written to the event store in the last 10 minutes |
| `PluginDeliveryFailing` | Plugin notifications (for example SIEM forwarding) failed or were dropped in the last 10 minutes |
| `HighAttackRate`, `HighCPUUsage`, `HighMemoryUsage`, `HighDiskUsage`, `APIHighErrorRate`, `SlowAPIResponse` | The corresponding rate or utilization threshold is exceeded |

The Compose stack evaluates these rules and shows firing alerts in Prometheus and Grafana, but it does not include Alertmanager, so no notification is sent anywhere by default. To receive notifications, run Alertmanager with your receivers (email, chat, paging) and point Prometheus at it by adding this block to `monitoring/prometheus.yml`:

```yaml
alerting:
  alertmanagers:
    - static_configs:
        - targets: ['alertmanager:9093']
```
