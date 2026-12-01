# Canonical event schema

Every event is normalized before it reaches storage, subscribers, plugins, monitoring, alerts, or analytics. The canonical top-level fields are:

| Field | Type | Meaning |
| --- | --- | --- |
| `timestamp` | ISO8601 string | UTC event time with an explicit offset. |
| `protocol` | string | Lowercase protocol name such as `http` or `ssh`. |
| `event_type` | string | Lowercase event name. |
| `severity` | string | One of `low`, `medium`, `high`, or `critical`. Bundled honeypots emit `low` (lifecycle, connections, routine protocol activity), `medium` (authentication attempts, commands, queries, file transfers, submitted content), and `high` (detections). `critical` is accepted for events published by plugins. The mapping is `SEVERITY_MAP` in `honeypots/base.py`. |
| `source_ip` | string | Valid normalized IPv4 or IPv6 address, or an empty string when unavailable. |
| `source_port` | integer or null | Client port from 1 through 65535 when available. |
| `session_id` | string | Stable connection session identifier, or an empty string when unavailable. |

`honeypot_type` remains as a compatibility alias for `protocol`. Protocol-specific details remain in `data`.

The normalizer accepts legacy payload shapes including `data.ip`, `data.source_ip`, `data.client_address`, and nested `data.client_info`. Existing SQLite rows are migrated and normalized when the event store opens.

Proxy headers are ignored by default. Set `EVENT_TRUSTED_PROXY_CIDRS` to a comma-separated list of explicit proxy IP addresses or networks. Only events whose direct peer is trusted may derive `source_ip` from `Forwarded` or `X-Forwarded-For`. The proxy chain is evaluated from the nearest hop toward the original client, and untrusted supplied hops are never skipped.

## Storage and query performance

Events are stored in SQLite with the timestamp as canonical UTC text, so every endpoint compares time bounds the same way and range filters use the timestamp index.

Two summary tables are maintained in the same transaction as each event and are recomputed for the affected hours when retention removes events:

| Table | Content | Used for |
| --- | --- | --- |
| `activity_rollup` | Event count per hour, protocol, severity, and event type | Dashboard activity over ranges longer than 48 hours |
| `credential_rollup` | Count, first, and last occurrence per day, username, password, and protocol | Credential analytics over ranges longer than 48 hours |

Results from the summary tables equal a count over the events. A range that starts or ends inside an hour or a day reads that partial unit from the events themselves. An event store created by an earlier version is filled in once when it is opened. Events written to the database without `EventBus.publish` are not reflected until `EventBus.rebuild_rollups()` runs.

`python scripts/benchmark_event_queries.py` builds a temporary store with a synthetic history and reports query latency. With 500,000 events from 20,000 sources over 29 days on a development container:

| Query | Latency |
| --- | ---: |
| Dashboard activity, 1h | 1.8 ms |
| Dashboard activity, 24h | 25.5 ms |
| Dashboard activity, 7d | 70.2 ms |
| Dashboard activity, 30d | 82.1 ms |
| Count, last 24h | 0.6 ms |
| Count, high severity last 24h | 0.2 ms |
| Alerts page, unfiltered | 0.9 ms |
| Alerts page, high severity last 24h | 1.8 ms |
| Alerts page, deep offset | 21.5 ms |
| Alert search page with totals, all time | 106.1 ms |
| Alert search page with totals, last 24h | 10.8 ms |
| Alert text search, all time | 120.3 ms |
| Asset activity, last 24h | 32.4 ms |
| Asset activity, all time | 69.7 ms |
| Credential analytics, all time | 120.7 ms |
| Credential analytics, last 24h | 36.0 ms |
| Credential analytics, last 30d | 130.5 ms |
| Source analytics, all time | 137.0 ms |
| Source analytics, last 24h | 44.9 ms |
| Session analytics | 0.8 ms |
| Publish during 30d aggregation, median | 0.2 ms |
| Publish during 30d aggregation, worst | 2.2 ms |

The last two rows are the latency of publishing an event while a 30-day aggregation runs on another thread. Readers use their own connection, so capture does not wait for queries.
