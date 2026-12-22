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

## Syslog forwarding

Setting `SIEM_SYSLOG_HOST` makes the bundled syslog plugin send every event, and every asset deployment and removal, to a syslog receiver. Messages follow RFC 5424:

```text
<132>1 2026-12-21T21:30:00.123Z sensor-1 open-deception 17 ssh_auth_attempt - {id:42,timestamp:2026-12-21T21:30:00.123456+00:00,protocol:ssh,...}
```

| Part | Value |
| --- | --- |
| Priority | Facility `local0` (16) with a severity from the event: `low` is informational (6), `medium` is warning (4), `high` is error (3), and `critical` is critical (2) |
| Timestamp | The event time in UTC with milliseconds |
| Host name | The host name of the API process, which in a container is the container ID unless a host name is set |
| Application | `open-deception` |
| Message ID | The `event_type` |
| Structured data | None (`-`) |
| Message | The event as one line of JSON, or a CEF line |

**Transports.** `SIEM_SYSLOG_PROTOCOL` selects the transport:

- `tcp` (default, port 514): one message per line.
- `tls` (port 6514): octet counting, as RFC 5425 requires. The certificate of the receiver is always verified, against the system trust store or the bundle in `SIEM_SYSLOG_CA_FILE`. Client certificates are not supported.
- `udp` (port 514): one message per datagram. Nothing confirms that a datagram arrived, a host name that resolves to several addresses uses the first one, and an event larger than a datagram is not sent. Use TCP or TLS when every event matters.

**JSON.** With `SIEM_SYSLOG_FORMAT=json`, the message is the canonical event above, including `data`. Asset deployments and removals are sent as `asset_deployed` and `asset_removed` with `asset_id` and `asset_type`.

**CEF.** With `SIEM_SYSLOG_FORMAT=cef`, the message is an ArcSight Common Event Format line:

```text
CEF:0|Open Deception Platform|open-deception-platform|1.0.0|ssh_auth_attempt|ssh auth attempt|5|rt=1797888600123 src=203.0.113.7 spt=50123 app=ssh deviceExternalId=asset-1 externalId=42 suser=root cs1Label=sessionId cs1=session-9
```

| CEF field | Source |
| --- | --- |
| Signature ID and name | `event_type` |
| Severity | `low` 3, `medium` 5, `high` 8, `critical` 10 |
| `rt` | `timestamp` in milliseconds since the epoch |
| `src`, `spt` | `source_ip`, `source_port` |
| `app` | `protocol` |
| `deviceExternalId` | The ID of the asset that produced the event |
| `externalId` | The event ID |
| `suser` | `data.username`, when the event has one |
| `cs1` with `cs1Label=sessionId` | `session_id` |

A field is left out when the event has no value for it. The CEF line carries only these fields: the rest of `data`, including captured passwords, is not sent. Use the JSON format when the receiver needs the whole event.

**Delivery.** Events are sent in order from the plugin delivery queue over one connection that is reopened when the receiver closes it. When a message cannot be sent, the failure is logged and shown under **Settings**, **Integrations**, and events are discarded for 30 seconds before the next attempt, so that a receiver that is down does not stall the queue. Discarded events are counted as not delivered; they remain in the event store. `POST /plugins/syslog_forwarder/test` sends one `connection_test` message.

Delivery was verified against syslog-ng over UDP, TCP, and TLS in both formats.

## Storage and query performance

### Write path

`EventBus.publish` reserves the event ID, queues the row, and returns. One writer thread commits queued rows together, when 1,000 rows are waiting or 50 milliseconds after the first of them was queued, so a burst of events costs a few transactions instead of one per event.

- The ID that `publish` returns is the ID the row is stored under. IDs are reserved in the database in blocks of 1,000 before they are handed out, so after a crash the IDs that subscribers or plugins already received are skipped and never given to another event. A clean shutdown returns the unused part of the block.
- A query waits for the events published before it, so a read always sees what was just written.
- On shutdown every queued row is written before the store closes.
- The queue holds 20,000 rows. If it is full, further events are still delivered to the event stream and to plugins but are not stored; each one is counted in `honeypot_event_persist_failures_total` and the condition is logged.

### Connection events

Each connection produces exactly one `connection_started` and one `connection_closed` event, with the protocol in the `protocol` field and a shared `session_id`. Details a protocol collected during the session, such as the SMTP envelope, are part of the `connection_closed` data. The former `mysql_connection`, `smtp_connection`, `telnet_connection`, and matching `_connection_lost` events repeated the same information and are no longer emitted.

Events are stored in SQLite with the timestamp as canonical UTC text, so every endpoint compares time bounds the same way and range filters use the timestamp index.

Two summary tables are maintained in the same transaction as each event and are recomputed for the affected hours when retention removes events:

| Table | Content | Used for |
| --- | --- | --- |
| `activity_rollup` | Event count per hour, protocol, severity, and event type | Dashboard activity over ranges longer than 48 hours |
| `credential_rollup` | Count, first, and last occurrence per day, username, password, and protocol | Credential analytics over ranges longer than 48 hours |

Results from the summary tables equal a count over the events. A range that starts or ends inside an hour or a day reads that partial unit from the events themselves. An event store created by an earlier version is filled in once when it is opened. Events written to the database without `EventBus.publish` are not reflected until `EventBus.rebuild_rollups()` runs.

`python scripts/benchmark_event_queries.py` builds a temporary store with a synthetic history and reports query latency. With 500,000 events from 20,000 sources over 29 days on a development container:

| Query | Result |
| --- | ---: |
| Dashboard activity, 1h | 2.1 ms |
| Dashboard activity, 24h | 25.9 ms |
| Dashboard activity, 7d | 77.5 ms |
| Dashboard activity, 30d | 101.8 ms |
| Count, last 24h | 0.7 ms |
| Count, high severity last 24h | 0.3 ms |
| Alerts page, unfiltered | 1.5 ms |
| Alerts page, high severity last 24h | 2.6 ms |
| Alerts page, deep offset | 28.3 ms |
| Alert search page with totals, all time | 107.6 ms |
| Alert search page with totals, last 24h | 11.7 ms |
| Alert text search, all time | 119.4 ms |
| Asset activity, last 24h | 31.3 ms |
| Asset activity, all time | 70.3 ms |
| Credential analytics, all time | 124.4 ms |
| Credential analytics, last 24h | 37.2 ms |
| Credential analytics, last 30d | 127.5 ms |
| Source analytics, all time | 110.7 ms |
| Source analytics, last 24h | 37.9 ms |
| Session analytics | 0.8 ms |
| Publish during 30d aggregation, median | 0.0 ms |
| Publish during 30d aggregation, worst | 0.3 ms |
| Sustained publish, accepted | 22022 events/s |
| Sustained publish, durable | 21335 events/s |
| Sustained publish, mean per event | 45 us |

The publish rows measure the write path. Latency is taken while a 30-day aggregation runs on another thread; readers use their own connection, so capture does not wait for queries. The sustained rows are four threads publishing 20,000 events in total: accepted is the rate at which `publish` returned, and durable includes the time until the last event was committed. Before writes were batched the same run reached about 2,460 events per second at about 400 microseconds per event.
