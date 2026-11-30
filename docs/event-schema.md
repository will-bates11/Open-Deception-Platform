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
