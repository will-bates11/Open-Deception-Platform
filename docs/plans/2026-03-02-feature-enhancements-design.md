# Feature Enhancements Design: Data Collection & Intelligence

**Date:** 2026-03-02
**Branch:** feature/full-stack-polish
**Goal:** Transform honeypots from proof-of-concept into useful intelligence-gathering tools.

## Problem Statement

The current platform captures minimal data from attackers:
- Events are lost on restart (1000-event RAM ring buffer)
- MySQL honeypot logs login then disconnects (no SQL query capture)
- Telnet honeypot logs login then disconnects (no command capture)
- HTTP honeypot ignores POST bodies, no scanner fingerprinting
- DNS honeypot logs only "dns_query" with no query type or domain details
- No session tracking (can't correlate events from same attacker)
- No brute force detection across any protocol
- No time-range or source IP filtering on alerts
- No credential analytics
- Dashboard shows only basic time-series and pie chart

## Architecture

### Enhancement Categories

**A. Event Persistence & Querying** (foundation for everything else)
**B. Honeypot Data Enrichment** (MySQL, Telnet, HTTP, DNS)
**C. Cross-Cutting Intelligence** (sessions, brute force, credentials)
**D. Dashboard Analytics** (top IPs, credential stats, time-range picker)

### Data Flow (Enhanced)

```
Honeypot Protocol Handler
  |-> Captures richer data (SQL queries, shell commands, POST bodies, DNS types)
  |-> Assigns session_id (UUID per connection)
  |-> Detects attack patterns + brute force
  |
BaseHoneypot.log_event()
  |-> Enriches with session_id, honeypot metadata
  |
EventBus.publish()
  |-> Enriches with auto-ID, timestamp
  |-> **NEW: Persists to SQLite events table**
  |-> Notifies subscribers (SSE)
  |-> Forwards to plugins
  |
API /alerts endpoint
  |-> **NEW: Queries SQLite for historical data**
  |-> **NEW: Supports time_from, time_to, source_ip filters**
  |-> Returns paginated results
  |
Dashboard
  |-> **NEW: Time-range selector**
  |-> **NEW: Top Source IPs table**
  |-> **NEW: Credential frequency analysis**
  |-> **NEW: Session-grouped event view**
```

## Detailed Design

### Task 1: Event Persistence (SQLite-backed EventBus)

**Problem:** 1000-event ring buffer, events lost on restart.

**Solution:** Add SQLite persistence to EventBus alongside the existing in-memory deque.

**Changes:**
- `core/event_bus.py`: Add `_db_path` parameter, create `events` table, write events to SQLite on publish, query from SQLite in `get_events()` when filters require it
- Events table schema: `id INTEGER PRIMARY KEY, timestamp TEXT, honeypot_id TEXT, honeypot_type TEXT, event_type TEXT, severity TEXT, source_ip TEXT, session_id TEXT, data JSON`
- Indexes on: `timestamp`, `source_ip`, `event_type`, `honeypot_type`, `severity`, `session_id`
- Add `time_from`, `time_to`, `source_ip` parameters to `get_events()`
- Keep the in-memory deque for real-time SSE streaming (hot path)
- For queries with time-range or source_ip filters, query SQLite directly
- `api/app.py`: Add `time_from`, `time_to`, `source_ip` query params to `/alerts`
- `core/orchestrator.py`: Pass db_path to EventBus from DATABASE_URL env var

**Trade-off:** Slightly slower publish (SQLite write) but unlimited history.

### Task 2: Session Tracking

**Problem:** No way to correlate events from the same attacker connection.

**Solution:** Generate UUID session_id per connection in BaseHoneypot, propagate through all events.

**Changes:**
- `honeypots/base.py`: Add `_generate_session_id()` returning `uuid.uuid4()`, modify `add_connection()` to assign session_id, modify `log_event()` to include session_id
- All honeypots: Pass session_id through event data in their handle methods
- `core/event_bus.py`: Extract `session_id` from event data during enrichment
- `api/app.py`: Add `session_id` query parameter to `/alerts`

### Task 3: MySQL Query Logging

**Problem:** MySQL honeypot disconnects after login attempt. No SQL queries are ever captured.

**Solution:** After login, send OK packet instead of error, accept SQL queries, log them with type detection.

**Changes:**
- `honeypots/mysql_honeypot/__init__.py`:
  - After extracting credentials, send OK packet (allow "login")
  - Enter command phase: parse MySQL COM_QUERY packets
  - Extract SQL text from command packets
  - Detect query types: SELECT, INSERT, UPDATE, DELETE, DROP, CREATE, SHOW, DESCRIBE, USE
  - Detect attack patterns: UNION SELECT, information_schema, LOAD_FILE, INTO OUTFILE
  - Log `mysql_query` events with query text, query type, and attack detection
  - Add configurable `max_queries` limit (default 50) before disconnecting
  - Add `mysql_auth_success` event type

### Task 4: Telnet Shell Simulation

**Problem:** Telnet honeypot disconnects immediately after login. No command capture.

**Solution:** After login, present fake shell prompt, accept commands, log everything.

**Changes:**
- `honeypots/telnet_honeypot/__init__.py`:
  - On successful login (any credentials), send shell prompt instead of disconnect
  - Enter shell mode: accept commands, log each one
  - Simulate responses for common commands: `ls`, `pwd`, `whoami`, `cat /etc/passwd`, `uname -a`, `id`, `ps`, `ifconfig`, `netstat`
  - Detect suspicious commands: `wget`, `curl`, `chmod +x`, `nc`, `ncat`, `python -c`, `perl -e`, `bash -i`, `/dev/tcp`
  - Log `telnet_command` events with command text, response given, is_suspicious flag
  - Add `telnet_auth_success` event type
  - Configurable max commands (default 100) and session timeout (5 minutes)
  - `exit`/`quit`/`logout` commands close session cleanly

### Task 5: HTTP POST Body & Scanner Detection

**Problem:** HTTP POST bodies are logged but not analyzed. No scanner fingerprinting.

**Solution:** Capture full POST body, detect known scanner signatures, track URL enumeration.

**Changes:**
- `honeypots/http_honeypot/app.py`:
  - Increase recv buffer for POST bodies (up to 8192 bytes)
  - Add `body` field to http_request event data (truncated to 4000 chars)
  - Add scanner detection patterns: Nmap, Nikto, sqlmap, Burp Suite, dirbuster, gobuster, wpscan, ZAP
  - Log `scanner_detected` event with scanner name and identifying signature
  - Track requested paths for enumeration detection
  - Add `content_type` and `content_length` to logged data
  - Add `http_post_data` event for POST requests with body content

### Task 6: DNS Query Type & Domain Logging

**Problem:** DNS honeypot only logs "dns_query" with no useful details.

**Solution:** Extract query type, domain name, detect tunneling patterns.

**Changes:**
- `honeypots/dns_honeypot/__init__.py`:
  - Extract query type (A, AAAA, MX, TXT, NS, CNAME, SOA, PTR, SRV, ANY)
  - Extract queried domain name as string
  - Detect DNS tunneling: long subdomain labels (>30 chars), high entropy subdomains, unusually high query rate from single source
  - Log `dns_query` event with: domain, query_type, is_suspicious, reason
  - Support responses for multiple query types (not just A records)

### Task 7: Brute Force Detection

**Problem:** No detection of repeated authentication attempts from same source.

**Solution:** Track auth attempts per source IP across all protocols, emit brute_force_detected events.

**Changes:**
- `core/brute_force_detector.py` (NEW):
  - Thread-safe tracker with configurable thresholds
  - Default: 5 failed auth attempts from same IP within 60 seconds = brute force
  - Track per-protocol and cross-protocol attempts
  - Methods: `record_attempt(source_ip, honeypot_type, success)`, `is_brute_force(source_ip) -> bool`
  - Auto-cleanup of stale entries (>5 minutes old)
- `core/event_bus.py`: Integrate BruteForceDetector, check on auth events
- `honeypots/base.py`: Add severity mapping for new event types

### Task 8: Credential Analytics API

**Problem:** Harvested credentials are buried in individual events, no way to see patterns.

**Solution:** Add API endpoints for credential analytics.

**Changes:**
- `api/app.py`:
  - `GET /analytics/credentials`: Return top N username/password combos across all protocols, grouped by frequency
  - `GET /analytics/sources`: Return top N source IPs with event counts, protocols used, first/last seen
  - `GET /analytics/sessions`: Return session summaries with duration, event count, protocols, source IP
  - Query from SQLite events table, aggregate with SQL
  - Add severity mapping for new event types to `honeypots/base.py`

### Task 9: Enhanced Dashboard Analytics

**Problem:** Dashboard only shows basic time-series and attack type pie chart.

**Solution:** Add top source IPs, credential frequency, and time-range selection.

**Changes:**
- `dashboard/src/components/Dashboard.js`:
  - Add time-range selector (1h, 6h, 24h, 7d, 30d) using time_from/time_to params
  - Add "Top Source IPs" table showing IP, event count, protocols, last seen
  - Add "Top Credentials" table showing username/password pairs and frequency
- `dashboard/src/components/SourceIPTable.js` (NEW): Top source IPs table component
- `dashboard/src/components/CredentialTable.js` (NEW): Credential frequency table component
- `dashboard/src/components/Dashboard.css`: Styles for new components

## Event Types Added

| Event Type | Severity | Protocol | Description |
|------------|----------|----------|-------------|
| mysql_auth_success | medium | MySQL | Successful (fake) login |
| mysql_query | medium | MySQL | SQL query received |
| mysql_attack_detected | high | MySQL | Attack pattern in SQL |
| telnet_auth_success | medium | Telnet | Successful (fake) login |
| telnet_command | medium | Telnet | Shell command received |
| telnet_suspicious_command | high | Telnet | Suspicious command detected |
| scanner_detected | high | HTTP | Known scanner fingerprint |
| http_post_data | medium | HTTP | POST request with body |
| brute_force_detected | high | All | Brute force threshold exceeded |

## Testing Strategy

- Each honeypot enhancement: unit tests for new event types, attack detection
- EventBus persistence: test SQLite write/read, time-range queries, source_ip filter
- Session tracking: test UUID assignment, propagation through events
- Brute force: test threshold detection, cleanup, cross-protocol
- API: test new query parameters, analytics endpoints
- Dashboard: verify new components render with data

## Non-Goals (Out of Scope)

- GeoIP enrichment (requires external database/API)
- MITRE ATT&CK mapping
- Machine learning / anomaly detection
- PCAP capture
- SSH shell simulation (requires paramiko/cryptographic SSH - too complex)
- FTP data channel / file content capture (requires active/passive mode data connections)
