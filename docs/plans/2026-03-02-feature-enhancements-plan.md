# Implementation Plan: Feature Enhancements

**Design:** `docs/plans/2026-03-02-feature-enhancements-design.md`
**Branch:** feature/full-stack-polish

## Task 1: Event Persistence (SQLite-backed EventBus)

**Files to modify:**
- `core/event_bus.py` — Add SQLite persistence layer
- `api/app.py` — Add time_from, time_to, source_ip query params to /alerts
- `core/orchestrator.py` — Pass db_path to EventBus

**Requirements:**
1. Add optional `db_path` parameter to EventBus.__init__. When provided, create/connect to SQLite database with WAL mode enabled.
2. Create `events` table with columns: `id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, honeypot_id TEXT, honeypot_type TEXT, event_type TEXT, severity TEXT, source_ip TEXT, session_id TEXT, data TEXT` (data is JSON-serialized).
3. Create indexes on: `timestamp`, `source_ip`, `event_type`, `honeypot_type`, `severity`, `session_id`.
4. In `publish()`: After enriching the event, INSERT it into SQLite (in addition to appending to deque). Use a try/except so SQLite failures don't break event publishing.
5. Add `time_from` (ISO8601 string) and `time_to` (ISO8601 string) and `source_ip` (string) parameters to `get_events()`. When any of these are provided, query SQLite instead of the in-memory deque. Build SQL WHERE clause dynamically.
6. When no time/source_ip filters are used, continue using the in-memory deque (fast path).
7. In `core/orchestrator.py`: Read `DATABASE_URL` env var. If it starts with `sqlite:///`, extract the file path and pass as `db_path` to EventBus. Otherwise pass `db_path=None` for in-memory events table.
8. In `api/app.py`: Add `time_from`, `time_to`, `source_ip` as optional Query parameters to the `/alerts` endpoint. Pass them through to `event_bus.get_events()`.
9. Add a `total_events_all_time` property to EventBus that queries `SELECT COUNT(*) FROM events` when SQLite is available, falls back to `event_count`.
10. Write tests: test SQLite persistence across publish/query cycle, test time-range filtering, test source_ip filtering, test fallback when no db_path.

**Context:**
- EventBus currently uses `collections.deque(maxlen=1000)` — this stays as the real-time hot cache
- The orchestrator already reads `DATABASE_URL` for AssetManager — reuse the same env var
- SQLite path from DATABASE_URL like `sqlite:///data/open_deception.db` → file path is `data/open_deception.db` (relative to cwd) or absolute if 4 slashes
- Use Python's built-in `sqlite3` module, not SQLAlchemy (keep it simple, no ORM needed for event storage)
- The EventBus db_path should be a separate file from the asset manager DB to avoid lock contention. Use `data/events.db` by default.

---

## Task 2: Session Tracking

**Files to modify:**
- `honeypots/base.py` — Add session_id generation and propagation
- `core/event_bus.py` — Extract session_id during enrichment

**Requirements:**
1. In `honeypots/base.py`: Import `uuid`. Add method `_generate_session_id() -> str` that returns `str(uuid.uuid4())`.
2. In `add_connection()`: Generate a session_id and store it in the connection dict under key `session_id`.
3. In `log_event()`: Extract `session_id` from the `data` dict if present. Add it to the event dict at the top level (alongside honeypot_id, event_type, etc.).
4. In `core/event_bus.py`: In `publish()`, extract `session_id` from the event and include it in the enriched event dict. Default to empty string if not present.
5. In `api/app.py`: Add `session_id` as an optional Query parameter to `/alerts`. Pass to `get_events()`.
6. In `core/event_bus.py` `get_events()`: Add `session_id` filter parameter. When provided and using SQLite, add to WHERE clause. When using deque, filter in Python.
7. Write tests: verify session_id is generated on add_connection, propagated through log_event, queryable via get_events.

**Context:**
- All socket-based honeypots (HTTP, SSH, FTP) call `self.add_connection(client_info)` in their client handler
- Twisted-based honeypots (DNS, SMTP, MySQL, Telnet) call `self.handle_connection()` which calls `self.add_connection()`
- The session_id should be added to client_info dict so subsequent log_event calls in the same session can include it
- HTTP/SSH/FTP: client_info is passed through to all log_event calls within the session
- For Twisted honeypots: the protocol instance stores client_info, which is passed to log_event calls

---

## Task 3: MySQL Query Logging

**Files to modify:**
- `honeypots/mysql_honeypot/__init__.py` — Add query phase after login
- `honeypots/base.py` — Add severity mappings for new event types

**Requirements:**
1. After extracting username/password from login packet, send an OK packet instead of error packet. OK packet format: `\x07\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00` (7 bytes payload, sequence 2, OK indicator, affected rows 0, insert id 0, status flags, warnings 0).
2. Log `mysql_auth_success` event with username, password, IP, port.
3. Enter command loop: receive data, parse MySQL command packets. COM_QUERY is command byte 0x03. Extract SQL text from bytes after the command byte.
4. For each query received, log `mysql_query` event with: query_text (truncated to 2000 chars), query_type (first SQL keyword), source_ip, session info.
5. Detect attack patterns in SQL queries:
   - `UNION SELECT` or `UNION ALL SELECT`
   - `information_schema` access
   - `LOAD_FILE()` or `INTO OUTFILE`/`INTO DUMPFILE`
   - `DROP TABLE`/`DROP DATABASE`
   - `SLEEP()` or `BENCHMARK()`
   - `@@version` or `VERSION()`
   Log `mysql_attack_detected` event for each pattern found.
6. Send a fake empty result set response after each query (column count 0, EOF, EOF).
7. Handle COM_QUIT (command byte 0x01): close connection cleanly.
8. Add `max_queries` config option (default 50). Disconnect after this many queries.
9. Add severity mappings to `honeypots/base.py` SEVERITY_MAP: `mysql_auth_success: medium`, `mysql_query: medium`, `mysql_attack_detected: high`.
10. Write tests: test OK packet sending, test query extraction, test attack pattern detection, test max_queries limit.

**Context:**
- MySQL wire protocol: packets are `[3-byte length][1-byte sequence][payload]`
- COM_QUERY: command byte 0x03, followed by SQL text as bytes
- OK packet: `[payload_length][sequence_id][0x00][affected_rows][insert_id][status][warnings]`
- Currently MySQLProtocol doesn't inherit from twisted Protocol — it's a custom class used by MySQLFactory. The factory's buildProtocol returns MySQLProtocol but it's not a proper twisted.internet.protocol.Protocol. Need to check if this works correctly.
- Actually looking at the code, MySQLProtocol has connectionMade/dataReceived/connectionLost methods but doesn't inherit from any Protocol class. The factory returns it directly. This works because Twisted duck-types protocol objects.

---

## Task 4: Telnet Shell Simulation

**Files to modify:**
- `honeypots/telnet_honeypot/__init__.py` — Add shell simulation after login
- `honeypots/base.py` — Add severity mappings for new event types

**Requirements:**
1. After receiving username and password, instead of sending "Login incorrect" and disconnecting, send a welcome banner and shell prompt: `\nLast login: {timestamp}\n{username}@honeypot:~$ `
2. Log `telnet_auth_success` event with username, password, IP, port.
3. Enter shell mode: on each `dataReceived`, parse the command (strip whitespace, handle line endings).
4. Implement fake responses for common commands:
   - `ls` / `ls -la`: Fake directory listing (drwxr-xr-x format with dates)
   - `pwd`: `/home/{username}`
   - `whoami`: `{username}`
   - `id`: `uid=1000({username}) gid=1000({username}) groups=1000({username})`
   - `uname -a`: `Linux honeypot 5.4.0-150-generic #167-Ubuntu SMP x86_64 GNU/Linux`
   - `cat /etc/passwd`: Fake passwd file content (root, daemon, {username})
   - `ps aux`: Fake process list
   - `ifconfig` / `ip addr`: Fake network interface output
   - `netstat -tlnp`: Fake listening ports
   - `hostname`: `honeypot`
   - `uptime`: Fake uptime output
   - `w` / `who`: Fake user list
   - Unknown commands: `bash: {command}: command not found`
5. Detect suspicious commands and log `telnet_suspicious_command` (severity: high):
   - Download tools: `wget`, `curl`, `tftp`, `scp`
   - Reverse shells: `/dev/tcp`, `bash -i`, `nc -e`, `ncat`, `python -c`, `perl -e`, `php -r`
   - Privilege escalation: `sudo`, `su root`, `chmod +s`, `chmod 777`
   - System modification: `rm -rf`, `mkfs`, `dd if=`
   - Reconnaissance: `cat /etc/shadow`, `find / -perm`, `nmap`
6. Log `telnet_command` event for every command with: command_text, response_given (truncated), is_suspicious, command_number.
7. Handle `exit`, `quit`, `logout`: send "logout\n" and close connection.
8. Add max_commands config (default 100). After limit, send "Session timeout\n" and disconnect.
9. Add session_timeout config (default 300 seconds = 5 minutes).
10. Add severity mappings: `telnet_auth_success: medium`, `telnet_command: medium`, `telnet_suspicious_command: high`.
11. Write tests: test shell prompt, test command responses, test suspicious command detection, test exit handling, test max_commands.

**Context:**
- CustomTelnetProtocol currently tracks state with self.username and self.password being None or set
- Add a self.shell_mode boolean flag to track whether we're in shell mode
- Add self.command_count to track number of commands
- The protocol uses TelnetTransport wrapper from twisted.conch.telnet

---

## Task 5: HTTP POST Body & Scanner Detection

**Files to modify:**
- `honeypots/http_honeypot/app.py` — Add POST body capture and scanner detection
- `honeypots/base.py` — Add severity mappings

**Requirements:**
1. Add scanner detection patterns (compiled regex, similar to attack patterns):
   - Nmap: User-Agent containing "Nmap" or specific Nmap NSE scripts
   - Nikto: User-Agent containing "Nikto"
   - sqlmap: User-Agent containing "sqlmap"
   - Burp Suite: User-Agent containing "Burp" or specific headers
   - dirbuster/gobuster: User-Agent containing "DirBuster" or "gobuster"
   - wpscan: User-Agent containing "WPScan"
   - ZAP: User-Agent containing "ZAP" or "OWASP"
   - Masscan: User-Agent containing "masscan"
   - Shodan: User-Agent containing "Shodan"
2. When a scanner is detected, log `scanner_detected` event with: scanner_name, identifying_header, source_ip, user_agent.
3. For POST/PUT requests with a body, log `http_post_data` event with: method, path, content_type (from Content-Type header), content_length, body (truncated to 4000 chars), source_ip.
4. Add `content_type` and `content_length` fields to all `http_request` event data.
5. Increase recv buffer to handle larger POST bodies: use a loop to read Content-Length bytes (up to 8192 max).
6. Add severity mappings: `scanner_detected: high`, `http_post_data: medium`.
7. Write tests: test scanner detection for each pattern, test POST body capture, test content_type extraction.

**Context:**
- HTTP honeypot currently does `client_socket.recv(4096)` — may miss large POST bodies
- Headers are already parsed into a dict — Content-Type and Content-Length are accessible
- Attack detection already runs on path + headers + body — scanner detection is a separate check on User-Agent

---

## Task 6: DNS Query Type & Domain Logging

**Files to modify:**
- `honeypots/dns_honeypot/__init__.py` — Enhance query logging and detection
- `honeypots/base.py` — Add severity mappings

**Requirements:**
1. In the `query()` method of CustomDNSResolver, extract:
   - Domain name: `query.name.name.decode()` (it's bytes)
   - Query type: Map `query.type` integer to string using dns module constants (dns.A=1, dns.AAAA=28, dns.MX=15, dns.TXT=16, dns.NS=2, dns.CNAME=5, dns.SOA=6, dns.PTR=12, dns.SRV=33, dns.ANY=255)
2. Log `dns_query` event with enriched data: domain, query_type (string), query_type_id (int), source_ip, source_port.
3. Detect DNS tunneling indicators:
   - Subdomain labels longer than 30 characters
   - High entropy in subdomain (>3.5 bits per character using Shannon entropy)
   - Domain depth > 5 levels
   Log `dns_tunnel_suspected` event (severity: high) with: domain, reason, entropy_score (if applicable).
4. Support multiple response types (not just A records):
   - MX: Return fake mail server record
   - TXT: Return fake SPF record
   - NS: Return fake nameserver
   - AAAA: Return fake IPv6 address
   - All others: Return A record as before
5. Add severity mappings: `dns_tunnel_suspected: high`. Keep `dns_query: low`.
6. Write tests: test domain extraction, test query type mapping, test tunneling detection, test entropy calculation.

**Context:**
- The DNS honeypot uses Twisted's dns module. Query objects have `.name` (dns.Name) and `.type` (int)
- `dns.Name.name` is bytes — need to decode to string
- The current `query()` method signature takes `query` and `timeout` — the query object comes from Twisted's DNS server
- The transport.getPeer() might not be available in the resolver context — need to check if client IP is accessible. It may need to be captured at the factory/server level instead.

---

## Task 7: Brute Force Detection

**Files to modify:**
- `core/brute_force_detector.py` (NEW) — Brute force detection engine
- `core/event_bus.py` — Integrate detector
- `honeypots/base.py` — Add severity mapping

**Requirements:**
1. Create `core/brute_force_detector.py` with class `BruteForceDetector`:
   - `__init__(threshold=5, window_seconds=60)`: Configurable attempt count and time window.
   - Thread-safe using `threading.Lock`.
   - Internal dict `_attempts`: `{source_ip: [(timestamp, honeypot_type, success), ...]}`.
   - `record_attempt(source_ip, honeypot_type, success=False) -> bool`: Record an auth attempt, return True if brute force threshold is now exceeded.
   - `is_brute_force(source_ip) -> bool`: Check if IP has exceeded threshold within window.
   - `get_attempt_count(source_ip) -> int`: Return number of recent attempts.
   - `_cleanup(source_ip)`: Remove entries older than window_seconds for this IP.
   - `cleanup_all()`: Remove all stale entries (called periodically).
2. In `core/event_bus.py`:
   - Add `BruteForceDetector` instance as attribute (created in `__init__`).
   - In `publish()`: After enriching the event, check if it's an auth event (event_type contains "auth_attempt" or "login_attempt"). If so, call `record_attempt()`. If it returns True (threshold exceeded), auto-publish a `brute_force_detected` event with: source_ip, attempt_count, protocols_targeted, threshold, window.
   - Only emit brute_force_detected once per IP per window (track in a set, clear after window expires).
3. Add severity mapping: `brute_force_detected: high`.
4. Write tests: test threshold detection, test window expiry, test cross-protocol tracking, test single-emission per window.

**Context:**
- Auth event types across protocols: `ssh_auth_attempt`, `ftp_auth_attempt`, `mysql_login_attempt`, `telnet_login_attempt`
- All of these contain source_ip in their data dict
- The EventBus already forwards events to plugins — brute force events will also flow to plugins/SIEM

---

## Task 8: Credential Analytics API

**Files to modify:**
- `api/app.py` — Add analytics endpoints

**Requirements:**
1. `GET /analytics/credentials`:
   - Query SQLite events table for auth events (event_type LIKE '%auth%' OR event_type LIKE '%login%')
   - Extract username/password from JSON data column
   - Return top 20 username/password combos by frequency
   - Response: `{credentials: [{username, password, count, first_seen, last_seen, protocols: []}]}`
2. `GET /analytics/sources`:
   - Query SQLite events table grouped by source_ip
   - Return top 20 source IPs by event count
   - Response: `{sources: [{ip, event_count, protocols: [], first_seen, last_seen, is_brute_force: bool}]}`
3. `GET /analytics/sessions`:
   - Query SQLite events table grouped by session_id
   - Return recent 50 sessions with summaries
   - Response: `{sessions: [{session_id, source_ip, honeypot_type, event_count, first_event, last_event, duration_seconds, event_types: []}]}`
4. All analytics endpoints require auth (same as /alerts).
5. All analytics endpoints have rate limiting (120/minute).
6. Handle case where SQLite is not configured (return empty results with message).
7. Write tests: test each endpoint returns expected format, test with and without SQLite.

**Context:**
- The EventBus stores events with `data` as JSON text in SQLite
- Username/password extraction requires `json_extract(data, '$.username')` in SQLite (or parse JSON in Python)
- SQLite's json_extract function is available in Python 3.9+ sqlite3 module
- Alternatively, parse JSON in Python after fetching rows — simpler and more portable

---

## Task 9: Enhanced Dashboard Analytics

**Files to modify:**
- `dashboard/src/components/Dashboard.js` — Add time-range selector, new tables
- `dashboard/src/components/SourceIPTable.js` (NEW) — Top source IPs table
- `dashboard/src/components/CredentialTable.js` (NEW) — Credential frequency table
- `dashboard/src/components/Dashboard.css` — Styles for new components

**Requirements:**
1. **Time-Range Selector**: Add a button group at the top of the dashboard with options: 1h, 6h, 24h, 7d, 30d. Selected range sets `time_from` parameter on API calls. Default: 24h.
2. **SourceIPTable component**:
   - Fetch from `GET /analytics/sources`
   - Render table with columns: IP, Events, Protocols, First Seen, Last Seen
   - Highlight brute force IPs in red
   - Sort by event count descending
   - Refresh every 30 seconds
3. **CredentialTable component**:
   - Fetch from `GET /analytics/credentials`
   - Render table with columns: Username, Password, Count, Protocols, Last Seen
   - Top 10 by default, expandable
   - Refresh every 30 seconds
4. **Dashboard layout**: Add the two new tables below the charts in a 2-column grid.
5. Pass `time_from` to both `/alerts` and `/analytics/*` API calls based on selected range.
6. Style the tables to match existing dark/light theme using CSS variables.
7. All new components handle loading, empty, and error states.

**Context:**
- Dashboard already uses fetch with auth headers and 30-second polling
- CSS uses CSS variables for theming (--bg-card, --text-primary, etc.)
- The time_from param should be an ISO8601 string calculated as `new Date(Date.now() - rangeMs).toISOString()`
- Analytics endpoints may return empty results if SQLite is not configured — handle gracefully

---

## Execution Order

Tasks are mostly independent but have these dependencies:
- Task 1 (Event Persistence) must be done first — Tasks 7, 8, 9 depend on SQLite storage
- Task 2 (Session Tracking) should be done early — Tasks 3, 4 benefit from session IDs
- Tasks 3, 4, 5, 6 (honeypot enhancements) are independent of each other
- Task 7 (Brute Force) depends on Task 1
- Task 8 (Analytics API) depends on Tasks 1, 2
- Task 9 (Dashboard) depends on Tasks 1, 8

**Recommended order:** 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8 → 9
