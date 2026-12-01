const API_URL = 'http://quality-api.test';
export const FIXED_TIME = '2026-07-15T18:00:00.000Z';

const summary = {
  total_assets: 7,
  running_assets: 5,
  unhealthy_assets: 1,
  stopped_assets: 1,
  unhealthy_asset_ids: ['mysql-ledger'],
  total_connections: 1842,
  recent_alerts: 37,
  recent_alert_window: {
    hours: 24,
    from: '2026-07-14T18:00:00.000Z',
    to: FIXED_TIME,
  },
  generated_at: FIXED_TIME,
};

const buildActivity = (range, empty = false) => {
  const settings = {
    '1h': [300, 12],
    '6h': [900, 24],
    '24h': [3600, 24],
    '7d': [21600, 28],
    '30d': [86400, 30],
  }[range] || [3600, 24];
  const [intervalSeconds, bucketCount] = settings;
  const end = new Date(FIXED_TIME);
  const start = new Date(end.getTime() - (intervalSeconds * bucketCount * 1000));
  const buckets = Array.from({ length: bucketCount }, (_, index) => ({
    start: new Date(start.getTime() + (index * intervalSeconds * 1000)).toISOString(),
    total: 0,
    protocols: {},
  }));
  if (!empty) {
    buckets[bucketCount - 8] = { ...buckets[bucketCount - 8], total: 1, protocols: { ftp: 1 } };
    buckets[bucketCount - 3] = { ...buckets[bucketCount - 3], total: 1, protocols: { ssh: 1 } };
    buckets[bucketCount - 1] = { ...buckets[bucketCount - 1], total: 1, protocols: { http: 1 } };
  }
  return {
    range,
    from: start.toISOString(),
    to: FIXED_TIME,
    interval_seconds: intervalSeconds,
    generated_at: FIXED_TIME,
    complete_history: true,
    total_events: empty ? 0 : 3,
    previous_total_events: empty ? 0 : 2,
    previous_high_severity: empty ? 0 : 1,
    unique_sources: empty ? 0 : 3,
    severity_counts: { high: empty ? 0 : 1, medium: empty ? 0 : 1, low: empty ? 0 : 1, unknown: 0 },
    buckets,
    protocol_counts: empty ? [] : [
      { name: 'http', count: 1 },
      { name: 'ssh', count: 1 },
      { name: 'ftp', count: 1 },
    ],
    event_type_counts: empty ? [] : [
      { name: 'http_request', count: 1 },
      { name: 'ssh_login_attempt', count: 1 },
      { name: 'ftp_command', count: 1 },
    ],
    recent_high: empty ? [] : [baseAlerts[0]],
  };
};

const baseAssets = [
  { id: 'http-edge', type: 'http', status: 'running', config: { host: '0.0.0.0', port: 8080, response_type: 'apache' }, owner: 'admin', created_at: '2026-07-14T12:00:00.000Z', last_updated: '2026-07-15T17:40:00.000Z' },
  { id: 'ssh-admin', type: 'ssh', status: 'running', config: { host: '0.0.0.0', port: 2222 }, owner: 'admin', created_at: '2026-07-14T12:30:00.000Z', last_updated: '2026-07-15T16:30:00.000Z' },
  { id: 'ftp-archive', type: 'ftp', status: 'stopped', config: { host: '0.0.0.0', port: 2121 }, owner: 'admin', created_at: '2026-07-14T13:00:00.000Z', last_updated: '2026-07-15T15:00:00.000Z', last_action: 'stop' },
  { id: 'dns-resolver', type: 'dns', status: 'running', config: { host: '0.0.0.0', port: 5353 }, owner: 'admin', created_at: '2026-07-14T13:30:00.000Z', last_updated: '2026-07-15T14:00:00.000Z' },
  { id: 'smtp-relay', type: 'smtp', status: 'running', config: { host: '0.0.0.0', port: 2525 }, owner: 'admin', created_at: '2026-07-14T14:00:00.000Z', last_updated: '2026-07-15T13:00:00.000Z' },
  { id: 'mysql-ledger', type: 'mysql', status: 'unhealthy', config: { host: '0.0.0.0', port: 3307 }, owner: 'admin', created_at: '2026-07-14T14:30:00.000Z', last_updated: '2026-07-15T12:00:00.000Z' },
  { id: 'telnet-switch', type: 'telnet', status: 'running', config: { host: '0.0.0.0', port: 2323 }, owner: 'admin', created_at: '2026-07-14T15:00:00.000Z', last_updated: '2026-07-15T11:00:00.000Z' },
];

const baseAlerts = [
  { id: 'alert-1', honeypot_id: 'http-edge', event_type: 'http_request', honeypot_type: 'http', protocol: 'http', severity: 'high', source_ip: '203.0.113.10', source_port: 55102, session_id: 'session-web-17', timestamp: '2026-07-15T17:58:00.000Z', message: 'Credential probe against admin portal', data: { method: 'POST', path: '/admin/login', username: 'admin', password: 'captured-secret' } },
  { id: 'alert-2', honeypot_id: 'ssh-admin', event_type: 'ssh_login_attempt', honeypot_type: 'ssh', protocol: 'ssh', severity: 'medium', source_ip: '198.51.100.24', source_port: 44818, session_id: 'session-ssh-22', timestamp: '2026-07-15T17:52:00.000Z', message: 'Repeated SSH login attempts', data: { username: 'root', password: 'toor' } },
  { id: 'alert-3', honeypot_id: 'ftp-archive', event_type: 'ftp_command', honeypot_type: 'ftp', protocol: 'ftp', severity: 'low', source_ip: '192.0.2.44', source_port: 39211, session_id: 'session-ftp-8', timestamp: '2026-07-15T17:45:00.000Z', message: 'FTP directory enumeration', data: { command: 'LIST /backups' } },
];

const capacity = {
  available: true,
  limits: { global_assets: 100 },
  usage: { global_assets: 7, role_assets: 7, user_assets: 7, unhealthy_assets: 1, role: 'admin', username: 'admin' },
  resources: { cpu_percent: 8, memory_available_bytes: 536870912, disk_free_bytes: 10737418240, file_descriptors_available: 512 },
  reasons: [],
};

const sources = [
  { ip: '203.0.113.10', event_count: 42, protocols: ['http', 'ssh'], last_seen: '2026-07-15T17:58:00.000Z' },
  { ip: '198.51.100.24', event_count: 18, protocols: ['ssh'], last_seen: '2026-07-15T17:52:00.000Z' },
  { ip: '192.0.2.44', event_count: 7, protocols: ['ftp'], last_seen: '2026-07-15T17:45:00.000Z' },
];

const credentials = [
  { username: 'admin', password: 'password123', count: 21, protocols: ['http', 'ssh'] },
  { username: 'root', password: 'toor', count: 12, protocols: ['ssh'] },
  { username: 'backup', password: 'backup', count: 5, protocols: ['ftp'] },
];

const buildAssets = (count) => Array.from({ length: count }, (_, index) => ({
  id: `asset-${String(index + 1).padStart(3, '0')}`,
  type: ['http', 'ssh', 'ftp'][index % 3],
  status: index % 9 === 0 ? 'stopped' : 'running',
  config: { host: '0.0.0.0', port: 10000 + index },
  created_at: '2026-07-14T12:00:00.000Z',
}));

const buildAlerts = (count) => Array.from({ length: count }, (_, index) => ({
  ...baseAlerts[index % baseAlerts.length],
  id: `event-${String(index + 1).padStart(4, '0')}`,
  source_ip: `198.51.100.${(index % 200) + 1}`,
}));

const systemStatus = {
  version: '1.0.0',
  environment: 'testing',
  started_at: '2026-07-13T13:27:00.000Z',
  uptime_seconds: 189180,
  generated_at: '2026-07-15T17:59:00.000Z',
  database: 'sqlite',
  dependencies: [
    { name: 'database', status: 'healthy', detail: 'Accounts and assets can be read and written', checked_at: '2026-07-15T17:59:00.000Z' },
    { name: 'event_store', status: 'healthy', detail: 'Events are being stored', checked_at: '2026-07-15T17:59:00.000Z' },
    { name: 'honeypots', status: 'degraded', detail: '1 of 7 assets need attention', checked_at: '2026-07-15T17:59:00.000Z' },
    { name: 'integrations', status: 'degraded', detail: '2 deliveries failed and 0 were dropped since the API started', checked_at: '2026-07-15T17:59:00.000Z' },
    { name: 'metrics', status: 'healthy', detail: 'The metrics endpoint is enabled', checked_at: '2026-07-15T17:59:00.000Z' },
  ],
  storage: { persistent: true, event_rows: 48211, event_bytes: 38797312, retention_days: 30, max_rows: 0 },
  session_policy: { access_token_minutes: 30, cookie_same_site: 'lax', cookie_secure: false },
  monitoring: { metrics_enabled: true, metrics_token_required: true },
  api_docs_enabled: true,
};

const pluginList = {
  plugins: [
    {
      name: 'siem_connector',
      version: '2.0.0',
      enabled: true,
      supports_test: true,
      status: {
        configured: true,
        target: 'https://siem.example.net',
        secret_configured: true,
        last_success_at: '2026-07-15T17:57:30.000Z',
        last_failure_at: '2026-07-15T16:12:00.000Z',
        last_error: 'The destination answered with HTTP 503',
      },
    },
  ],
  delivery: { queued: 0, delivered: 48209, failed: 2, dropped: 0 },
  warnings: [],
};

const accounts = [
  { username: 'admin', role: 'admin', is_active: true, created_at: '2026-06-01T09:00:00.000Z' },
  { username: 'analyst', role: 'viewer', is_active: true, created_at: '2026-06-12T14:30:00.000Z' },
  { username: 'contractor', role: 'viewer', is_active: false, created_at: '2026-05-20T08:15:00.000Z' },
];

const corsHeaders = {
  'access-control-allow-credentials': 'true',
  'access-control-allow-headers': 'Content-Type, Authorization',
  'access-control-allow-methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'access-control-allow-origin': 'http://127.0.0.1:4173',
};

const respond = (route, status, body) => route.fulfill({
  status,
  contentType: 'application/json',
  headers: corsHeaders,
  body: JSON.stringify(body),
});

export const installQualityFixture = async (
  page,
  { scenario = 'populated', theme = 'light', role = 'admin', assetCount, alertCount } = {},
) => {
  await page.clock.setFixedTime(new Date(FIXED_TIME));
  await page.addInitScript(({ selectedTheme, streamFails }) => {
    localStorage.setItem('theme', selectedTheme);
    localStorage.setItem('refreshInterval', '60');
    // A stand-in for the live alert stream, so its state is the same on every
    // run: it stays connected, or fails every attempt when the API is down.
    window.EventSource = class {
      constructor() {
        this.closed = false;
        setTimeout(() => {
          if (this.closed) return;
          if (streamFails) this.onerror?.();
          else this.onopen?.();
        }, 0);
      }

      addEventListener() {}

      close() { this.closed = true; }
    };
  }, { selectedTheme: theme, streamFails: ['offline', 'error', 'forbidden'].includes(scenario) });

  const calls = new Map();
  await page.route(`${API_URL}/**`, async (route) => {
    const request = route.request();
    if (request.method() === 'OPTIONS') {
      await route.fulfill({ status: 204, headers: corsHeaders });
      return;
    }

    const url = new URL(request.url());
    const path = url.pathname;
    calls.set(path, (calls.get(path) || 0) + 1);

    if (path === '/auth/session') {
      await respond(route, 200, {
        username: role === 'admin' ? 'admin' : 'viewer',
        role,
        expires_at: '2026-07-15T18:30:00.000Z',
      });
      return;
    }

    if (scenario === 'loading' && path !== '/health') return;
    if (scenario === 'offline' && path !== '/health') {
      await route.abort('failed');
      return;
    }
    if (scenario === 'forbidden' && path !== '/health') {
      await respond(route, 403, { detail: 'Viewer access is restricted for this resource' });
      return;
    }
    if (scenario === 'error' && path !== '/health') {
      await respond(route, 503, { detail: 'Fixture service unavailable' });
      return;
    }
    if (
      scenario === 'stale'
      && ['/assets', '/alerts', '/analytics/assets', '/capacity', '/dashboard/summary', '/dashboard/activity', '/system/status', '/plugins', '/users'].includes(path)
      && calls.get(path) > 1
    ) {
      await respond(route, 503, { detail: 'Fixture refresh failed' });
      return;
    }

    if (path === '/health') {
      await respond(route, 200, { status: 'healthy' });
    } else if (path === '/dashboard/summary') {
      await respond(route, 200, { success: true, data: scenario === 'empty' ? { ...summary, total_assets: 0, running_assets: 0, unhealthy_assets: 0, stopped_assets: 0, unhealthy_asset_ids: [], total_connections: 0, recent_alerts: 0 } : summary });
    } else if (path === '/dashboard/activity') {
      await respond(route, 200, { success: true, data: buildActivity(url.searchParams.get('range') || '24h', scenario === 'empty') });
    } else if (path === '/assets') {
      const assets = scenario === 'empty' ? [] : (assetCount ? buildAssets(assetCount) : baseAssets);
      await respond(route, 200, { success: true, data: { assets, count: assets.length } });
    } else if (path === '/capacity') {
      await respond(route, 200, { success: true, data: capacity });
    } else if (path === '/alerts') {
      let alerts = scenario === 'empty' ? [] : (alertCount ? buildAlerts(alertCount) : baseAlerts);
      if (role !== 'admin') alerts = alerts.map((event) => ({ ...event, data: event.data ? { ...event.data, password: event.data.password ? '[redacted]' : undefined } : undefined }));
      // Filter, order, and page the way the API does so the interface is
      // exercised against whole-match totals.
      const params = url.searchParams;
      const needle = (params.get('q') || '').toLowerCase();
      let matches = alerts
        .filter((event) => ['severity', 'protocol', 'session_id', 'source_ip', 'honeypot_id'].every((name) => !params.get(name) || event[name] === params.get(name)))
        .filter((event) => !needle || [event.event_type, event.source_ip, event.session_id, event.honeypot_id].some((value) => String(value || '').toLowerCase().includes(needle)));
      if (params.get('sort') === 'oldest') matches = [...matches].reverse();
      const offset = Number(params.get('offset') || 0);
      const page = matches.slice(offset, offset + Number(params.get('limit') || 50));
      await respond(route, 200, {
        success: true,
        data: {
          alerts: page,
          count: page.length,
          total: matches.length,
          summary: {
            high_priority: matches.filter((event) => event.severity === 'high').length,
            unique_sources: new Set(matches.map((event) => event.source_ip)).size,
          },
        },
      });
    } else if (path === '/analytics/assets') {
      const alerts = scenario === 'empty' ? [] : (alertCount ? buildAlerts(alertCount) : baseAlerts);
      const counts = new Map();
      alerts.forEach((event) => counts.set(event.honeypot_id, (counts.get(event.honeypot_id) || 0) + 1));
      await respond(route, 200, {
        success: true,
        data: {
          assets: [...counts].map(([honeypot_id, event_count]) => ({ honeypot_id, event_count, last_seen: '2026-07-15T17:58:00.000Z' })),
          total: alerts.length,
        },
      });
    } else if (path === '/system/status') {
      await respond(route, 200, { success: true, data: systemStatus });
    } else if (path === '/plugins') {
      await respond(route, 200, { success: true, data: scenario === 'empty' ? { plugins: [], delivery: null, warnings: [] } : pluginList });
    } else if (path === '/users') {
      await respond(route, role === 'admin' ? 200 : 403, role === 'admin' ? { success: true, data: { users: accounts } } : { detail: 'Insufficient permissions' });
    } else if (path === '/analytics/sources') {
      await respond(route, 200, { success: true, data: { sources: scenario === 'empty' ? [] : sources } });
    } else if (path === '/analytics/credentials') {
      await respond(route, 200, { success: true, data: { credentials: scenario === 'empty' ? [] : credentials } });
    } else if (path === '/auth/logout') {
      await respond(route, 200, { success: true });
    } else {
      await respond(route, 404, { detail: `No quality fixture for ${path}` });
    }
  });
};
