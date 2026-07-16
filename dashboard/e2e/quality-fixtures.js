const API_URL = 'http://quality-api.test';
export const FIXED_TIME = '2026-07-15T18:00:00.000Z';

const summary = {
  total_assets: 3,
  running_assets: 2,
  total_connections: 1842,
  recent_alerts: 37,
  recent_alert_window: {
    hours: 24,
    from: '2026-07-14T18:00:00.000Z',
    to: FIXED_TIME,
  },
  generated_at: FIXED_TIME,
};

const baseAssets = [
  { id: 'http-edge', type: 'http', status: 'running', config: { host: '0.0.0.0', port: 8080 }, created_at: '2026-07-14T12:00:00.000Z' },
  { id: 'ssh-admin', type: 'ssh', status: 'running', config: { host: '0.0.0.0', port: 2222 }, created_at: '2026-07-14T12:30:00.000Z' },
  { id: 'ftp-archive', type: 'ftp', status: 'stopped', config: { host: '0.0.0.0', port: 2121 }, created_at: '2026-07-14T13:00:00.000Z' },
];

const baseAlerts = [
  { id: 'alert-1', event_type: 'http_request', honeypot_type: 'http', protocol: 'http', severity: 'high', source_ip: '203.0.113.10', timestamp: '2026-07-15T17:58:00.000Z', message: 'Credential probe against admin portal' },
  { id: 'alert-2', event_type: 'ssh_login_attempt', honeypot_type: 'ssh', protocol: 'ssh', severity: 'medium', source_ip: '198.51.100.24', timestamp: '2026-07-15T17:52:00.000Z', message: 'Repeated SSH login attempts' },
  { id: 'alert-3', event_type: 'ftp_command', honeypot_type: 'ftp', protocol: 'ftp', severity: 'low', source_ip: '192.0.2.44', timestamp: '2026-07-15T17:45:00.000Z', message: 'FTP directory enumeration' },
];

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
  await page.addInitScript(({ selectedTheme }) => {
    localStorage.setItem('theme', selectedTheme);
    localStorage.setItem('refreshInterval', '60');
  }, { selectedTheme: theme });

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
    if (scenario === 'stale' && path === '/assets' && calls.get(path) > 1) {
      await respond(route, 503, { detail: 'Fixture refresh failed' });
      return;
    }

    if (path === '/health') {
      await respond(route, 200, { status: 'healthy' });
    } else if (path === '/dashboard/summary') {
      await respond(route, 200, { success: true, data: scenario === 'empty' ? { ...summary, total_assets: 0, running_assets: 0, total_connections: 0, recent_alerts: 0 } : summary });
    } else if (path === '/assets') {
      const assets = scenario === 'empty' ? [] : (assetCount ? buildAssets(assetCount) : baseAssets);
      await respond(route, 200, { success: true, data: { assets, count: assets.length } });
    } else if (path === '/alerts') {
      const alerts = scenario === 'empty' ? [] : (alertCount ? buildAlerts(alertCount) : baseAlerts);
      await respond(route, 200, { success: true, data: { alerts, count: alerts.length, total: alerts.length } });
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
