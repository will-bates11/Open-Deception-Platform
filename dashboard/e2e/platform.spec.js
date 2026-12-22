import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { readFileSync } from 'node:fs';

const API_URL = process.env.PLAYWRIGHT_API_URL || 'http://localhost:5000';
const budgets = JSON.parse(readFileSync(new URL('../quality-budgets.json', import.meta.url), 'utf8'));
// The platform has no default credentials. The stack under test supplies the
// administrator password that scripts/configure_env.py generated.
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
if (!ADMIN_PASSWORD) {
  throw new Error('Set ADMIN_PASSWORD to the administrator password of the stack under test.');
}
const TEST_PROTOCOLS = [
  { type: 'http', label: 'HTTP', port: 10000 },
  { type: 'ftp', label: 'FTP', port: 10001 },
  { type: 'ssh', label: 'SSH', port: 10002 },
  { type: 'dns', label: 'DNS', port: 10003 },
  { type: 'smtp', label: 'SMTP', port: 10004 },
  { type: 'mysql', label: 'MySQL', port: 10005 },
  { type: 'telnet', label: 'Telnet', port: 10006 },
];

const login = async (page) => {
  await page.goto('/login');
  await page.getByLabel('Username').fill('admin');
  await page.getByLabel('Password', { exact: true }).fill(ADMIN_PASSWORD);
  await page.getByRole('button', { name: 'Sign in securely' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard Overview' })).toBeVisible();
};

const removeAssetsOnPort = async (page, port) => {
  const response = await page.request.get(`${API_URL}/assets`);
  if (!response.ok()) return;
  const payload = await response.json();
  const data = payload.data || {};
  const assets = Array.isArray(data.assets)
    ? data.assets
    : Object.values(data.assets_by_id || data);

  for (const asset of assets) {
    if (Number(asset?.config?.port) === port) {
      await page.request.delete(`${API_URL}/assets/${encodeURIComponent(asset.id)}`);
    }
  }
};

const expectNoAccessibilityViolations = async (page) => {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(results.violations).toEqual([]);
};

test.describe('real platform smoke coverage', () => {
  test('login, dashboard, settings, and logout', async ({ page }) => {
    const consoleErrors = [];
    const failedRequests = [];
    page.on('console', (message) => {
      if (message.type() === 'error') consoleErrors.push(message.text());
    });
    page.on('requestfailed', (request) => {
      failedRequests.push(`${request.method()} ${request.url()}: ${request.failure()?.errorText || 'failed'}`);
    });

    await login(page);

    await expect(page.getByTestId('running-assets')).not.toHaveText('Unavailable');
    // A stack that has not captured any events yet shows the empty state in
    // place of the trend chart; either one proves the activity section loaded.
    await expect(
      page.getByRole('heading', { name: /^(Activity trend|No adversary activity in this range)$/ }),
    ).toBeVisible();
    await page.evaluate(() => document.activeElement?.blur());
    await page.keyboard.press('Tab');
    await expect(page.getByRole('link', { name: 'Skip to main content' })).toBeFocused();
    await page.getByRole('button', { name: 'Collapse navigation' }).click();
    await expect(page.getByRole('link', { name: 'Dashboard' })).toHaveAttribute('aria-current', 'page');
    await expect(page.getByRole('button', { name: 'Expand navigation' })).toBeVisible();
    await page.getByRole('button', { name: 'Expand navigation' }).click();

    await page.keyboard.press('Control+k');
    await expect(page.getByRole('textbox', { name: 'Search routes' })).toBeFocused();
    await page.getByRole('textbox', { name: 'Search routes' }).fill('settings');
    await page.getByRole('option', { name: /Settings Personal preferences/ }).click();
    await page.getByRole('combobox', { name: 'Refresh interval' }).selectOption('60');
    await expect(page.getByText('Refresh interval saved.')).toBeVisible();
    // The control is toggled the way a pointer user does it, through its label.
    await page.locator('label.switch', { hasText: 'Dark mode' }).click();
    await expect(page.getByText('Theme saved.')).toBeVisible();
    await page.reload();
    await expect(page.getByRole('combobox', { name: 'Refresh interval' })).toHaveValue('60');
    await expect(page.getByRole('switch', { name: /Dark mode/ })).toBeChecked();

    // Platform health reports the API connection and each dependency.
    await page.getByRole('tab', { name: 'Platform health' }).click();
    await expect(page.locator('.setting-value').filter({ hasText: 'Connected' })).toBeVisible();
    const dependencies = page.getByRole('region', { name: 'Dependencies' });
    for (const name of ['Database', 'Event store', 'Honeypot assets', 'Integrations', 'Metrics endpoint']) {
      await expect(dependencies.getByText(name, { exact: true })).toBeVisible();
    }
    await expect(dependencies.getByText('Unavailable')).toHaveCount(0);
    await expect(page.getByRole('region', { name: 'Deployment capacity' })).toContainText('Accepted');

    const applicationErrors = consoleErrors.filter(
      (message) => !message.startsWith('Failed to load resource:'),
    );
    expect(applicationErrors).toEqual([]);
    const actionableRequestFailures = failedRequests.filter((message) => !message.includes('net::ERR_ABORTED'));
    expect(actionableRequestFailures).toEqual([]);

    await page.getByRole('button', { name: /Administrator .*session menu/ }).click();
    await page.getByRole('menuitem', { name: 'Log out' }).click();
    await expect(page.getByRole('button', { name: 'Sign in securely' })).toBeVisible();
    await expect.poll(async () => (await page.request.get(`${API_URL}/auth/session`)).status()).toBe(401);
  });

  test('authentication states preserve safe return routes without persistent credentials', async ({ page }) => {
    await page.goto('/assets');
    await expect(page.getByRole('heading', { name: 'Sign in to your workspace' })).toBeVisible();

    const password = page.getByLabel('Password', { exact: true });
    await page.getByLabel('Username').fill('admin');
    await password.fill('incorrect-password');
    await page.getByRole('button', { name: 'Show password' }).click();
    await expect(password).toHaveAttribute('type', 'text');
    await page.getByRole('button', { name: 'Sign in securely' }).click();
    await expect(page.getByText('The username or password is incorrect.')).toBeVisible();
    await expect(password).toHaveValue('');

    await password.fill(ADMIN_PASSWORD);
    await page.getByRole('button', { name: 'Sign in securely' }).click();
    await expect(page).toHaveURL(/\/assets$/);
    await expect(page.getByRole('heading', { name: 'Asset Management' })).toBeVisible();

    const stored = await page.evaluate(() => ({
      localKeys: Object.keys(localStorage),
      sessionValues: Object.values(sessionStorage),
    }));
    expect(stored.localKeys).not.toContain('auth_logged_in');
    expect(stored.localKeys).not.toContain('auth_role');
    expect(stored.sessionValues).not.toContain(ADMIN_PASSWORD);
  });

  test('mobile shell preserves navigation access and page background', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await login(page);
    const trigger = page.getByRole('button', { name: 'Open navigation menu' });
    await expect(trigger).toBeVisible();
    await trigger.click();
    const drawer = page.getByRole('dialog', { name: 'Navigation' });
    await expect(drawer).toBeVisible();
    await expect(page.getByRole('button', { name: 'Close navigation panel' })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(drawer).toBeHidden();
    await expect(trigger).toBeFocused();
    const layout = await page.evaluate(() => ({
      background: getComputedStyle(document.body).backgroundColor,
      documentWidth: document.documentElement.scrollWidth,
      viewportWidth: window.innerWidth,
    }));
    expect(layout.documentWidth).toBeLessThanOrEqual(layout.viewportWidth);
    expect(layout.background).not.toBe('rgba(0, 0, 0, 0)');
  });

  test('asset lifecycle produces an alert that can be investigated', async ({ page }) => {
    await login(page);
    for (const protocol of TEST_PROTOCOLS) await removeAssetsOnPort(page, protocol.port);

    try {
      await page.getByRole('link', { name: 'Assets', exact: true }).click();
      for (const protocol of TEST_PROTOCOLS) {
        await page.getByRole('button', { name: 'Deploy New Asset' }).click();
        await page.getByRole('radio', { name: new RegExp(protocol.label) }).click();
        await page.getByRole('button', { name: 'Continue' }).click();
        await page.getByRole('spinbutton', { name: 'Listener port' }).fill(String(protocol.port));
        await page.getByRole('button', { name: 'Continue' }).click();
        await expect(page.getByText('Preflight passed')).toBeVisible();
        await page.getByRole('button', { name: 'Deploy asset' }).click();
        await expect(page.getByText(`Successfully deployed ${protocol.type} honeypot`)).toBeVisible();
      }

      const assetCard = page.locator('.asset-card').filter({ hasText: String(TEST_PROTOCOLS[0].port) });
      await expect(assetCard).toBeVisible();
      await assetCard.getByRole('button', { name: 'Restart' }).click();
      await page.getByRole('button', { name: 'Confirm restart' }).click();
      await expect(page.getByText('restart completed for 1 asset')).toBeVisible();
      await page.request.get(`http://127.0.0.1:${TEST_PROTOCOLS[0].port}/issue-55-smoke`);

      await page.getByRole('link', { name: 'Alerts' }).click();
      await page.getByRole('button', { name: 'Refresh' }).click();
      const event = page.getByRole('button', { name: /Investigate http request/i }).first();
      await expect(event).toBeVisible();
      await event.click();
      await expect(page.getByRole('dialog', { name: 'Investigation detail' })).toBeVisible();
      await expect(page.getByText('Normalized evidence')).toBeVisible();
      await page.getByRole('button', { name: 'Protocol activity' }).click();
      await expect(page.getByRole('dialog')).toHaveCount(0);
      await expect(page.getByRole('combobox', { name: 'Protocol' })).toHaveValue('http');
      await expect(page).toHaveURL(/protocol=http/);

      await page.getByRole('link', { name: 'Assets', exact: true }).click();
      const refreshedCard = page.locator('.asset-card').filter({ hasText: String(TEST_PROTOCOLS[0].port) });
      await refreshedCard.getByRole('button', { name: 'Remove' }).click();
      await page.getByRole('button', { name: 'Confirm remove' }).click();
      await expect(page.getByText('Successfully removed 1 asset')).toBeVisible();
    } finally {
      for (const protocol of TEST_PROTOCOLS) await removeAssetsOnPort(page, protocol.port);
    }
  });

  test('overview load requests each data endpoint once', async ({ page }) => {
    const requests = new Map();
    await page.goto('/login');
    await page.getByLabel('Username').fill('admin');
    await page.getByLabel('Password', { exact: true }).fill(ADMIN_PASSWORD);
    // Count from the moment of sign-in so only the overview load is measured.
    page.on('request', (request) => {
      if (!request.url().startsWith(API_URL) || request.method() !== 'GET') return;
      const path = new URL(request.url()).pathname;
      requests.set(path, (requests.get(path) || 0) + 1);
    });
    await page.getByRole('button', { name: 'Sign in securely' }).click();
    await expect(page.getByRole('heading', { name: 'Dashboard Overview' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Top Source IPs' })).toBeVisible();
    await page.waitForLoadState('networkidle');

    for (const path of ['/dashboard/summary', '/dashboard/activity', '/analytics/sources', '/analytics/credentials']) {
      expect(requests.get(path), `${path} was requested`).toBeGreaterThanOrEqual(1);
    }
    const repeated = [...requests].filter(([, count]) => count > budgets.requests.overviewLoadPerEndpoint);
    expect(repeated).toEqual([]);
  });

  test('alert queue follows the refresh preference, falls back to polling, and resumes the live stream', async ({ page }) => {
    test.setTimeout(150_000);
    const STREAM_PORT = 10008;
    const marker = `stream-${Date.now()}`;
    const listRequests = [];
    page.on('request', (request) => {
      const url = new URL(request.url());
      if (request.url().startsWith(API_URL) && url.pathname === '/alerts' && url.searchParams.has('offset')) {
        listRequests.push(Date.now());
      }
    });

    await login(page);
    await removeAssetsOnPort(page, STREAM_PORT);
    try {
      const deployed = await page.request.post(`${API_URL}/assets`, {
        data: { type: 'http', config: { host: '0.0.0.0', port: STREAM_PORT } },
      });
      expect(deployed.ok()).toBe(true);

      // With the stream blocked, the queue polls at the preferred interval.
      await page.route(`${API_URL}/alerts/stream`, (route) => route.abort());
      await page.getByRole('link', { name: 'Settings', exact: true }).click();
      await page.getByRole('combobox', { name: 'Refresh interval' }).selectOption('10');
      await page.getByRole('link', { name: 'Alerts', exact: true }).click();
      const state = page.getByTestId('stream-state');
      await expect(state).toHaveText('Polling every 5s', { timeout: 20_000 });
      await expect(page.getByTestId('stream-detail')).toContainText('The live stream is unavailable');

      // One request per interval: no duplicates from the preference or route change.
      const pollingFrom = Date.now();
      await page.waitForTimeout(11_000);
      const polled = listRequests.filter((time) => time >= pollingFrom).length;
      expect(polled).toBeGreaterThanOrEqual(2);
      expect(polled).toBeLessThanOrEqual(3);

      // An event captured during the outage arrives through polling.
      await page.request.get(`http://127.0.0.1:${STREAM_PORT}/${marker}-polled`);
      await page.getByRole('textbox', { name: 'Search events' }).fill('http_request');
      await expect(page.locator('.event-table tbody tr').first()).toBeVisible({ timeout: 15_000 });

      // When the stream becomes reachable again the queue reconnects by itself.
      await page.unroute(`${API_URL}/alerts/stream`);
      await expect(state).toHaveText('Live stream', { timeout: 45_000 });
      await page.getByRole('combobox', { name: 'Sort' }).selectOption('newest');
      const total = async () => Number((await page.locator('.queue-pagination > span').first().textContent()).match(/of (\d+)/)[1]);
      const before = await total();

      // A new event now reaches the page through the stream, well inside the
      // polling interval and without a manual refresh.
      const liveFrom = Date.now();
      await page.request.get(`http://127.0.0.1:${STREAM_PORT}/${marker}-live`);
      await expect.poll(total, { timeout: 4_000 }).toBeGreaterThan(before);
      expect(Date.now() - liveFrom).toBeLessThan(4_500);
      await expect(page.getByTestId('stream-detail')).toContainText('Last event received');

      // While the stream is live the queue does not poll.
      const quietFrom = Date.now();
      await page.waitForTimeout(7_000);
      expect(listRequests.filter((time) => time >= quietFrom + 2_000).length).toBe(0);
    } finally {
      await page.unroute(`${API_URL}/alerts/stream`).catch(() => {});
      await removeAssetsOnPort(page, STREAM_PORT);
    }
  });

  test('administrator manages accounts and a viewer cannot', async ({ page }) => {
    test.setTimeout(90_000);
    const account = `e2e${Date.now()}`;
    const password = `Pw-${Date.now()}-smoke-test`;
    const signIn = async (username, secret) => {
      await page.goto('/login');
      await page.getByLabel('Username').fill(username);
      await page.getByLabel('Password', { exact: true }).fill(secret);
      await page.getByRole('button', { name: 'Sign in securely' }).click();
    };
    const signOut = async (role) => {
      await page.getByRole('button', { name: new RegExp(`${role} .*session menu`, 'i') }).click();
      await page.getByRole('menuitem', { name: 'Log out' }).click();
      await expect(page.getByRole('heading', { name: 'Sign in to your workspace' })).toBeVisible();
    };

    await login(page);
    await page.goto('/settings?section=accounts');
    const form = page.locator('form', { has: page.getByRole('heading', { name: 'Add an account' }) });
    await form.getByLabel(/^Username/).fill(account);
    await form.getByLabel(/^Password/).fill(password);
    await form.getByLabel(/^Confirm password/).fill(password);
    await form.getByRole('button', { name: 'Create account' }).click();
    await expect(page.getByText(`Account ${account} was created.`)).toBeVisible();
    const row = page.getByRole('row', { name: new RegExp(account) });
    await expect(row).toContainText('Viewer');
    await expect(row).toContainText('Active');
    // The password is not kept in the form or shown anywhere on the page.
    await expect(form.getByLabel(/^Password/)).toHaveValue('');
    await expect(page.getByText(password)).toHaveCount(0);
    await signOut('administrator');

    // The new viewer can sign in and sees neither accounts nor mutation controls.
    await signIn(account, password);
    await expect(page.getByRole('button', { name: /Viewer .*session menu/ })).toBeVisible();
    await page.goto('/settings?section=accounts');
    await expect(page.getByRole('tab', { name: 'Accounts' })).toHaveCount(0);
    await expect(page.getByRole('heading', { name: 'Add an account' })).toHaveCount(0);
    await page.getByRole('tab', { name: 'Integrations' }).click();
    await expect(page.getByRole('heading', { name: 'Integrations', exact: true })).toBeVisible();
    await expect(page.getByRole('switch')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Send test event' })).toHaveCount(0);
    const refused = await page.request.get(`${API_URL}/users`);
    expect(refused.status()).toBe(403);
    await signOut('viewer');

    // Deactivating the account takes effect immediately. Signing in returns
    // to the page that was open last, so the shell is awaited, not a route.
    await signIn('admin', ADMIN_PASSWORD);
    await expect(page.getByRole('button', { name: /Administrator .*session menu/ })).toBeVisible();
    await page.goto('/settings?section=accounts');
    await page.getByRole('button', { name: `Deactivate ${account}` }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Deactivate account' }).click();
    await expect(page.getByText(`Account ${account} was deactivated`)).toBeVisible();
    await expect(page.getByRole('row', { name: new RegExp(account) })).toContainText('Deactivated');
    await signOut('administrator');
    await signIn(account, password);
    await expect(page.getByText('The username or password is incorrect.')).toBeVisible();
  });

  test('missing session cookie redirects with expiry context', async ({ page, context }) => {
    const consoleErrors = [];
    page.on('console', (message) => {
      if (message.type() === 'error') consoleErrors.push(message.text());
    });

    await login(page);
    await page.waitForLoadState('networkidle');
    await context.clearCookies();
    await page.goto('/assets');

    await expect(page.getByRole('button', { name: 'Sign in securely' })).toBeVisible();
    await expect(page.getByText('Your session expired. Please sign in again.')).toBeVisible();
    const applicationErrors = consoleErrors.filter(
      (message) => !message.startsWith('Failed to load resource:'),
    );
    expect(applicationErrors).toEqual([]);
  });

  test('critical routes have no automated WCAG A or AA violations', async ({ page }) => {
    await page.goto('/login');
    await expectNoAccessibilityViolations(page);
    await login(page);

    const headings = {
      '/': 'Dashboard Overview',
      '/assets': 'Asset Management',
      '/alerts': 'Alert Investigation',
      '/settings': 'Settings',
      '/settings?section=health': 'Platform health',
      '/settings?section=integrations': 'Integrations',
      '/settings?section=accounts': 'Accounts',
      '/design-system': 'Design System',
    };
    for (const [path, heading] of Object.entries(headings)) {
      await page.goto(path);
      // The alert queue keeps a live stream open, so the network never goes
      // idle there. Wait for the content of each route instead.
      await expect(page.getByRole('heading', { name: heading, exact: true })).toBeVisible();
      await expect(page.getByText('Loading data')).toHaveCount(0);
      await expectNoAccessibilityViolations(page);
    }
  });
});
