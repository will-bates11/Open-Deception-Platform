import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const API_URL = process.env.PLAYWRIGHT_API_URL || 'http://127.0.0.1:5000';
const TEST_PORT = 10009;

const login = async (page) => {
  await page.goto('/login');
  await page.getByLabel('Username').fill('admin');
  await page.getByLabel('Password', { exact: true }).fill('admin123');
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
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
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
    await expect(page.getByRole('heading', { name: 'Activity trend' })).toBeVisible();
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
    await page.getByRole('option', { name: /Settings Manage platform connectivity/ }).click();
    await expect(page.getByText('Connected')).toBeVisible();
    await page.getByRole('combobox', { name: 'Refresh interval' }).selectOption('60');
    await page.locator('label.toggle-switch').click();
    await page.reload();
    await expect(page.getByRole('combobox', { name: 'Refresh interval' })).toHaveValue('60');
    await expect(page.getByRole('checkbox', { name: 'Dark mode' })).toBeChecked();

    const applicationErrors = consoleErrors.filter(
      (message) => !message.startsWith('Failed to load resource:'),
    );
    expect(applicationErrors).toEqual([]);
    const actionableRequestFailures = failedRequests.filter((message) => !message.includes('net::ERR_ABORTED'));
    expect(actionableRequestFailures).toEqual([]);

    await page.getByRole('button', { name: 'Open administrator session menu' }).click();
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

    await password.fill('admin123');
    await page.getByRole('button', { name: 'Sign in securely' }).click();
    await expect(page).toHaveURL(/\/assets$/);
    await expect(page.getByRole('heading', { name: 'Asset Management' })).toBeVisible();

    const stored = await page.evaluate(() => ({
      localKeys: Object.keys(localStorage),
      sessionValues: Object.values(sessionStorage),
    }));
    expect(stored.localKeys).not.toContain('auth_logged_in');
    expect(stored.localKeys).not.toContain('auth_role');
    expect(stored.sessionValues).not.toContain('admin123');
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
    await removeAssetsOnPort(page, TEST_PORT);

    try {
      await page.getByRole('link', { name: 'Assets', exact: true }).click();
      await page.getByRole('button', { name: 'Deploy New Asset' }).click();
      await page.getByRole('combobox').selectOption('http');
      await page.getByRole('spinbutton').fill(String(TEST_PORT));
      await page.getByRole('button', { name: 'Deploy', exact: true }).click();
      await expect(page.getByText('Successfully deployed http honeypot')).toBeVisible();

      const assetCard = page.locator('.asset-card').filter({ hasText: String(TEST_PORT) });
      await expect(assetCard).toBeVisible();
      await page.request.get(`http://127.0.0.1:${TEST_PORT}/issue-42-smoke`);

      await page.getByRole('link', { name: 'Alerts' }).click();
      await page.getByRole('button', { name: 'Refresh Alerts' }).click();
      const event = page.getByRole('button', { name: /http request/i }).first();
      await expect(event).toBeVisible();
      await event.click();
      await expect(page.getByRole('dialog', { name: 'Alert Details' })).toBeVisible();
      await page.keyboard.press('Escape');
      await expect(page.getByRole('dialog')).toHaveCount(0);

      await page.getByRole('link', { name: 'Assets', exact: true }).click();
      const refreshedCard = page.locator('.asset-card').filter({ hasText: String(TEST_PORT) });
      page.once('dialog', (dialog) => dialog.accept());
      await refreshedCard.getByRole('button', { name: 'Remove' }).click();
      await expect(page.getByText(/Successfully removed asset/)).toBeVisible();
    } finally {
      await removeAssetsOnPort(page, TEST_PORT);
    }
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

    for (const path of ['/', '/assets', '/alerts', '/settings', '/design-system']) {
      await page.goto(path);
      await page.waitForLoadState('networkidle');
      await expectNoAccessibilityViolations(page);
    }
  });
});
