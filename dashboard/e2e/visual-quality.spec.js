import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { readFileSync } from 'node:fs';

import { FIXED_TIME, installQualityFixture } from './quality-fixtures.js';

const budgets = JSON.parse(
  readFileSync(new URL('../quality-budgets.json', import.meta.url), 'utf8'),
);

const routeHeadings = {
  '/': 'Dashboard Overview',
  '/assets': 'Asset Management',
  '/alerts': 'Alert Investigation',
  '/settings': 'Settings',
  '/design-system': 'Design System',
};

// Chromium 161, shipped with Playwright 1.66, switches forced-colors emulation
// off while it captures a full-page screenshot. The page is captured through a
// viewport as tall as the document instead, which keeps the emulation active.
const expectForcedColorsScreenshot = async (page, name) => {
  const height = await page.evaluate(() => document.documentElement.scrollHeight);
  await page.setViewportSize({ width: page.viewportSize().width, height });
  await expect(page).toHaveScreenshot(name);
};

const waitForPopulatedRoute = async (page, path) => {
  await expect(page.getByRole('heading', { name: routeHeadings[path], exact: true })).toBeVisible();
  if (path === '/') {
    await expect(page.getByTestId('running-assets')).toHaveText('5/7');
    await expect(page.getByTestId('range-events')).toHaveText('3');
    await expect(page.getByRole('heading', { name: 'Activity trend' })).toBeVisible();
    await expect(page.locator('path.recharts-line-curve').first()).toBeVisible();
  }
  if (path === '/assets') await expect(page.locator('.asset-card')).toHaveCount(7);
  if (path === '/alerts') await expect(page.locator('.event-table tbody tr')).toHaveCount(3);
  if (path === '/settings') {
    await expect(page.getByRole('combobox', { name: 'Refresh interval' })).toBeVisible();
  }
};

test.describe('approved full-route baselines', () => {
  for (const theme of ['light', 'dark']) {
    test(`login route, ${theme} theme`, async ({ page }) => {
      await page.clock.setFixedTime(new Date(FIXED_TIME));
      await page.addInitScript((selectedTheme) => {
        localStorage.clear();
        sessionStorage.clear();
        localStorage.setItem('theme', selectedTheme);
      }, theme);
      await page.route('http://quality-api.test/auth/session', (route) => route.fulfill({
        status: 401,
        contentType: 'application/json',
        body: JSON.stringify({ detail: 'Authentication required' }),
      }));
      await page.goto('/login');
      await expect(page.getByRole('button', { name: 'Sign in securely' })).toBeVisible();
      await expect(page).toHaveScreenshot(`route-login-${theme}.png`, { fullPage: true });
    });

    for (const path of Object.keys(routeHeadings)) {
      const routeName = path === '/' ? 'dashboard' : path.slice(1);
      test(`${routeName} route, ${theme} theme`, async ({ page }) => {
        await installQualityFixture(page, { theme });
        await page.goto(path);
        await waitForPopulatedRoute(page, path);
        await expect(page).toHaveScreenshot(`route-${routeName}-${theme}.png`, { fullPage: true });
      });
    }
  }
});

test.describe('responsive breakpoint baselines @responsive', () => {
  test('authentication experience', async ({ page }, testInfo) => {
    const width = testInfo.project.use.viewport.width;
    await page.clock.setFixedTime(new Date(FIXED_TIME));
    await page.route('http://quality-api.test/auth/session', (route) => route.fulfill({
      status: 401,
      contentType: 'application/json',
      body: JSON.stringify({ detail: 'Authentication required' }),
    }));
    await page.goto('/login');
    await expect(page.getByRole('heading', { name: 'Sign in to your workspace' })).toBeVisible();
    const dimensions = await page.evaluate(() => ({
      documentWidth: document.documentElement.scrollWidth,
      viewportWidth: window.innerWidth,
    }));
    expect(dimensions.documentWidth).toBeLessThanOrEqual(dimensions.viewportWidth);
    await expect(page).toHaveScreenshot(`responsive-login-${width}.png`, { fullPage: true });
  });

  for (const theme of ['light', 'dark']) {
    test(`dashboard ${theme}`, async ({ page }, testInfo) => {
      const width = testInfo.project.use.viewport.width;
      await installQualityFixture(page, { theme });
      await page.goto('/');
      await waitForPopulatedRoute(page, '/');
      await expect(page).toHaveScreenshot(`responsive-dashboard-${width}-${theme}.png`, { fullPage: true });
    });

    test(`assets ${theme}`, async ({ page }, testInfo) => {
      const width = testInfo.project.use.viewport.width;
      await installQualityFixture(page, { theme });
      await page.goto('/assets');
      await waitForPopulatedRoute(page, '/assets');
      await expect(page).toHaveScreenshot(`responsive-assets-${width}-${theme}.png`, { fullPage: true });
    });

    test(`alerts ${theme}`, async ({ page }, testInfo) => {
      const width = testInfo.project.use.viewport.width;
      await installQualityFixture(page, { theme });
      await page.goto('/alerts');
      await waitForPopulatedRoute(page, '/alerts');
      const dimensions = await page.evaluate(() => ({ documentWidth: document.documentElement.scrollWidth, viewportWidth: window.innerWidth }));
      expect(dimensions.documentWidth).toBeLessThanOrEqual(dimensions.viewportWidth);
      await expect(page).toHaveScreenshot(`responsive-alerts-${width}-${theme}.png`, { fullPage: true });
    });
  }

  test('design system reference', async ({ page }, testInfo) => {
    const width = testInfo.project.use.viewport.width;
    await installQualityFixture(page);
    await page.goto('/design-system');
    await expect(page.getByRole('heading', { name: 'Design System', exact: true })).toBeVisible();
    await expect(page).toHaveScreenshot(`responsive-design-system-${width}.png`, { fullPage: true });
  });

  test('mobile navigation drawer remains operable', async ({ page }, testInfo) => {
    const width = testInfo.project.use.viewport.width;
    test.skip(width > 390, 'Mobile drawer is replaced by persistent navigation at this width.');
    await installQualityFixture(page);
    await page.goto('/');
    const trigger = page.getByRole('button', { name: 'Open navigation menu' });
    await trigger.click();
    const drawer = page.getByRole('dialog', { name: 'Navigation' });
    await expect(drawer).toBeVisible();
    await expect(page.getByRole('button', { name: 'Close navigation panel' })).toBeVisible();
    await expect(page).toHaveScreenshot(`responsive-navigation-${width}.png`);
    await page.keyboard.press('Escape');
    await expect(drawer).toBeHidden();
    await expect(trigger).toBeFocused();
  });
});

test.describe('component and data-state baselines', () => {
  for (const scenario of ['loading', 'empty', 'error', 'offline']) {
    test(`dashboard ${scenario} state`, async ({ page }) => {
      await installQualityFixture(page, { scenario });
      await page.goto('/');
      await expect(page.getByRole('heading', { name: 'Dashboard Overview' })).toBeVisible();

      if (scenario === 'empty') {
        await expect(page.getByRole('heading', { name: 'No adversary activity in this range' })).toBeVisible();
      } else {
        const stateName = scenario === 'error' ? 'server-error' : scenario;
        await expect(page.getByTestId(`data-state-${stateName}`).first()).toBeVisible();
      }
      await expect(page.locator('.dashboard')).toHaveScreenshot(`component-dashboard-${scenario}.png`);
    });
  }

  test('dashboard stale state', async ({ page }) => {
    await installQualityFixture(page, { scenario: 'stale' });
    await page.goto('/');
    await waitForPopulatedRoute(page, '/');
    await page.getByRole('button', { name: 'Refresh' }).click();
    await expect(page.getByText('Coverage data may be stale')).toBeVisible();
    await expect(page.getByTestId('data-state-partial')).toBeVisible();
    await expect(page.locator('.dashboard')).toHaveScreenshot('component-dashboard-stale.png');
  });

  for (const scenario of ['loading', 'empty', 'populated', 'error', 'offline', 'forbidden']) {
    test(`assets ${scenario} state`, async ({ page }) => {
      await installQualityFixture(page, { scenario });
      await page.goto('/assets');
      await expect(page.getByRole('heading', { name: 'Asset Management' })).toBeVisible();

      if (scenario === 'populated') {
        await expect(page.locator('.asset-card')).toHaveCount(7);
        await expect(page.locator('.asset-manager')).toHaveScreenshot('component-assets-populated.png');
        return;
      }

      const expectedState = scenario === 'error' ? 'server-error' : scenario;
      const state = page.getByTestId(`data-state-${expectedState}`);
      await expect(state).toBeVisible();
      await expect(state).toHaveScreenshot(`component-assets-${scenario}.png`);
    });
  }

  test('assets stale state', async ({ page }) => {
    await installQualityFixture(page, { scenario: 'stale' });
    await page.goto('/assets');
    await expect(page.locator('.asset-card')).toHaveCount(7);
    await page.getByRole('button', { name: 'Refresh assets' }).click();
    const partial = page.getByTestId('data-state-partial');
    await expect(partial).toBeVisible();
    await expect(partial).toHaveScreenshot('component-assets-stale.png');
  });

  test('asset deployment wizard review', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/assets');
    await waitForPopulatedRoute(page, '/assets');
    await page.getByRole('button', { name: 'Deploy New Asset' }).click();
    await page.getByRole('radio', { name: /DNS/ }).click();
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('spinbutton', { name: 'Listener port' }).fill('10003');
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByText('Preflight passed')).toBeVisible();
    await expect(page.getByRole('dialog', { name: 'Deploy deception asset' })).toHaveScreenshot('component-assets-deployment-review.png');
  });

  test('viewer asset capabilities', async ({ page }) => {
    await installQualityFixture(page, { role: 'viewer' });
    await page.goto('/assets');
    await waitForPopulatedRoute(page, '/assets');
    await expect(page.getByText('Viewer access:')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Deploy New Asset' })).toHaveCount(0);
    await expect(page.locator('.asset-manager')).toHaveScreenshot('component-assets-viewer.png');
  });

  for (const scenario of ['loading', 'empty', 'error', 'offline', 'forbidden']) {
    test(`alerts ${scenario} state`, async ({ page }) => {
      await installQualityFixture(page, { scenario });
      await page.goto('/alerts');
      await expect(page.getByRole('heading', { name: 'Alert Investigation' })).toBeVisible();
      if (scenario === 'empty') await expect(page.getByText('No alerts recorded')).toBeVisible();
      else await expect(page.getByTestId(`data-state-${scenario === 'error' ? 'server-error' : scenario}`).first()).toBeVisible();
      await expect(page.locator('.investigation-workspace')).toHaveScreenshot(`component-alerts-${scenario}.png`);
    });
  }

  test('alerts stale state', async ({ page }) => {
    await installQualityFixture(page, { scenario: 'stale' });
    await page.goto('/alerts');
    await waitForPopulatedRoute(page, '/alerts');
    await page.getByRole('button', { name: 'Refresh' }).click();
    await expect(page.getByText('Showing saved data')).toBeVisible();
    await expect(page.locator('.investigation-workspace')).toHaveScreenshot('component-alerts-stale.png');
  });

  test('alert investigation detail and viewer boundary', async ({ page }) => {
    await installQualityFixture(page, { role: 'viewer' });
    await page.goto('/alerts');
    await waitForPopulatedRoute(page, '/alerts');
    await page.getByRole('button', { name: /Investigate Credential probe/ }).click();
    await expect(page.getByText('Restricted to administrators')).toBeVisible();
    await page.getByRole('button', { name: 'raw', exact: true }).click();
    await expect(page.getByText('[redacted]', { exact: false })).toBeVisible();
    await expect(page.getByText('captured-secret', { exact: false })).toHaveCount(0);
    await page.getByRole('button', { name: 'summary', exact: true }).click();
    await expect(page.getByRole('dialog', { name: 'Investigation detail' })).toHaveScreenshot('component-alerts-investigation-viewer.png');
  });
});

test.describe('administration workspace baselines', () => {
  const sections = {
    health: 'Platform health',
    integrations: 'Integrations',
    accounts: 'Accounts',
  };

  for (const [section, heading] of Object.entries(sections)) {
    test(`settings ${section} section`, async ({ page }) => {
      await installQualityFixture(page);
      await page.goto(`/settings?section=${section}`);
      await expect(page.getByRole('heading', { name: heading, exact: true })).toBeVisible();
      if (section === 'health') {
        await expect(page.locator('.setting-value').filter({ hasText: 'Connected' })).toBeVisible();
        await expect(page.getByRole('region', { name: 'Deployment capacity' })).toContainText('of 100');
      }
      if (section === 'integrations') await expect(page.getByRole('region', { name: 'SIEM webhook' })).toBeVisible();
      if (section === 'accounts') {
        await expect(page.getByRole('table')).toBeVisible();
        await expect(page.getByRole('region', { name: 'Session policy' })).toBeVisible();
      }
      // The measured response time and the time of the test differ between runs.
      await expect(page).toHaveScreenshot(`component-settings-${section}.png`, {
        fullPage: true,
        mask: [page.locator('[data-volatile]')],
      });
    });
  }

  test('settings health keeps the last status and marks it stale after a failed refresh', async ({ page }) => {
    await installQualityFixture(page, { scenario: 'stale' });
    await page.goto('/settings?section=health');
    const dependencies = page.getByRole('region', { name: 'Dependencies' });
    await expect(dependencies.getByRole('listitem')).toHaveCount(5);
    await page.getByRole('button', { name: 'Refresh status' }).click();
    await expect(dependencies.getByText('Showing saved status')).toBeVisible();
    await expect(dependencies.getByText('Stale')).toHaveCount(5);
    await expect(dependencies).toHaveScreenshot('component-settings-health-stale.png');
  });

  test('viewer sees integrations read-only and has no accounts section', async ({ page }) => {
    await installQualityFixture(page, { role: 'viewer' });
    await page.goto('/settings?section=accounts');
    await expect(page.getByRole('tab', { name: 'Accounts' })).toHaveCount(0);
    await expect(page.getByRole('tab', { name: 'Preferences' })).toHaveAttribute('aria-selected', 'true');
    await page.getByRole('tab', { name: 'Integrations' }).click();
    await expect(page.getByRole('region', { name: 'SIEM webhook' })).toBeVisible();
    await expect(page.getByRole('switch')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Send test event' })).toHaveCount(0);
    await expect(page).toHaveScreenshot('component-settings-integrations-viewer.png', { fullPage: true });
  });

  test('compact density tightens spacing without changing text size', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/settings');
    const card = page.locator('.admin-card').first();
    const comfortable = await card.evaluate((element) => ({
      padding: getComputedStyle(element).paddingTop,
      font: getComputedStyle(element.querySelector('h3')).fontSize,
    }));
    await page.getByRole('combobox', { name: 'Density' }).selectOption('compact');
    await expect(page.locator('html')).toHaveAttribute('data-density', 'compact');
    // The padding change is a transition, shortened but not removed under reduced
    // motion, so the computed value is polled until it has settled.
    await expect
      .poll(() => card.evaluate((element) => Number.parseFloat(getComputedStyle(element).paddingTop)))
      .toBeLessThan(Number.parseFloat(comfortable.padding));
    const compactFont = await card.evaluate((element) => getComputedStyle(element.querySelector('h3')).fontSize);
    expect(compactFont).toBe(comfortable.font);
    await page.reload();
    await expect(page.locator('html')).toHaveAttribute('data-density', 'compact');
  });
});

test.describe('accessibility media readiness', () => {
  for (const theme of ['light', 'dark']) {
    test(`design system has no automated WCAG A or AA violations in ${theme} theme`, async ({ page }) => {
      await installQualityFixture(page, { theme });
      await page.goto('/design-system');
      await expect(page.getByRole('heading', { name: 'Design System', exact: true })).toBeVisible();
      const results = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
        .analyze();
      expect(results.violations).toEqual([]);
    });
  }

  test('reduced motion disables nonessential animation', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await installQualityFixture(page);
    await page.goto('/assets');
    await expect(page.locator('.asset-card')).toHaveCount(7);
    const durations = await page.locator('.app-shell').evaluate((root) => {
      const values = [];
      for (const element of [root, ...root.querySelectorAll('*')]) {
        const style = getComputedStyle(element);
        values.push(style.animationDuration, style.transitionDuration);
      }
      return values;
    });
    const durationToMs = (duration) => {
      const value = Number.parseFloat(duration);
      return duration.endsWith('ms') ? value : value * 1000;
    };
    expect(
      durations.every((durationList) => durationList
        .split(',')
        .every((duration) => durationToMs(duration.trim()) <= 1)),
    ).toBe(true);
  });

  test('forced colors preserve the assets hierarchy', async ({ page }) => {
    await page.emulateMedia({ forcedColors: 'active' });
    await installQualityFixture(page);
    await page.goto('/assets');
    await expect(page.locator('.asset-card')).toHaveCount(7);
    await expectForcedColorsScreenshot(page, 'forced-colors-assets.png');
  });

  test('forced colors preserve the design system hierarchy', async ({ page }) => {
    await page.emulateMedia({ forcedColors: 'active' });
    await installQualityFixture(page);
    await page.goto('/design-system');
    await expect(page.getByRole('heading', { name: 'Design System', exact: true })).toBeVisible();
    await expectForcedColorsScreenshot(page, 'forced-colors-design-system.png');
  });
});

test.describe('route and collection performance budgets', () => {
  test('happy-path routes stay within loading and interaction budgets', async ({ page }) => {
    const consoleErrors = [];
    const failedRequests = [];
    page.on('console', (message) => {
      if (message.type() === 'error') consoleErrors.push(message.text());
    });
    page.on('requestfailed', (request) => {
      if (request.url().startsWith('http://quality-api.test')) {
        failedRequests.push(`${request.method()} ${request.url()}`);
      }
    });

    await installQualityFixture(page);
    let startedAt = Date.now();
    await page.goto('/');
    await waitForPopulatedRoute(page, '/');
    expect(Date.now() - startedAt).toBeLessThanOrEqual(budgets.routes.readyMs);

    for (const [linkName, path] of [['Assets', '/assets'], ['Alerts', '/alerts'], ['Settings', '/settings']]) {
      startedAt = Date.now();
      await page.getByRole('link', { name: linkName, exact: true }).click();
      await waitForPopulatedRoute(page, path);
      expect(Date.now() - startedAt).toBeLessThanOrEqual(budgets.routes.interactionMs);
    }

    expect(consoleErrors).toEqual([]);
    expect(failedRequests).toEqual([]);
  });

  test('realistic asset and event volumes remain responsive', async ({ page }) => {
    await installQualityFixture(page, {
      assetCount: budgets.collections.assets,
      alertCount: budgets.collections.alerts,
    });

    let startedAt = Date.now();
    await page.goto('/assets');
    await expect(page.locator('.asset-card')).toHaveCount(budgets.collections.assets);
    expect(Date.now() - startedAt).toBeLessThanOrEqual(budgets.routes.largeCollectionReadyMs);

    startedAt = Date.now();
    await page.getByRole('link', { name: 'Alerts', exact: true }).click();
    await expect(page.locator('.event-table tbody tr')).toHaveCount(25);
    expect(Date.now() - startedAt).toBeLessThanOrEqual(budgets.routes.largeCollectionReadyMs);

    startedAt = Date.now();
    await page.getByRole('combobox', { name: 'Severity' }).selectOption('medium');
    await expect(page.getByRole('combobox', { name: 'Severity' })).toHaveValue('medium');
    await expect(page.locator('.queue-pagination')).toContainText(`of ${budgets.collections.alerts / 3}`);
    expect(Date.now() - startedAt).toBeLessThanOrEqual(budgets.routes.filterInteractionMs);
  });

  test('every event in a queue larger than 500 is reachable and filters cover the whole range', async ({ page }) => {
    const total = budgets.collections.alerts;
    expect(total).toBeGreaterThan(500);
    await installQualityFixture(page, { alertCount: total });

    await page.goto('/alerts');
    const pagination = page.locator('.queue-pagination');
    await expect(pagination).toContainText(`Showing 1 to 25 of ${total}`);
    const summary = page.getByRole('region', { name: 'Current investigation summary' });
    await expect(summary).toContainText(`${total}Matching events`);
    await expect(summary).toContainText(`${total / 3}High priority`);

    // Walk to the final page through the address, then with the control.
    const lastPage = Math.ceil(total / 25);
    await page.goto(`/alerts?page=${lastPage - 1}`);
    await expect(pagination).toContainText(`Showing ${total - 49} to ${total - 25} of ${total}`);
    await page.getByRole('button', { name: 'Next' }).click();
    await expect(pagination).toContainText(`Showing ${total - 24} to ${total} of ${total}`);
    await expect(page.getByRole('button', { name: 'Next' })).toBeDisabled();
    await expect(page.locator('.event-table tbody tr')).toHaveCount(25);

    // A filter applies to all events, not to the rows that happen to be loaded.
    await page.getByRole('combobox', { name: 'Severity' }).selectOption('high');
    await expect(pagination).toContainText(`Showing 1 to 25 of ${total / 3}`);
    await expect(summary).toContainText(`${total / 3}Matching events`);
    await page.getByRole('textbox', { name: 'Search events' }).fill('198.51.100.200');
    await expect(pagination).toContainText('of 1');
    await expect(page.locator('.event-table tbody tr')).toHaveCount(1);

    await expect(page.getByRole('combobox', { name: 'Status' })).toHaveCount(0);
    await expect(page.getByRole('columnheader', { name: 'Owner' })).toHaveCount(0);
  });
});
