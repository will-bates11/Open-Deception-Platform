import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

import { installQualityFixture } from './quality-fixtures';

// WCAG 2.2 level A and AA. The 2.2 tag adds the target size rule.
const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];

const scan = async (page) => {
  // Contrast is measured on what is painted, so a dialog that is still fading
  // in would be judged on its half-transparent state. Spinners repeat without
  // end and are not waited for.
  await page.evaluate(() => Promise.all(document.getAnimations()
    .filter((animation) => Number.isFinite(animation.effect?.getComputedTiming().endTime))
    .map((animation) => animation.finished.catch(() => {}))));
  const results = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  // Reduced to what identifies a failure, so a report is readable.
  return results.violations.map((violation) => ({
    rule: violation.id,
    impact: violation.impact,
    targets: violation.nodes.map((node) => node.target.join(' ')).slice(0, 5),
  }));
};

const ROUTES = {
  '/': 'Dashboard Overview',
  '/assets': 'Asset Management',
  '/alerts': 'Alert Investigation',
  '/settings': 'Personal preferences',
  '/settings?section=health': 'Platform health',
  '/settings?section=integrations': 'Integrations',
  '/settings?section=accounts': 'Accounts',
  '/design-system': 'Design System',
};

const ready = async (page, path) => {
  await expect(page.getByRole('heading', { name: ROUTES[path], exact: true })).toBeVisible();
  await expect(page.getByText('Loading data')).toHaveCount(0);
  if (path === '/') await expect(page.getByRole('heading', { name: 'Top Source IPs' })).toBeVisible();
  if (path === '/assets') await expect(page.locator('.asset-card')).toHaveCount(7);
  if (path === '/alerts') await expect(page.locator('.event-table tbody tr')).toHaveCount(3);
  if (path.endsWith('health')) await expect(page.getByRole('region', { name: 'Dependencies' }).getByRole('listitem')).toHaveCount(5);
  if (path.endsWith('integrations')) await expect(page.getByRole('region', { name: 'SIEM webhook' })).toBeVisible();
  if (path.endsWith('accounts')) await expect(page.getByRole('table')).toBeVisible();
};

test.describe('automated WCAG 2.2 A and AA checks', () => {
  for (const theme of ['light', 'dark']) {
    test(`sign-in page, ${theme} theme`, async ({ page }) => {
      await page.addInitScript((selected) => localStorage.setItem('theme', selected), theme);
      await page.route('http://quality-api.test/auth/session', (route) => route.fulfill({
        status: 401,
        contentType: 'application/json',
        body: JSON.stringify({ detail: 'Authentication required' }),
      }));
      await page.goto('/login');
      await expect(page.getByRole('button', { name: 'Sign in securely' })).toBeVisible();
      expect(await scan(page)).toEqual([]);
    });

    for (const path of Object.keys(ROUTES)) {
      test(`${path}, ${theme} theme`, async ({ page }) => {
        await installQualityFixture(page, { theme });
        await page.goto(path);
        await ready(page, path);
        expect(await scan(page)).toEqual([]);
      });
    }
  }

  for (const path of ['/', '/assets', '/alerts']) {
    for (const scenario of ['loading', 'empty', 'error', 'offline', 'forbidden']) {
      test(`${path} in the ${scenario} state`, async ({ page }) => {
        await installQualityFixture(page, { scenario });
        await page.goto(path);
        await expect(page.getByRole('heading', { name: ROUTES[path], exact: true })).toBeVisible();
        if (scenario !== 'empty') {
          await expect(page.getByTestId(`data-state-${scenario === 'error' ? 'server-error' : scenario}`).first()).toBeVisible();
        }
        expect(await scan(page)).toEqual([]);
      });
    }
  }

  for (const path of ['/', '/assets', '/alerts', '/settings', '/settings?section=integrations']) {
    test(`${path} as a viewer`, async ({ page }) => {
      await installQualityFixture(page, { role: 'viewer' });
      await page.goto(path);
      await ready(page, path);
      expect(await scan(page)).toEqual([]);
    });
  }
});

test.describe('dialogs, drawers, and menus', () => {
  test('asset deployment dialog at each step', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/assets');
    await ready(page, '/assets');
    await page.getByRole('button', { name: 'Deploy New Asset' }).click();
    const dialog = page.getByRole('dialog', { name: 'Deploy deception asset' });
    await expect(dialog).toBeVisible();
    expect(await scan(page)).toEqual([]);
    await page.getByRole('button', { name: 'Continue' }).click();
    expect(await scan(page)).toEqual([]);
    await page.getByRole('spinbutton', { name: 'Listener port' }).fill('10003');
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByText('Preflight passed')).toBeVisible();
    expect(await scan(page)).toEqual([]);
  });

  test('asset detail drawer and removal confirmation', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/assets');
    await ready(page, '/assets');
    await page.getByRole('button', { name: /Inspect/ }).first().click();
    await expect(page.getByRole('dialog', { name: 'Asset details' })).toBeVisible();
    expect(await scan(page)).toEqual([]);
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: /Remove/ }).first().click();
    await expect(page.getByRole('dialog', { name: /Confirm/ })).toBeVisible();
    expect(await scan(page)).toEqual([]);
  });

  test('alert investigation drawer on each tab', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/alerts');
    await ready(page, '/alerts');
    await page.getByRole('button', { name: /Investigate Credential probe/ }).click();
    const dialog = page.getByRole('dialog', { name: 'Investigation detail' });
    await expect(dialog).toBeVisible();
    for (const tab of ['summary', 'timeline', 'raw']) {
      await dialog.getByRole('button', { name: tab, exact: true }).click();
      expect(await scan(page), tab).toEqual([]);
    }
  });

  test('command palette and session menu', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/');
    await ready(page, '/');
    await page.keyboard.press('Control+k');
    await expect(page.getByRole('textbox', { name: 'Search routes' })).toBeFocused();
    expect(await scan(page)).toEqual([]);
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: /Administrator .*session menu/ }).click();
    await expect(page.getByRole('menuitem', { name: 'Log out' })).toBeVisible();
    expect(await scan(page)).toEqual([]);
  });

  test('account dialogs and form errors', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/settings?section=accounts');
    await ready(page, '/settings?section=accounts');
    await page.getByRole('button', { name: 'Create account' }).click();
    await expect(page.getByText('Enter a username.')).toBeVisible();
    expect(await scan(page)).toEqual([]);
    await page.getByRole('button', { name: 'Deactivate analyst' }).click();
    await expect(page.getByRole('dialog', { name: 'Deactivate analyst?' })).toBeVisible();
    expect(await scan(page)).toEqual([]);
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: 'Set password for analyst' }).click();
    const dialog = page.getByRole('dialog', { name: 'Set a new password for analyst' });
    await dialog.getByRole('button', { name: 'Set password' }).click();
    await expect(dialog.getByText('Use at least 12 characters.')).toBeVisible();
    expect(await scan(page)).toEqual([]);
  });

  test('sign-in error message', async ({ page }) => {
    await page.route('http://quality-api.test/auth/session', (route) => route.fulfill({ status: 401, contentType: 'application/json', body: '{}' }));
    await page.route('http://quality-api.test/auth/login', (route) => route.fulfill({ status: 401, contentType: 'application/json', body: '{}' }));
    await page.goto('/login');
    await page.getByLabel('Username').fill('admin');
    await page.getByLabel('Password', { exact: true }).fill('wrong-password');
    await page.getByRole('button', { name: 'Sign in securely' }).click();
    await expect(page.getByText('The username or password is incorrect.')).toBeVisible();
    expect(await scan(page)).toEqual([]);
  });
});

test.describe('structure', () => {
  for (const path of Object.keys(ROUTES)) {
    test(`${path} has landmarks, one top-level heading, and no skipped heading levels`, async ({ page }) => {
      await installQualityFixture(page);
      await page.goto(path);
      await ready(page, path);

      await expect(page.getByRole('banner')).toHaveCount(1);
      await expect(page.getByRole('main')).toHaveCount(1);
      await expect(page.getByRole('navigation', { name: 'Primary' })).toHaveCount(1);
      await expect(page.getByRole('link', { name: 'Skip to main content' })).toHaveCount(1);
      await expect(page.locator('html')).toHaveAttribute('lang', 'en');
      await expect(page).toHaveTitle(/\S+ \| Open Deception Platform/);
      const levels = await page.locator('h1, h2, h3, h4, h5, h6').evaluateAll((headings) => headings
        .filter((heading) => heading.getClientRects().length > 0)
        .map((heading) => Number(heading.tagName[1])));
      expect(levels.filter((level) => level === 1)).toHaveLength(1);
      expect(levels[0]).toBe(1);
      levels.forEach((level, index) => {
        if (index > 0) expect(level - levels[index - 1], `heading ${index} of ${levels.join(',')}`).toBeLessThanOrEqual(1);
      });
    });
  }

  test('the activity chart has a text summary and an equivalent data table', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/');
    await ready(page, '/');
    const chart = page.getByRole('figure', { name: 'Activity trend' });
    await expect(chart).toBeVisible();
    const summary = await chart.locator('#activity-chart-summary').textContent();
    expect(summary).toMatch(/^3 events across 3 unique sources/);
    await chart.getByText('View activity data table').click();
    const table = chart.getByRole('table');
    await expect(table.locator('caption')).toContainText('3 events across 3 unique sources');
    const header = await table.locator('thead th').allTextContents();
    expect(header.length).toBeGreaterThan(2);
    const cells = await table.locator('tbody td').allTextContents();
    const total = cells.map((cell) => Number(cell)).filter((value) => Number.isFinite(value)).reduce((sum, value) => sum + value, 0);
    // Every plotted event is present in the table, so nothing is chart-only.
    expect(total).toBeGreaterThanOrEqual(3);
  });

  test('status is never conveyed by color alone', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/settings?section=health');
    await ready(page, '/settings?section=health');
    const states = await page.locator('.health-state').evaluateAll((elements) => elements.map((element) => ({
      text: element.textContent.trim(),
      icon: Boolean(element.querySelector('svg')),
    })));
    expect(states.length).toBeGreaterThan(4);
    for (const state of states) {
      expect(state.text).not.toBe('');
      expect(state.icon).toBe(true);
    }
    await page.goto('/assets');
    await ready(page, '/assets');
    const labels = await page.locator('.asset-status-label').allTextContents();
    expect(labels).toHaveLength(7);
    labels.forEach((label) => expect(label.trim()).not.toBe(''));
  });
});

test.describe('reflow, zoom, and text spacing @responsive', () => {
  const overflow = (page) => page.evaluate(() => ({
    document: document.documentElement.scrollWidth,
    viewport: window.innerWidth,
  }));

  for (const path of Object.keys(ROUTES)) {
    test(`${path} needs no horizontal scrolling`, async ({ page }) => {
      await installQualityFixture(page);
      await page.goto(path);
      await ready(page, path);
      const size = await overflow(page);
      expect(size.document).toBeLessThanOrEqual(size.viewport);
    });

    test(`${path} keeps its content with WCAG text spacing applied`, async ({ page }) => {
      await installQualityFixture(page);
      await page.goto(path);
      await ready(page, path);
      // The spacing a user may impose under success criterion 1.4.12.
      await page.addStyleTag({
        content: '* { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important; } p { margin-bottom: 2em !important; }',
      });
      const size = await overflow(page);
      expect(size.document).toBeLessThanOrEqual(size.viewport);
      await expect(page.getByRole('heading', { name: ROUTES[path], exact: true })).toBeVisible();
    });
  }
});

test.describe('200 percent zoom', () => {
  // A 1280 pixel wide window at 200 percent zoom lays out like one of 640.
  test.use({ viewport: { width: 640, height: 500 } });

  for (const path of Object.keys(ROUTES)) {
    test(`${path} stays usable`, async ({ page }) => {
      await installQualityFixture(page);
      await page.goto(path);
      await ready(page, path);
      const size = await page.evaluate(() => ({ document: document.documentElement.scrollWidth, viewport: window.innerWidth }));
      expect(size.document).toBeLessThanOrEqual(size.viewport);
      // Navigation stays reachable: either the persistent rail or the menu button.
      const menu = page.getByRole('button', { name: 'Open navigation menu' });
      if (await menu.isVisible()) {
        await menu.click();
        await expect(page.getByRole('dialog', { name: 'Navigation' }).getByRole('link', { name: 'Alerts' })).toBeVisible();
      } else {
        await expect(page.getByRole('link', { name: 'Alerts', exact: true })).toBeVisible();
      }
    });
  }
});

test.describe('keyboard operation', () => {
  test('skip link moves focus to the main content', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/alerts');
    await ready(page, '/alerts');
    await page.evaluate(() => document.activeElement?.blur());
    await page.keyboard.press('Tab');
    const skip = page.getByRole('link', { name: 'Skip to main content' });
    await expect(skip).toBeFocused();
    await expect(skip).toBeVisible();
    await page.keyboard.press('Enter');
    await expect(page.locator('#main-content')).toBeFocused();
  });

  for (const path of ['/', '/assets', '/alerts', '/settings', '/settings?section=accounts']) {
    test(`${path}: every focused control is visible and has a focus indicator`, async ({ page }) => {
    await installQualityFixture(page);
    await page.goto(path);
    await ready(page, path);
    await page.evaluate(() => document.activeElement?.blur());
    const seen = new Set();
    for (let step = 0; step < 60; step += 1) {
      await page.keyboard.press('Tab');
      const focused = await page.evaluate(async () => {
        const element = document.activeElement;
        if (!element || element === document.body) return null;
        // Reduced motion shortens transitions to 0.01ms instead of removing them, so a
        // focus style such as the skip link sliding in is still in flight right after
        // the key press. Measure once the element's transitions have finished.
        await new Promise((resolve) => requestAnimationFrame(resolve));
        await Promise.allSettled(element.getAnimations().map((animation) => animation.finished));
        const box = element.getBoundingClientRect();
        const style = getComputedStyle(element);
        const x = Math.min(Math.max(box.left + box.width / 2, 0), window.innerWidth - 1);
        const y = Math.min(Math.max(box.top + box.height / 2, 0), window.innerHeight - 1);
        const top = document.elementFromPoint(x, y);
        return {
          name: `${element.tagName} ${element.getAttribute('aria-label') || element.textContent.trim().slice(0, 40)}`,
          inViewport: box.bottom > 0 && box.top < window.innerHeight && box.width > 0 && box.height > 0,
          // Not covered by another layer such as a fixed header.
          unobscured: Boolean(top) && (element.contains(top) || top.contains(element) || Boolean(top.closest('label')?.contains(element))),
          indicator: style.outlineStyle !== 'none' && Number.parseFloat(style.outlineWidth) > 0 || style.boxShadow !== 'none',
        };
      });
      if (!focused) continue;
      if (seen.has(focused.name) && seen.size > 10) break;
      seen.add(focused.name);
      expect(focused.inViewport, `${focused.name} is scrolled into view`).toBe(true);
      expect(focused.unobscured, `${focused.name} is not covered`).toBe(true);
      expect(focused.indicator, `${focused.name} shows focus`).toBe(true);
    }
    expect(seen.size).toBeGreaterThan(10);
    });
  }

  test('sign-in fields can be filled by a password manager and pasted into', async ({ page }) => {
    await page.route('http://quality-api.test/auth/session', (route) => route.fulfill({ status: 401, contentType: 'application/json', body: '{}' }));
    await page.goto('/login');
    await expect(page.getByLabel('Username')).toHaveAttribute('autocomplete', 'username');
    const password = page.getByLabel('Password', { exact: true });
    await expect(password).toHaveAttribute('autocomplete', 'current-password');
    await password.focus();
    await page.evaluate(() => {
      const data = new DataTransfer();
      data.setData('text/plain', 'pasted-secret-value');
      document.activeElement.dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
    });
    // Paste is not blocked: the default action was not prevented by the page.
    const prevented = await page.evaluate(() => {
      const event = new ClipboardEvent('paste', { bubbles: true, cancelable: true });
      return !document.activeElement.dispatchEvent(event);
    });
    expect(prevented).toBe(false);
  });

  test('an asset can be deployed without a pointer and focus returns to the trigger', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/assets');
    await ready(page, '/assets');
    const trigger = page.getByRole('button', { name: 'Deploy New Asset' });
    await trigger.focus();
    await page.keyboard.press('Enter');
    const dialog = page.getByRole('dialog', { name: 'Deploy deception asset' });
    await expect(dialog).toBeVisible();

    // Focus stays inside the dialog while it is open.
    for (let step = 0; step < 25; step += 1) {
      await page.keyboard.press('Tab');
      expect(await dialog.evaluate((element) => element.contains(document.activeElement))).toBe(true);
    }
    // Choose a protocol with the arrow keys and continue with Enter.
    await dialog.getByRole('radio', { checked: true }).focus();
    await page.keyboard.press('ArrowRight');
    const continueButton = dialog.getByRole('button', { name: 'Continue' });
    await continueButton.focus();
    await page.keyboard.press('Enter');
    await expect(dialog.getByRole('spinbutton', { name: 'Listener port' })).toBeVisible();

    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();
  });

  test('settings sections are reachable with the arrow keys', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/settings');
    await ready(page, '/settings');
    await page.getByRole('tab', { name: 'Preferences' }).focus();
    await page.keyboard.press('ArrowRight');
    await expect(page.getByRole('tab', { name: 'Platform health' })).toBeFocused();
    await expect(page.getByRole('tab', { name: 'Platform health' })).toHaveAttribute('aria-selected', 'true');
    await page.keyboard.press('End');
    await expect(page.getByRole('tab', { name: 'Accounts' })).toHaveAttribute('aria-selected', 'true');
    await page.keyboard.press('Home');
    await expect(page.getByRole('tab', { name: 'Preferences' })).toHaveAttribute('aria-selected', 'true');
    // The panel follows the tab and is announced as belonging to it.
    await expect(page.getByRole('tabpanel', { name: 'Preferences' })).toBeVisible();
  });

  test('an alert can be investigated and closed from the keyboard', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/alerts');
    await ready(page, '/alerts');
    const trigger = page.getByRole('button', { name: /Investigate Credential probe/ });
    await trigger.focus();
    await page.keyboard.press('Enter');
    const dialog = page.getByRole('dialog', { name: 'Investigation detail' });
    await expect(dialog).toBeVisible();
    expect(await dialog.evaluate((element) => element.contains(document.activeElement))).toBe(true);
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();
  });

  test('changes are announced through live regions', async ({ page }) => {
    await installQualityFixture(page);
    await page.goto('/settings');
    await ready(page, '/settings');
    const saved = page.getByTestId('preferences-saved');
    await expect(saved).toHaveAttribute('role', 'status');
    await page.getByRole('combobox', { name: 'Refresh interval' }).selectOption('10');
    await expect(saved).toHaveText('Refresh interval saved.');

    await page.goto('/alerts');
    await ready(page, '/alerts');
    await expect(page.getByTestId('stream-detail')).toHaveAttribute('role', 'status');
    await expect(page.getByTestId('stream-detail')).not.toHaveText('');
  });
});
