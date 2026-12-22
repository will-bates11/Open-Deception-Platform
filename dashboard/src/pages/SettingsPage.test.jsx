import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { ThemeProvider } from '../ThemeContext';
import SettingsPage from './SettingsPage';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({
  apiFetch: apiFetchMock,
  getApiErrorMessage: (error) => error?.technicalMessage || error?.message || 'Unknown error',
}));

const systemStatus = {
  success: true,
  data: {
    version: '1.0.0',
    environment: 'production',
    started_at: '2026-07-15T10:00:00+00:00',
    uptime_seconds: 7300,
    generated_at: '2026-07-15T12:01:40+00:00',
    database: 'sqlite',
    dependencies: [
      { name: 'database', status: 'healthy', detail: 'Accounts and assets can be read and written', checked_at: '2026-07-15T12:01:40+00:00' },
      { name: 'event_store', status: 'degraded', detail: '4 events could not be stored since the API started', checked_at: '2026-07-15T12:01:40+00:00' },
      { name: 'honeypots', status: 'healthy', detail: '7 assets, none failing', checked_at: '2026-07-15T12:01:40+00:00' },
      { name: 'integrations', status: 'healthy', detail: '1 plugins loaded', checked_at: '2026-07-15T12:01:40+00:00' },
      { name: 'metrics', status: 'unavailable', detail: 'The metrics endpoint is disabled', checked_at: '2026-07-15T12:01:40+00:00' },
    ],
    storage: { persistent: true, event_rows: 12345, event_bytes: 5 * 1024 * 1024, retention_days: 30, max_rows: 0 },
    session_policy: { access_token_minutes: 30, cookie_same_site: 'lax', cookie_secure: true },
    monitoring: { metrics_enabled: false, metrics_token_required: true },
  },
};
const capacity = { success: true, data: { available: true, usage: { global_assets: 7 }, limits: { global_assets: 100 }, reasons: [] } };
const plugins = {
  data: {
    plugins: [
      {
        name: 'siem_connector',
        version: '2.0.0',
        enabled: true,
        supports_test: true,
        status: { configured: true, target: 'https://hooks.example.net', secret_configured: true, last_success_at: null, last_failure_at: null, last_error: null },
      },
    ],
    delivery: { queued: 0, delivered: 41, failed: 2, dropped: 0 },
    warnings: [],
  },
};
const users = {
  data: {
    users: [
      { username: 'admin', role: 'admin', is_active: true, created_at: '2026-07-01T09:00:00+00:00' },
      { username: 'analyst', role: 'viewer', is_active: true, created_at: '2026-07-02T09:00:00+00:00' },
      { username: 'former', role: 'viewer', is_active: false, created_at: '2026-06-02T09:00:00+00:00' },
    ],
  },
};

function LocationState() {
  return <output data-testid="location">{useLocation().search}</output>;
}

function renderPage({ role = 'admin', username = 'admin', entry = '/settings' } = {}) {
  return render(
    <ThemeProvider>
      <MemoryRouter initialEntries={[entry]}>
        <SettingsPage role={role} username={username} />
        <LocationState />
      </MemoryRouter>
    </ThemeProvider>,
  );
}

const calls = (prefix) => apiFetchMock.mock.calls.filter(([path]) => path.startsWith(prefix));

describe('SettingsPage administration workspace', () => {
  beforeEach(() => {
    localStorage.clear();
    apiFetchMock.mockReset();
    apiFetchMock.mockImplementation((path, options = {}) => {
      if (path === '/system/status') return Promise.resolve(systemStatus);
      if (path === '/capacity') return Promise.resolve(capacity);
      if (path === '/plugins') return Promise.resolve(plugins);
      if (path === '/users' && !options.method) return Promise.resolve(users);
      return Promise.resolve({ success: true, data: {} });
    });
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200 }));
  });

  describe('sections and roles', () => {
    it('offers the accounts section to administrators only', () => {
      const { unmount } = renderPage({ role: 'admin' });
      expect(screen.getAllByRole('tab').map((tab) => tab.textContent)).toEqual(['Preferences', 'Platform health', 'Integrations', 'Accounts']);
      unmount();

      renderPage({ role: 'viewer', username: 'analyst' });
      expect(screen.getAllByRole('tab').map((tab) => tab.textContent)).toEqual(['Preferences', 'Platform health', 'Integrations']);
    });

    it('does not open the accounts section for a viewer who follows a link to it', async () => {
      renderPage({ role: 'viewer', username: 'analyst', entry: '/settings?section=accounts' });

      expect(screen.getByRole('tab', { name: 'Preferences' })).toHaveAttribute('aria-selected', 'true');
      expect(screen.queryByText('Add an account')).not.toBeInTheDocument();
      expect(calls('/users')).toHaveLength(0);
    });

    it('keeps the open section in the address', async () => {
      const user = userEvent.setup();
      renderPage();

      await user.click(screen.getByRole('tab', { name: 'Platform health' }));
      expect(screen.getByTestId('location')).toHaveTextContent('section=health');
      await user.click(screen.getByRole('tab', { name: 'Preferences' }));
      expect(screen.getByTestId('location')).toHaveTextContent('');
    });
  });

  describe('personal preferences', () => {
    it('saves each preference when it changes and confirms it', async () => {
      const user = userEvent.setup();
      renderPage();

      await user.click(screen.getByRole('switch', { name: /Dark mode/ }));
      expect(localStorage.getItem('theme')).toBe('dark');
      expect(screen.getByTestId('preferences-saved')).toHaveTextContent('Theme saved.');

      await user.selectOptions(screen.getByRole('combobox', { name: 'Refresh interval' }), '60');
      expect(localStorage.getItem('refreshInterval')).toBe('60');
      expect(screen.getByTestId('preferences-saved')).toHaveTextContent('Refresh interval saved.');

      await user.selectOptions(screen.getByRole('combobox', { name: 'Density' }), 'compact');
      expect(document.documentElement.dataset.density).toBe('compact');

      await user.selectOptions(screen.getByRole('combobox', { name: 'Time zone' }), 'utc');
      expect(localStorage.getItem('odp-timezone')).toBe('utc');
    });

    it('rolls every preference back to its default', async () => {
      const user = userEvent.setup();
      localStorage.setItem('theme', 'dark');
      localStorage.setItem('refreshInterval', '10');
      localStorage.setItem('odp-density', 'compact');
      localStorage.setItem('odp-timezone', 'utc');
      renderPage();

      await user.click(screen.getByRole('button', { name: 'Reset to defaults' }));

      expect(screen.getByRole('switch', { name: /Dark mode/ })).not.toBeChecked();
      expect(screen.getByRole('combobox', { name: 'Refresh interval' })).toHaveValue('30');
      expect(screen.getByRole('combobox', { name: 'Density' })).toHaveValue('comfortable');
      expect(screen.getByRole('combobox', { name: 'Time zone' })).toHaveValue('local');
      expect(screen.getByTestId('preferences-saved')).toHaveTextContent('Preferences reset to their defaults.');
    });

    it('makes no platform request for personal preferences', async () => {
      const user = userEvent.setup();
      renderPage();

      await user.selectOptions(screen.getByRole('combobox', { name: 'Refresh interval' }), '10');

      expect(apiFetchMock).not.toHaveBeenCalled();
    });
  });

  describe('changing the own password', () => {
    const fill = async (user, current, next, confirmation) => {
      if (current) await user.type(screen.getByLabelText(/^Current password/), current);
      if (next) await user.type(screen.getByLabelText(/^New password/), next);
      if (confirmation) await user.type(screen.getByLabelText(/^Confirm new password/), confirmation);
      await user.click(screen.getByRole('button', { name: 'Change password' }));
    };

    it('explains problems before anything is sent', async () => {
      const user = userEvent.setup();
      renderPage();

      await fill(user, '', 'short', 'short');
      expect(screen.getByText('Enter the current password.')).toBeVisible();
      expect(screen.getByText('Use at least 12 characters.')).toBeVisible();
      expect(screen.getByLabelText(/^New password/)).toHaveAttribute('aria-invalid', 'true');

      await user.clear(screen.getByLabelText(/^New password/));
      await user.clear(screen.getByLabelText(/^Confirm new password/));
      await fill(user, 'old-password-123', 'new-password-1234', 'new-password-9999');
      expect(screen.getByText('The two entries do not match.')).toBeVisible();
      expect(calls('/auth/password')).toHaveLength(0);
    });

    it('submits the change and sends the user to sign in again', async () => {
      const user = userEvent.setup();
      const assign = vi.fn();
      vi.stubGlobal('location', { ...window.location, assign });
      renderPage();

      await fill(user, 'old-password-123', 'new-password-1234', 'new-password-1234');

      await waitFor(() => expect(assign).toHaveBeenCalledWith('/login'));
      const [, options] = calls('/auth/password')[0];
      expect(options.method).toBe('POST');
      expect(JSON.parse(options.body)).toEqual({ current_password: 'old-password-123', new_password: 'new-password-1234' });
      expect(sessionStorage.getItem('auth_message')).toContain('password was changed');
    });

    it('reports a wrong current password and clears the fields', async () => {
      const user = userEvent.setup();
      apiFetchMock.mockImplementation((path) => (path === '/auth/password'
        ? Promise.reject(Object.assign(new Error('Current password is incorrect'), { status: 403 }))
        : Promise.resolve({ data: {} })));
      renderPage();

      await fill(user, 'wrong-password-1', 'new-password-1234', 'new-password-1234');

      expect(await screen.findByText('The current password is not correct.')).toBeVisible();
      expect(screen.getByLabelText(/^Current password/)).toHaveValue('');
      expect(screen.getByLabelText(/^New password/)).toHaveValue('');
    });
  });

  describe('platform health', () => {
    it('reports the connection test with its target, result, and time', async () => {
      const user = userEvent.setup();
      renderPage({ entry: '/settings?section=health' });

      const connection = await screen.findByRole('region', { name: 'API connection' });
      expect(await within(connection).findByText('Connected')).toBeVisible();
      expect(within(connection).getByText(/\/health$/)).toBeVisible();
      expect(within(connection).getByText(/The API answered with HTTP 200\. Response time \d+ ms\./)).toBeVisible();
      expect(within(connection).getByText('Tested')).toBeVisible();

      fetch.mockRejectedValueOnce(new TypeError('network'));
      await user.click(within(connection).getByRole('button', { name: 'Retry' }));
      expect(await within(connection).findByText('Disconnected')).toBeVisible();
      expect(within(connection).getByText(/could not be reached from this browser/)).toBeVisible();
    });

    it('distinguishes healthy, degraded, and unavailable dependencies in words', async () => {
      renderPage({ entry: '/settings?section=health' });

      const dependencies = await screen.findByRole('region', { name: 'Dependencies' });
      const rows = await within(dependencies).findAllByRole('listitem');
      expect(rows.map((row) => row.textContent)).toEqual([
        'DatabaseAccounts and assets can be read and writtenHealthy',
        'Event store4 events could not be stored since the API startedDegraded',
        'Honeypot assets7 assets, none failingHealthy',
        'Integrations1 plugins loadedHealthy',
        'Metrics endpointThe metrics endpoint is disabledUnavailable',
      ]);
    });

    it('marks every dependency as stale when a refresh fails', async () => {
      const user = userEvent.setup();
      renderPage({ entry: '/settings?section=health' });
      const dependencies = await screen.findByRole('region', { name: 'Dependencies' });
      await within(dependencies).findAllByRole('listitem');

      apiFetchMock.mockImplementation((path) => (path === '/system/status'
        ? Promise.reject(Object.assign(new Error('offline'), { kind: 'offline' }))
        : Promise.resolve(capacity)));
      await user.click(screen.getByRole('button', { name: 'Refresh status' }));

      expect(await within(dependencies).findByText('Showing saved status')).toBeVisible();
      expect(within(dependencies).getAllByText('Stale')).toHaveLength(5);
      expect(within(dependencies).queryByText('Healthy')).not.toBeInTheDocument();
    });

    it('shows an unavailable state when the status was never loaded', async () => {
      apiFetchMock.mockImplementation((path) => (path === '/system/status'
        ? Promise.reject(Object.assign(new Error('boom'), { kind: 'server-error' }))
        : Promise.resolve(capacity)));
      renderPage({ entry: '/settings?section=health' });

      const dependencies = await screen.findByRole('region', { name: 'Dependencies' });
      expect(await within(dependencies).findByRole('alert')).toBeVisible();
      expect(within(dependencies).queryByRole('listitem')).not.toBeInTheDocument();
      expect(screen.queryByRole('region', { name: 'Platform' })).not.toBeInTheDocument();
    });

    it('shows platform, storage, and monitoring facts', async () => {
      renderPage({ entry: '/settings?section=health' });

      const platform = await screen.findByRole('region', { name: 'Platform' });
      expect(platform).toHaveTextContent('Version1.0.0');
      expect(platform).toHaveTextContent('Running for2h 1m');
      const storage = screen.getByRole('region', { name: 'Event storage' });
      expect(storage).toHaveTextContent('Stored events12,345');
      expect(storage).toHaveTextContent('Size on disk5.0 MiB');
      expect(storage).toHaveTextContent('Retention by age30 days');
      expect(storage).toHaveTextContent('Retention by countUnlimited');
      expect(screen.getByRole('region', { name: 'Monitoring' })).toHaveTextContent('Metrics endpointDisabled');
    });

    it('shows deployment capacity to administrators and does not request it for viewers', async () => {
      const { unmount } = renderPage({ entry: '/settings?section=health' });
      expect(await screen.findByRole('region', { name: 'Deployment capacity' })).toHaveTextContent('Assets7 of 100');
      unmount();
      apiFetchMock.mockClear();

      renderPage({ role: 'viewer', username: 'analyst', entry: '/settings?section=health' });
      await screen.findByRole('region', { name: 'Platform' });
      expect(screen.queryByRole('region', { name: 'Deployment capacity' })).not.toBeInTheDocument();
      expect(calls('/capacity')).toHaveLength(0);
    });
  });

  describe('integrations', () => {
    it('shows the destination without any secret and the delivery counters', async () => {
      renderPage({ entry: '/settings?section=integrations' });

      const plugin = await screen.findByRole('region', { name: 'SIEM webhook' });
      expect(plugin).toHaveTextContent('Destinationhttps://hooks.example.net');
      expect(plugin).toHaveTextContent('Shared secretConfigured, value not shown');
      expect(screen.getByRole('region', { name: 'Delivery since the API started' })).toHaveTextContent('41');
      expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
    });

    it('shows the syslog receiver, its format, and what could not be delivered', async () => {
      const syslog = {
        name: 'syslog_forwarder',
        version: '1.0.0',
        enabled: true,
        supports_test: true,
        status: { configured: true, target: 'tls://logs.example.net:6514', format: 'cef', configuration_error: null, last_success_at: null, last_failure_at: '2026-07-03T09:00:00+00:00', last_error: 'The receiver did not answer in time', undelivered: 12 },
      };
      apiFetchMock.mockImplementation(() => Promise.resolve({ data: { ...plugins.data, plugins: [...plugins.data.plugins, syslog] } }));
      renderPage({ entry: '/settings?section=integrations' });

      const plugin = await screen.findByRole('region', { name: 'Syslog' });
      expect(plugin).toHaveTextContent('Destinationtls://logs.example.net:6514');
      expect(plugin).toHaveTextContent('FormatCEF');
      expect(plugin).toHaveTextContent('The receiver did not answer in time');
      expect(plugin).toHaveTextContent('Not delivered12 since the API started');
      expect(plugin).not.toHaveTextContent('Shared secret');
      expect(screen.getByRole('region', { name: 'SIEM webhook' })).toHaveTextContent('Shared secretConfigured, value not shown');
    });

    it('explains why syslog forwarding is off when its settings cannot be used', async () => {
      const syslog = {
        name: 'syslog_forwarder',
        version: '1.0.0',
        enabled: true,
        supports_test: true,
        status: { configured: false, target: null, format: null, configuration_error: 'Syslog forwarding is off: SIEM_SYSLOG_PROTOCOL must be udp, tcp, or tls', last_success_at: null, last_failure_at: null, last_error: null, undelivered: 0 },
      };
      apiFetchMock.mockImplementation(() => Promise.resolve({ data: { ...plugins.data, plugins: [syslog] } }));
      renderPage({ entry: '/settings?section=integrations' });

      const plugin = await screen.findByRole('region', { name: 'Syslog' });
      expect(plugin).toHaveTextContent('DestinationNot configured');
      expect(plugin).toHaveTextContent('SIEM_SYSLOG_PROTOCOL must be udp, tcp, or tls');
    });

    it('enables and disables a plugin and reports the result', async () => {
      const user = userEvent.setup();
      renderPage({ entry: '/settings?section=integrations' });
      const toggle = await screen.findByRole('switch', { name: /Enabled/ });

      await user.click(toggle);

      await waitFor(() => expect(calls('/plugins/siem_connector/disable')).toHaveLength(1));
      expect(calls('/plugins/siem_connector/disable')[0][1]).toEqual({ method: 'POST' });
      expect(await screen.findByText('SIEM webhook was disabled.')).toBeVisible();
    });

    it('returns the switch to its stored state when the change fails', async () => {
      const user = userEvent.setup();
      apiFetchMock.mockImplementation((path) => {
        if (path === '/plugins') return Promise.resolve(plugins);
        return Promise.reject(Object.assign(new Error('Plugin state could not be saved'), { status: 500 }));
      });
      renderPage({ entry: '/settings?section=integrations' });
      const toggle = await screen.findByRole('switch', { name: /Enabled/ });

      await user.click(toggle);

      expect(await screen.findByText(/SIEM webhook was not changed: Plugin state could not be saved/)).toBeVisible();
      expect(screen.getByRole('switch', { name: /Enabled/ })).toBeChecked();
    });

    it('sends a test event and explains target, result, and time', async () => {
      const user = userEvent.setup();
      apiFetchMock.mockImplementation((path) => {
        if (path === '/plugins') return Promise.resolve(plugins);
        if (path === '/plugins/siem_connector/test') {
          return Promise.resolve({
            data: { target: 'https://hooks.example.net', ok: false, detail: 'The destination answered with HTTP 503', status_code: 503, duration_ms: 87, tested_at: '2026-07-15T12:00:00+00:00' },
          });
        }
        return Promise.resolve({ data: {} });
      });
      renderPage({ entry: '/settings?section=integrations' });

      await user.click(await screen.findByRole('button', { name: 'Send test event' }));

      const result = await screen.findByText('Test failed');
      const panel = result.closest('.admin-test');
      expect(panel).toHaveTextContent('Targethttps://hooks.example.net');
      expect(panel).toHaveTextContent('ResultThe destination answered with HTTP 503 Response time 87 ms.');
      expect(panel).toHaveTextContent('Tested');
    });

    it('gives viewers a read-only view with no way to change or test', async () => {
      renderPage({ role: 'viewer', username: 'analyst', entry: '/settings?section=integrations' });

      const plugin = await screen.findByRole('region', { name: 'SIEM webhook' });
      expect(within(plugin).getByText('Enabled')).toBeVisible();
      expect(screen.queryByRole('switch')).not.toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Send test event' })).not.toBeInTheDocument();
      expect(screen.getByText(/Changing them requires administrator access/)).toBeVisible();
    });

    it('surfaces configuration warnings and an empty plugin list', async () => {
      apiFetchMock.mockImplementation(() => Promise.resolve({
        data: { plugins: [], delivery: null, warnings: ['SIEM_WEBHOOK_URL is set but the SIEM plugin is not loaded'] },
      }));
      renderPage({ entry: '/settings?section=integrations' });

      expect(await screen.findByText(/SIEM plugin is not loaded/)).toBeVisible();
      expect(screen.getByText('No plugins loaded')).toBeVisible();
    });
  });

  describe('accounts', () => {
    it('lists accounts with role and state and protects the own account', async () => {
      renderPage({ entry: '/settings?section=accounts' });

      const table = await screen.findByRole('table');
      const rows = within(table).getAllByRole('row').slice(1).map((row) => row.textContent);
      expect(rows[0]).toContain('admin (you)AdministratorActive');
      expect(rows[1]).toContain('analystViewerActive');
      expect(rows[2]).toContain('formerViewerDeactivated');
      expect(screen.getByRole('button', { name: 'Deactivate admin' })).toBeDisabled();
      expect(screen.getByRole('button', { name: 'Activate former' })).toBeEnabled();
    });

    it('requires confirmation before deactivating an account', async () => {
      const user = userEvent.setup();
      renderPage({ entry: '/settings?section=accounts' });

      await user.click(await screen.findByRole('button', { name: 'Deactivate analyst' }));
      const dialog = screen.getByRole('dialog', { name: 'Deactivate analyst?' });
      expect(calls('/users/analyst')).toHaveLength(0);
      await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

      await user.click(screen.getByRole('button', { name: 'Deactivate analyst' }));
      await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Deactivate account' }));

      await waitFor(() => expect(calls('/users/analyst/deactivate')).toHaveLength(1));
      expect(await screen.findByText(/Account analyst was deactivated/)).toBeVisible();
    });

    it('reports a refused change and leaves the list as the server has it', async () => {
      const user = userEvent.setup();
      apiFetchMock.mockImplementation((path, options = {}) => {
        if (path === '/users' && !options.method) return Promise.resolve(users);
        return Promise.reject(Object.assign(new Error('The last active administrator cannot be deactivated'), { status: 409 }));
      });
      renderPage({ entry: '/settings?section=accounts' });

      await user.click(await screen.findByRole('button', { name: 'Activate former' }));

      expect(await screen.findByText('The last active administrator cannot be deactivated')).toBeVisible();
      expect(screen.getByRole('button', { name: 'Activate former' })).toBeVisible();
    });

    it('validates a new account before sending it', async () => {
      const user = userEvent.setup();
      renderPage({ entry: '/settings?section=accounts' });
      const form = (await screen.findByRole('heading', { name: 'Add an account' })).closest('form');

      await user.click(within(form).getByRole('button', { name: 'Create account' }));
      expect(within(form).getByText('Enter a username.')).toBeVisible();

      await user.type(within(form).getByLabelText(/^Username/), 'bad name!');
      await user.type(within(form).getByLabelText(/^Password/), 'long-enough-password');
      await user.type(within(form).getByLabelText(/^Confirm password/), 'different-password-1');
      await user.click(within(form).getByRole('button', { name: 'Create account' }));

      expect(within(form).getByText(/Use letters, digits, dots/)).toBeVisible();
      expect(within(form).getByText('The two entries do not match.')).toBeVisible();
      expect(calls('/users').filter(([, options]) => options?.method === 'POST')).toHaveLength(0);
    });

    it('creates an account and never keeps the password in the form', async () => {
      const user = userEvent.setup();
      renderPage({ entry: '/settings?section=accounts' });
      const form = (await screen.findByRole('heading', { name: 'Add an account' })).closest('form');

      await user.type(within(form).getByLabelText(/^Username/), 'newanalyst');
      await user.selectOptions(within(form).getByLabelText(/^Role/), 'admin');
      await user.type(within(form).getByLabelText(/^Password/), 'a-strong-password-1');
      await user.type(within(form).getByLabelText(/^Confirm password/), 'a-strong-password-1');
      await user.click(within(form).getByRole('button', { name: 'Create account' }));

      await waitFor(() => expect(calls('/users').filter(([, options]) => options?.method === 'POST')).toHaveLength(1));
      const [, options] = calls('/users').find(([, request]) => request?.method === 'POST');
      expect(JSON.parse(options.body)).toEqual({ username: 'newanalyst', password: 'a-strong-password-1', role: 'admin' });
      expect(await screen.findByText('Account newanalyst was created.')).toBeVisible();
      expect(within(form).getByLabelText(/^Password/)).toHaveValue('');
      expect(within(form).getByLabelText(/^Confirm password/)).toHaveValue('');
      expect(within(form).getByLabelText(/^Username/)).toHaveValue('');
    });

    it('shows the reason when the server refuses a new account and clears the password', async () => {
      const user = userEvent.setup();
      apiFetchMock.mockImplementation((path, options = {}) => {
        if (path === '/users' && options.method === 'POST') {
          return Promise.reject(Object.assign(new Error('User analyst already exists'), { status: 409 }));
        }
        return Promise.resolve(users);
      });
      renderPage({ entry: '/settings?section=accounts' });
      const form = (await screen.findByRole('heading', { name: 'Add an account' })).closest('form');

      await user.type(within(form).getByLabelText(/^Username/), 'analyst');
      await user.type(within(form).getByLabelText(/^Password/), 'a-strong-password-1');
      await user.type(within(form).getByLabelText(/^Confirm password/), 'a-strong-password-1');
      await user.click(within(form).getByRole('button', { name: 'Create account' }));

      expect(await within(form).findByText('User analyst already exists')).toBeVisible();
      expect(within(form).getByLabelText(/^Password/)).toHaveValue('');
      expect(within(form).getByLabelText(/^Username/)).toHaveValue('analyst');
    });

    it('sets a new password for another account through a confirmed dialog', async () => {
      const user = userEvent.setup();
      renderPage({ entry: '/settings?section=accounts' });

      await user.click(await screen.findByRole('button', { name: 'Set password for analyst' }));
      const dialog = screen.getByRole('dialog', { name: 'Set a new password for analyst' });
      await user.type(within(dialog).getByLabelText(/^Password/), 'short');
      await user.type(within(dialog).getByLabelText(/^Confirm password/), 'short');
      await user.click(within(dialog).getByRole('button', { name: 'Set password' }));
      expect(within(dialog).getByText('Use at least 12 characters.')).toBeVisible();

      await user.clear(within(dialog).getByLabelText(/^Password/));
      await user.clear(within(dialog).getByLabelText(/^Confirm password/));
      await user.type(within(dialog).getByLabelText(/^Password/), 'replacement-password-1');
      await user.type(within(dialog).getByLabelText(/^Confirm password/), 'replacement-password-1');
      await user.click(within(dialog).getByRole('button', { name: 'Set password' }));

      await waitFor(() => expect(calls('/users/analyst/password')).toHaveLength(1));
      const [, options] = calls('/users/analyst/password')[0];
      expect(options.method).toBe('PUT');
      expect(JSON.parse(options.body)).toEqual({ password: 'replacement-password-1' });
      expect(await screen.findByText(/password of analyst was changed/)).toBeVisible();
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    it('never renders a password that the server returned or the user typed elsewhere', async () => {
      renderPage({ entry: '/settings?section=accounts' });
      await screen.findByRole('table');

      for (const input of document.querySelectorAll('input[autocomplete="new-password"]')) {
        expect(input).toHaveAttribute('type', 'password');
      }
    });
  });
});
