import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import AlertList from './AlertList';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({ apiFetch: apiFetchMock }));

const alerts = [
  {
    id: 'high-1', event_type: 'authentication_failed', severity: 'high', honeypot_type: 'ssh', protocol: 'ssh',
    source_ip: '203.0.113.10', session_id: 'session-7', honeypot_id: 'ssh-admin', timestamp: '2026-07-15T12:00:00Z',
    data: { username: 'root', password: 'hunter2' },
  },
  {
    id: 'low-1', event_type: 'http_request', severity: 'low', honeypot_type: 'http', protocol: 'http',
    source_ip: '198.51.100.8', session_id: 'session-8', honeypot_id: 'http-edge', timestamp: '2026-07-15T12:01:00Z',
  },
];

function LocationState() {
  const location = useLocation();
  return <output data-testid="location-state">{location.search}</output>;
}

function renderList({ role = 'admin', entry = '/alerts' } = {}) {
  return render(<MemoryRouter initialEntries={[entry]}><AlertList role={role} /><LocationState /></MemoryRouter>);
}

describe('AlertList investigation workflows', () => {
  beforeEach(() => {
    localStorage.clear();
    apiFetchMock.mockReset();
    apiFetchMock.mockImplementation((path) => {
      if (path.startsWith('/alerts')) return Promise.resolve({ data: { alerts, total: alerts.length } });
      if (path === '/assets') return Promise.resolve({ data: { assets: [{ id: 'ssh-admin', type: 'ssh', status: 'running' }] } });
      throw new Error(`Unexpected request: ${path}`);
    });
  });

  it('restores URL filters and updates shareable search state', async () => {
    const user = userEvent.setup();
    renderList({ entry: '/alerts?severity=high' });

    expect(await screen.findByRole('button', { name: 'Open authentication failed details' })).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Open http request details' })).not.toBeInTheDocument();
    await user.type(screen.getByRole('textbox', { name: 'Search events' }), '203.0.113.10');
    expect(screen.getByTestId('location-state')).toHaveTextContent('severity=high');
    expect(screen.getByTestId('location-state')).toHaveTextContent('q=203.0.113.10');
  });

  it('applies filters on the server so they cover the whole range', async () => {
    renderList({ entry: '/alerts?severity=high&protocol=ssh&sort=severity&q=session-7' });
    await screen.findByRole('button', { name: 'Open authentication failed details' });

    const requested = apiFetchMock.mock.calls.map(([path]) => path).filter((path) => path.startsWith('/alerts'));
    const params = new URL(requested.at(-1), 'http://api.test').searchParams;
    expect(params.get('severity')).toBe('high');
    expect(params.get('protocol')).toBe('ssh');
    expect(params.get('sort')).toBe('severity');
    expect(params.get('q')).toBe('session-7');
    expect(params.get('limit')).toBe('500');
    expect(params.get('time_from')).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it('omits default filters from the request', async () => {
    renderList();
    await screen.findByRole('button', { name: 'Open authentication failed details' });

    const params = new URL(apiFetchMock.mock.calls.find(([path]) => path.startsWith('/alerts'))[0], 'http://api.test').searchParams;
    for (const name of ['severity', 'protocol', 'sort', 'q']) expect(params.has(name)).toBe(false);
  });

  it('shows totals for the whole match and discloses when rows are withheld', async () => {
    apiFetchMock.mockImplementation((path) => {
      if (path.startsWith('/alerts')) {
        return Promise.resolve({ data: { alerts, total: 19427, summary: { high_priority: 3434, unique_sources: 17213 } } });
      }
      return Promise.resolve({ data: { assets: [] } });
    });
    renderList();
    await screen.findByRole('button', { name: 'Open authentication failed details' });

    const summary = screen.getByRole('region', { name: 'Current investigation summary' });
    expect(summary).toHaveTextContent('19427Matching events');
    expect(summary).toHaveTextContent('3434High priority');
    expect(summary).toHaveTextContent('17213Unique sources');
    expect(screen.getByText(/Showing the newest 2 of 19427 matching events\./)).toBeVisible();
  });

  it('shows no truncation notice when every matching event is loaded', async () => {
    renderList();
    await screen.findByRole('button', { name: 'Open authentication failed details' });

    expect(screen.queryByText(/matching events\. Narrow/)).not.toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Current investigation summary' })).toHaveTextContent('2Matching events');
  });

  it('opens correlated detail, pivots to a session, and restores focus on Escape', async () => {
    const user = userEvent.setup();
    renderList();
    const investigate = await screen.findByRole('button', { name: /investigate authentication failed/i });
    await user.click(investigate);
    expect(screen.getByRole('dialog', { name: 'Investigation detail' })).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'timeline' }));
    expect(screen.getByText('Session timeline')).toBeVisible();
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(investigate).toHaveFocus();
  });

  it('keeps captured credential values behind the admin boundary', async () => {
    const user = userEvent.setup();
    renderList({ role: 'viewer' });
    await user.click(await screen.findByRole('button', { name: /investigate authentication failed/i }));
    expect(screen.getByText('Restricted to administrators')).toBeVisible();
    expect(screen.queryByText('hunter2')).not.toBeInTheDocument();
  });

  it('paginates dense queues and saves the current filter view', async () => {
    const user = userEvent.setup();
    const manyAlerts = Array.from({ length: 30 }, (_, index) => ({ ...alerts[index % 2], id: `event-${index}`, source_ip: `198.51.100.${index}` }));
    apiFetchMock.mockImplementation((path) => path.startsWith('/alerts')
      ? Promise.resolve({ data: { alerts: manyAlerts, total: manyAlerts.length } })
      : Promise.resolve({ data: { assets: [] } }));
    renderList({ entry: '/alerts?severity=high' });
    expect(await screen.findByText('Showing 1 to 15 of 15')).toBeVisible();
    await user.selectOptions(screen.getByRole('combobox', { name: 'Severity' }), 'all');
    expect(await screen.findByText('Showing 1 to 25 of 30')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Next' }));
    expect(screen.getByText('Showing 26 to 30 of 30')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Save view' }));
    expect(screen.getByRole('button', { name: 'View 1' })).toBeVisible();
    expect(JSON.parse(localStorage.getItem('odp-alert-saved-views'))).toHaveLength(1);
  });

  it('preserves loaded evidence and displays a stale warning after refresh failure', async () => {
    const user = userEvent.setup();
    let alertCalls = 0;
    apiFetchMock.mockImplementation((path) => {
      if (path.startsWith('/alerts')) {
        alertCalls += 1;
        return alertCalls === 1
          ? Promise.resolve({ data: { alerts, total: alerts.length } })
          : Promise.reject(Object.assign(new Error('offline'), { kind: 'offline' }));
      }
      return Promise.resolve({ data: { assets: [] } });
    });
    renderList();
    expect(await screen.findByRole('button', { name: 'Open authentication failed details' })).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('Showing saved data')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Open authentication failed details' })).toBeVisible();
  });
});
