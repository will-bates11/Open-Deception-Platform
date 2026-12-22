import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import Dashboard from './Dashboard';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({
  apiFetch: apiFetchMock,
  isUnauthorizedError: () => false,
}));

const pending = () => new Promise(() => {});

describe('Dashboard data requests', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
    // jsdom has no media queries; the dashboard reads the reduced-motion preference.
    vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: () => {}, removeEventListener: () => {} }));
  });

  const activity = {
    success: true,
    data: {
      range: '24h',
      from: '2026-07-14T18:00:00Z',
      to: '2026-07-15T18:00:00Z',
      generated_at: '2026-07-15T18:00:00Z',
      interval_seconds: 3600,
      total_events: 3,
      previous_total_events: 2,
      previous_high_severity: 0,
      unique_sources: 2,
      complete_history: true,
      severity_counts: { high: 1, medium: 1, low: 1, unknown: 0 },
      protocol_counts: [{ name: 'ssh', count: 2 }],
      event_type_counts: [{ name: 'ssh_login_attempt', count: 2 }],
      buckets: [{ start: '2026-07-15T17:00:00Z', total: 3, protocols: { ssh: 2, http: 1 } }],
      recent_high: [],
    },
  };
  const analytics = (path) => {
    if (path.startsWith('/analytics/sources')) return Promise.resolve({ data: { sources: [] } });
    if (path.startsWith('/analytics/credentials')) return Promise.resolve({ data: { credentials: [] } });
    return null;
  };
  const requested = (prefix) => apiFetchMock.mock.calls.map(([path]) => path).filter((path) => path.startsWith(prefix));
  const settle = () => new Promise((resolve) => { setTimeout(resolve, 100); });

  it('waits for the activity window instead of requesting a provisional one', async () => {
    apiFetchMock.mockImplementation((path) => analytics(path) || pending());

    render(<MemoryRouter><Dashboard role="admin" /></MemoryRouter>);
    await waitFor(() => expect(requested('/dashboard/activity')).toHaveLength(1));
    await settle();

    expect(requested('/analytics/sources')).toHaveLength(0);
    expect(requested('/analytics/credentials')).toHaveLength(0);
  });

  it('requests each analytics table once with the bound of the activity window', async () => {
    apiFetchMock.mockImplementation((path) => {
      if (path.startsWith('/dashboard/activity')) return Promise.resolve(activity);
      return analytics(path) || pending();
    });

    render(<MemoryRouter><Dashboard role="admin" /></MemoryRouter>);
    await waitFor(() => expect(requested('/analytics/sources')).toHaveLength(1));
    await settle();

    expect(requested('/analytics/sources')).toHaveLength(1);
    expect(requested('/analytics/credentials')).toHaveLength(1);
    const bound = encodeURIComponent(activity.data.from);
    expect(requested('/analytics/sources')[0]).toContain(`time_from=${bound}`);
    expect(requested('/analytics/credentials')[0]).toContain(`time_from=${bound}`);
  });

  it('falls back to a locally derived window when activity cannot be loaded', async () => {
    apiFetchMock.mockImplementation((path) => {
      if (path.startsWith('/dashboard/activity')) return Promise.reject(Object.assign(new Error('offline'), { kind: 'offline' }));
      return analytics(path) || pending();
    });

    render(<MemoryRouter><Dashboard role="admin" /></MemoryRouter>);
    await waitFor(() => expect(requested('/analytics/sources')).toHaveLength(1));
    await settle();

    expect(requested('/analytics/sources')).toHaveLength(1);
    expect(requested('/analytics/sources')[0]).toMatch(/time_from=\d{4}-\d{2}-\d{2}T/);
  });

  it('links each high-priority event and the high-severity total to the matching alert view', async () => {
    const event = { id: 42, event_type: 'brute_force_detected', source_ip: '203.0.113.7', protocol: 'ssh', timestamp: '2026-07-15T17:30:00Z' };
    apiFetchMock.mockImplementation((path) => {
      if (path.startsWith('/dashboard/activity')) return Promise.resolve({ ...activity, data: { ...activity.data, recent_high: [event] } });
      return analytics(path) || pending();
    });

    render(<MemoryRouter><Dashboard role="admin" /></MemoryRouter>);

    expect(await screen.findByRole('link', { name: /Brute Force Detected/ })).toHaveAttribute('href', '/alerts?event=42');
    expect(screen.getByRole('link', { name: /High-severity activity/ })).toHaveAttribute('href', '/alerts?severity=high');
  });
});
