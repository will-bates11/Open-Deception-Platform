import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import AlertList from './AlertList';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({ apiFetch: apiFetchMock }));

const alerts = [
  {
    id: 'high-1',
    event_type: 'authentication_failed',
    severity: 'high',
    honeypot_type: 'ssh',
    source_ip: '203.0.113.10',
    timestamp: '2026-07-15T12:00:00Z',
  },
  {
    id: 'low-1',
    event_type: 'http_request',
    severity: 'low',
    honeypot_type: 'http',
    source_ip: '198.51.100.8',
    timestamp: '2026-07-15T12:00:00Z',
  },
];

describe('AlertList interactions', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
    apiFetchMock.mockResolvedValue({ data: { alerts } });
  });

  it('filters alerts and closes the details dialog with Escape', async () => {
    const user = userEvent.setup();
    render(<AlertList />);

    expect(await screen.findByText('2 alerts')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'High' }));
    expect(screen.getByRole('button', { name: /authentication failed/i })).toBeVisible();
    expect(screen.queryByRole('button', { name: /http request/i })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /authentication failed/i }));
    expect(screen.getByRole('dialog', { name: 'Alert Details' })).toBeVisible();
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('preserves alerts and displays a stale warning after refresh failure', async () => {
    const user = userEvent.setup();
    render(<AlertList />);
    expect(await screen.findByText('2 alerts')).toBeVisible();

    apiFetchMock.mockRejectedValueOnce(Object.assign(new Error('offline'), { kind: 'offline' }));
    await user.click(screen.getByRole('button', { name: 'Refresh Alerts' }));

    expect(await screen.findByText('Showing saved data')).toBeVisible();
    expect(screen.getByText('2 alerts')).toBeVisible();
  });
});
