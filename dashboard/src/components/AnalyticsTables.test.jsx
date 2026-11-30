import React from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import CredentialTable from './CredentialTable';
import SourceIPTable from './SourceIPTable';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({ apiFetch: apiFetchMock }));

describe('analytics tables', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
    apiFetchMock.mockImplementation((path) => {
      if (path.startsWith('/analytics/sources')) {
        return Promise.resolve({
          data: {
            sources: [
              { ip: '203.0.113.7', event_count: 5, protocols: ['ssh'], last_seen: '2026-07-15T12:00:00Z' },
              { ip: '198.51.100.4', event_count: 2, protocols: ['http'], last_seen: '2026-07-15T11:00:00Z' },
            ],
          },
        });
      }
      return Promise.resolve({
        data: {
          credentials: [
            { username: 'admin', password: 'password', attempt_count: 3, protocols: ['ssh'] },
            { username: 'root', password: 'toor', attempt_count: 2, protocols: ['telnet'] },
          ],
        },
      });
    });
  });

  it('encodes time bounds that carry a numeric UTC offset', async () => {
    render(<SourceIPTable timeFrom="2026-07-15T00:00:00.123456+00:00" />);
    render(<CredentialTable timeFrom="2026-07-15T00:00:00.123456+00:00" />);

    expect(await screen.findByText('203.0.113.7')).toBeVisible();
    expect(await screen.findByText('toor')).toBeVisible();
    const requested = apiFetchMock.mock.calls.map(([path]) => path);
    expect(requested).toHaveLength(2);
    for (const path of requested) {
      expect(path).toContain('time_from=2026-07-15T00%3A00%3A00.123456%2B00%3A00');
      expect(new URL(path, 'http://api.test').searchParams.get('time_from')).toBe('2026-07-15T00:00:00.123456+00:00');
    }
  });

  it('filters source addresses without hiding the result context', async () => {
    const user = userEvent.setup();
    render(<SourceIPTable timeFrom="2026-07-15T00:00:00Z" />);

    expect(await screen.findByText('203.0.113.7')).toBeVisible();
    await user.type(screen.getByRole('textbox', { name: 'Filter by IP address' }), '198.51');
    expect(screen.getByText('198.51.100.4')).toBeVisible();
    expect(screen.queryByText('203.0.113.7')).not.toBeInTheDocument();
    expect(screen.getByText('1 result')).toBeVisible();
  });

  it('filters captured credentials by username or password', async () => {
    const user = userEvent.setup();
    render(<CredentialTable timeFrom="2026-07-15T00:00:00Z" />);

    expect(await screen.findByText('admin')).toBeVisible();
    await user.type(screen.getByRole('textbox', { name: 'Filter by username or password' }), 'toor');
    expect(screen.getByText('root')).toBeVisible();
    expect(screen.queryByText('admin')).not.toBeInTheDocument();
    expect(screen.getByText('1 result')).toBeVisible();
  });
});
