import React from 'react';
import { render, waitFor } from '@testing-library/react';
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

  it('requests analytics once while the activity summary is still loading', async () => {
    apiFetchMock.mockImplementation((path) => {
      if (path.startsWith('/analytics/sources')) return Promise.resolve({ data: { sources: [] } });
      if (path.startsWith('/analytics/credentials')) return Promise.resolve({ data: { credentials: [] } });
      return pending();
    });

    render(<MemoryRouter><Dashboard role="admin" /></MemoryRouter>);
    await waitFor(() => expect(apiFetchMock.mock.calls.some(([path]) => path.startsWith('/analytics/sources'))).toBe(true));
    // Give repeated renders the chance to issue duplicate requests.
    await new Promise((resolve) => setTimeout(resolve, 100));

    const count = (prefix) => apiFetchMock.mock.calls.filter(([path]) => path.startsWith(prefix)).length;
    expect(count('/analytics/sources')).toBe(1);
    expect(count('/analytics/credentials')).toBe(1);
  });
});
