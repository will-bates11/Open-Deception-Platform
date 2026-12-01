import { renderHook, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import useAssetActivity, { parseAssetActivity, useAssetRecentEvents } from './useAssetActivity';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({ apiFetch: apiFetchMock }));

const payload = {
  success: true,
  data: {
    assets: [
      { honeypot_id: 'asset-1', event_count: 1200, last_seen: '2026-07-15T12:00:00+00:00' },
      { honeypot_id: 'asset-2', event_count: 3, last_seen: null },
    ],
    total: 1203,
  },
};

describe('useAssetActivity', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

  it('indexes aggregate counts by asset', () => {
    expect(parseAssetActivity(payload)).toEqual({
      counts: {
        'asset-1': { eventCount: 1200, lastSeen: '2026-07-15T12:00:00+00:00' },
        'asset-2': { eventCount: 3, lastSeen: null },
      },
      total: 1203,
    });
  });

  it('rejects malformed payloads and skips malformed entries', () => {
    expect(() => parseAssetActivity({ success: true, data: {} })).toThrow('unavailable');
    expect(() => parseAssetActivity({ success: false, data: { assets: [] } })).toThrow('unavailable');
    expect(parseAssetActivity({ success: true, data: { assets: [{ honeypot_id: 7 }, { honeypot_id: 'a', event_count: 2 }] } }))
      .toEqual({ counts: { a: { eventCount: 2, lastSeen: null } }, total: 2 });
  });

  it('requests counts for the past 24 hours, beyond any row cap', async () => {
    apiFetchMock.mockResolvedValue(payload);
    const { result, unmount } = renderHook(() => useAssetActivity(60_000));
    await waitFor(() => expect(result.current.activity.total).toBe(1203));

    const [path] = apiFetchMock.mock.calls[0];
    const url = new URL(path, 'http://api.test');
    expect(url.pathname).toBe('/analytics/assets');
    const age = Date.now() - new Date(url.searchParams.get('time_from')).getTime();
    expect(age).toBeGreaterThanOrEqual(24 * 60 * 60 * 1000);
    expect(age).toBeLessThan(24 * 60 * 60 * 1000 + 5000);
    expect(result.current.activity.counts['asset-1'].eventCount).toBe(1200);
    unmount();
  });

  it('reports a failed request without discarding earlier counts', async () => {
    apiFetchMock.mockResolvedValueOnce(payload).mockRejectedValueOnce(new Error('offline'));
    const { result, unmount } = renderHook(() => useAssetActivity(60_000));
    await waitFor(() => expect(result.current.activity.total).toBe(1203));
    await result.current.refetch();
    await waitFor(() => expect(result.current.error).toBeInstanceOf(Error));
    expect(result.current.activity.total).toBe(1203);
    unmount();
  });
});

describe('useAssetRecentEvents', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

  it('stays idle without an asset', () => {
    const { result } = renderHook(() => useAssetRecentEvents(null));
    expect(result.current).toEqual({ events: [], total: 0, error: null, loading: false });
    expect(apiFetchMock).not.toHaveBeenCalled();
  });

  it('loads the latest events of the selected asset', async () => {
    const alerts = [{ id: 9, honeypot_id: 'asset/1', event_type: 'http_request' }];
    apiFetchMock.mockResolvedValue({ success: true, data: { alerts, total: 40 } });
    const { result } = renderHook(() => useAssetRecentEvents('asset/1'));

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.events).toEqual(alerts);
    expect(result.current.total).toBe(40);
    expect(apiFetchMock).toHaveBeenCalledWith('/alerts?honeypot_id=asset%2F1&limit=8');
  });

  it('reports a failed request', async () => {
    apiFetchMock.mockImplementation(() => Promise.reject(new Error('offline')));
    const { result } = renderHook(() => useAssetRecentEvents('asset-1'));
    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.error?.message).toBe('offline');
    expect(result.current.events).toEqual([]);
  });
});
