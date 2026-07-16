import { renderHook, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import useAssetActivity, { parseAssetActivity } from './useAssetActivity';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({ apiFetch: apiFetchMock }));

describe('useAssetActivity', () => {
  beforeEach(() => apiFetchMock.mockReset());

  it('validates activity collections', () => {
    const alerts = [{ id: 'event-1', honeypot_id: 'asset-1' }];
    expect(parseAssetActivity({ success: true, data: { alerts } })).toEqual(alerts);
    expect(() => parseAssetActivity({ success: true, data: {} })).toThrow('unavailable');
  });

  it('loads recent asset activity', async () => {
    const alerts = [{ id: 'event-1', honeypot_id: 'asset-1' }];
    apiFetchMock.mockResolvedValue({ success: true, data: { alerts } });
    const { result, unmount } = renderHook(() => useAssetActivity(60_000));
    await waitFor(() => expect(result.current.events).toEqual(alerts));
    expect(apiFetchMock).toHaveBeenCalledWith('/alerts?limit=500');
    unmount();
  });
});
