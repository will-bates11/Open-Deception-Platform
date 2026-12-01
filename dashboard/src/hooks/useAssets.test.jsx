import { act, renderHook, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import useAssets, { parseAssets } from './useAssets';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({ apiFetch: apiFetchMock }));

describe('useAssets', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

  it('normalizes supported response shapes', () => {
    const assets = [{ id: 'asset-1' }];
    expect(parseAssets({ success: true, data: { assets } })).toEqual(assets);
    expect(parseAssets({ success: true, data: { assets_by_id: { 'asset-1': assets[0] } } })).toEqual(assets);
    expect(() => parseAssets({ success: false })).toThrow('incomplete');
  });

  it('retains the last good asset list when a manual refresh fails', async () => {
    const assets = [{ id: 'asset-1', type: 'http' }];
    apiFetchMock.mockResolvedValueOnce({ success: true, data: { assets } });
    const { result, unmount } = renderHook(() => useAssets(60_000));

    await waitFor(() => expect(result.current.assets).toEqual(assets));
    apiFetchMock.mockRejectedValueOnce(Object.assign(new Error('offline'), { kind: 'offline' }));
    await act(() => result.current.refetch());

    expect(result.current.assets).toEqual(assets);
    expect(result.current.error).toMatchObject({ kind: 'offline' });
    expect(result.current.refreshing).toBe(false);
    unmount();
  });
});
