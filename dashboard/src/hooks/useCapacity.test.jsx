import { act, renderHook, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import useCapacity, { parseCapacity } from './useCapacity';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({ apiFetch: apiFetchMock }));

const capacity = { available: true, usage: { global_assets: 2 }, limits: { global_assets: 100 }, reasons: [] };

describe('useCapacity', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

  it('validates capacity metadata', () => {
    expect(parseCapacity({ success: true, data: capacity })).toEqual(capacity);
    expect(() => parseCapacity({ success: true, data: {} })).toThrow('unavailable');
  });

  it('loads capacity only for enabled administrators', async () => {
    apiFetchMock.mockResolvedValue({ success: true, data: capacity });
    const { result, unmount } = renderHook(() => useCapacity(true, 60_000));
    await waitFor(() => expect(result.current.capacity).toEqual(capacity));
    await act(() => result.current.refetch());
    expect(apiFetchMock).toHaveBeenCalledWith('/capacity');
    unmount();
  });
});
