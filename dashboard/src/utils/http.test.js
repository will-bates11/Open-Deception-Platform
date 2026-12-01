import { afterEach, describe, expect, it, vi } from 'vitest';

import { loadSession } from './auth';
import { discardBody } from './http';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('discardBody', () => {
  it('reads the body so the connection is released', () => {
    const arrayBuffer = vi.fn().mockResolvedValue(new ArrayBuffer(0));
    discardBody({ arrayBuffer, bodyUsed: false });
    expect(arrayBuffer).toHaveBeenCalledTimes(1);
  });

  it('leaves a body that was already read alone', () => {
    const arrayBuffer = vi.fn();
    discardBody({ arrayBuffer, bodyUsed: true });
    expect(arrayBuffer).not.toHaveBeenCalled();
  });

  it('ignores missing responses and read failures', async () => {
    expect(() => discardBody(null)).not.toThrow();
    expect(() => discardBody({})).not.toThrow();
    const arrayBuffer = vi.fn().mockRejectedValue(new TypeError('network error'));
    discardBody({ arrayBuffer, bodyUsed: false });
    await Promise.resolve();
    expect(arrayBuffer).toHaveBeenCalledTimes(1);
  });

  it('is applied to an anonymous session check', async () => {
    const arrayBuffer = vi.fn().mockResolvedValue(new ArrayBuffer(0));
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ status: 401, ok: false, arrayBuffer, bodyUsed: false }));
    await expect(loadSession()).resolves.toBeNull();
    expect(arrayBuffer).toHaveBeenCalledTimes(1);
  });
});
