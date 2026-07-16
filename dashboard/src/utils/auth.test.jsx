import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  clearObservedSession,
  consumeAuthMessage,
  consumeReturnPath,
  hasObservedSession,
  loadSession,
  sanitizeReturnPath,
  setAuthMessage,
  setReturnPath,
} from './auth';

describe('cookie-backed browser session state', () => {
  const sessionValues = new Map();

  beforeEach(() => {
    sessionValues.clear();
    vi.stubGlobal('fetch', vi.fn());
    vi.stubGlobal('sessionStorage', {
      getItem: (key) => sessionValues.get(key) ?? null,
      setItem: (key, value) => sessionValues.set(key, value),
      removeItem: (key) => sessionValues.delete(key),
    });
  });

  it('loads authoritative session metadata without persistent auth state', async () => {
    fetch.mockResolvedValue({
      status: 200,
      ok: true,
      json: async () => ({ username: 'admin', role: 'admin', expires_at: '2026-07-16T12:00:00Z' }),
    });

    await expect(loadSession()).resolves.toEqual({
      username: 'admin',
      role: 'admin',
      expiresAt: '2026-07-16T12:00:00Z',
    });
    expect(fetch).toHaveBeenCalledWith('http://localhost:5000/auth/session', { credentials: 'include' });
    expect(hasObservedSession()).toBe(true);
  });

  it('treats a missing cookie as anonymous and fails unknown roles closed', async () => {
    fetch.mockResolvedValueOnce({ status: 401, ok: false });
    await expect(loadSession()).resolves.toBeNull();

    fetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => ({ username: 'operator', role: 'operator', expires_at: '2026-07-16T12:00:00Z' }),
    });
    await expect(loadSession()).resolves.toMatchObject({ role: 'viewer' });
    clearObservedSession();
    expect(hasObservedSession()).toBe(false);
  });

  it('preserves only safe same-origin return paths for one use', () => {
    expect(sanitizeReturnPath('https://attacker.example')).toBe('/');
    expect(sanitizeReturnPath('//attacker.example/path')).toBe('/');
    expect(sanitizeReturnPath('/login')).toBe('/');
    setReturnPath('/assets?state=running#coverage');
    expect(consumeReturnPath()).toBe('/assets?state=running#coverage');
    expect(consumeReturnPath()).toBe('/');
  });

  it('consumes a login message once', () => {
    setAuthMessage('Please sign in again.');
    expect(consumeAuthMessage()).toBe('Please sign in again.');
    expect(consumeAuthMessage()).toBe('');
  });
});
