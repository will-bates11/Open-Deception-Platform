import { beforeEach, describe, expect, it, vi } from 'vitest';

import { clearLoggedIn, getRole, isLoggedIn, setLoggedIn } from './auth';

describe('role-aware browser session state', () => {
  const values = new Map();

  beforeEach(() => {
    values.clear();
    vi.stubGlobal('localStorage', {
      getItem: (key) => values.get(key) ?? null,
      setItem: (key, value) => values.set(key, value),
      removeItem: (key) => values.delete(key),
    });
  });

  it('stores an admin role with the routing flag', () => {
    setLoggedIn('admin');
    expect(isLoggedIn()).toBe(true);
    expect(getRole()).toBe('admin');
  });

  it('fails unknown roles closed to viewer affordances', () => {
    setLoggedIn('operator');
    expect(getRole()).toBe('viewer');
  });

  it('clears both session values on logout', () => {
    setLoggedIn('admin');
    clearLoggedIn();
    expect(isLoggedIn()).toBe(false);
    expect(getRole()).toBe('viewer');
  });
});
