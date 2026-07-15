import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  clearLoggedIn,
  consumeAuthMessage,
  getRole,
  isLoggedIn,
  setAuthMessage,
  setLoggedIn,
} from './auth';

describe('role-aware browser session state', () => {
  const values = new Map();
  const sessionValues = new Map();

  beforeEach(() => {
    values.clear();
    sessionValues.clear();
    vi.stubGlobal('localStorage', {
      getItem: (key) => values.get(key) ?? null,
      setItem: (key, value) => values.set(key, value),
      removeItem: (key) => values.delete(key),
    });
    vi.stubGlobal('sessionStorage', {
      getItem: (key) => sessionValues.get(key) ?? null,
      setItem: (key, value) => sessionValues.set(key, value),
      removeItem: (key) => sessionValues.delete(key),
    });
  });

  it('stores an admin role with the routing flag', () => {
    setAuthMessage('Old message');
    setLoggedIn('admin');
    expect(isLoggedIn()).toBe(true);
    expect(getRole()).toBe('admin');
    expect(consumeAuthMessage()).toBe('');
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

  it('consumes a login message once', () => {
    setAuthMessage('Please sign in again.');
    expect(consumeAuthMessage()).toBe('Please sign in again.');
    expect(consumeAuthMessage()).toBe('');
  });
});
