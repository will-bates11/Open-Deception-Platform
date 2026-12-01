import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  apiFetch,
  ApiError,
  getApiErrorMessage,
  isUnauthorizedError,
} from './api';
import { SESSION_EXPIRED_MESSAGE } from './auth';

describe('cookie-authenticated API client', () => {
  const localValues = new Map();
  const sessionValues = new Map();
  const fetchMock = vi.fn();

  beforeEach(() => {
    localValues.clear();
    sessionValues.clear();
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('localStorage', {
      getItem: (key) => localValues.get(key) ?? null,
      setItem: (key, value) => localValues.set(key, value),
      removeItem: (key) => localValues.delete(key),
    });
    vi.stubGlobal('sessionStorage', {
      getItem: (key) => sessionValues.get(key) ?? null,
      setItem: (key, value) => sessionValues.set(key, value),
      removeItem: (key) => sessionValues.delete(key),
    });
    vi.stubGlobal('window', {
      location: {
        origin: 'http://localhost',
        pathname: '/assets',
        search: '',
        hash: '',
        href: '/assets',
      },
    });
  });

  it('sends cookies and preserves request options for protected calls', async () => {
    fetchMock.mockResolvedValue({
      status: 200,
      ok: true,
      json: async () => ({ success: true }),
    });

    await expect(apiFetch('/assets', {
      method: 'POST',
      headers: { 'X-Request-ID': 'request-1' },
      body: JSON.stringify({ type: 'http' }),
    })).resolves.toEqual({ success: true });

    expect(fetchMock).toHaveBeenCalledWith('http://localhost:5000/assets', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'X-Request-ID': 'request-1',
      },
      body: JSON.stringify({ type: 'http' }),
    });
  });

  it('clears the local session and redirects with an explanatory message on 401', async () => {
    sessionValues.set('auth_session_seen', '1');
    fetchMock.mockResolvedValue({ status: 401, ok: false });

    await expect(apiFetch('/assets')).rejects.toThrow(SESSION_EXPIRED_MESSAGE);

    expect(sessionValues.get('auth_message')).toBe(SESSION_EXPIRED_MESSAGE);
    expect(sessionValues.get('auth_return_path')).toBe('/assets');
    expect(window.location.href).toBe('/login');
  });

  it('surfaces an API error message for non-authentication failures', async () => {
    fetchMock.mockResolvedValue({
      status: 403,
      statusText: 'Forbidden',
      ok: false,
      json: async () => ({ detail: 'Insufficient permissions' }),
    });

    await expect(apiFetch('/analytics/credentials')).rejects.toMatchObject({
      kind: 'forbidden',
      status: 403,
      message: 'You do not have permission to view this data.',
      technicalMessage: 'Insufficient permissions',
    });
    expect(window.location.href).toBe('/assets');
  });

  it('extracts lifecycle messages from structured API errors', async () => {
    fetchMock.mockResolvedValue({
      status: 400,
      statusText: 'Bad Request',
      ok: false,
      json: async () => ({
        detail: { code: 'deployment_failed', message: 'TCP port 8080 is unavailable' },
      }),
    });

    await expect(apiFetch('/assets', { method: 'POST' })).rejects.toMatchObject({
      kind: 'request-error',
      status: 400,
      message: 'TCP port 8080 is unavailable',
      technicalMessage: 'TCP port 8080 is unavailable',
    });
  });

  it('prefers a structured technical message for operator feedback', () => {
    const error = Object.assign(new Error('The platform could not complete this request.'), {
      technicalMessage: 'Available memory is below the deployment threshold',
    });

    expect(getApiErrorMessage(error)).toBe('Available memory is below the deployment threshold');
  });

  it('identifies expected authentication failures for quiet redirect handling', () => {
    expect(isUnauthorizedError(new ApiError(SESSION_EXPIRED_MESSAGE, {
      kind: 'unauthorized',
      status: 401,
    }))).toBe(true);
    expect(isUnauthorizedError(new ApiError('Unavailable', {
      kind: 'server-error',
      status: 503,
    }))).toBe(false);
  });

  it('classifies an unreachable API without exposing the fetch implementation', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'));

    await expect(apiFetch('/assets')).rejects.toMatchObject({
      name: 'ApiError',
      kind: 'offline',
      message: 'The platform is offline or unreachable.',
      technicalMessage: 'Failed to fetch',
    });
  });

  it('classifies server failures with operator-facing context', async () => {
    fetchMock.mockResolvedValue({
      status: 503,
      statusText: 'Service Unavailable',
      ok: false,
      json: async () => ({ detail: 'database unavailable' }),
    });

    const request = apiFetch('/assets');
    await expect(request).rejects.toBeInstanceOf(ApiError);
    await expect(request).rejects.toMatchObject({
      kind: 'server-error',
      status: 503,
      message: 'The platform could not complete this request.',
      technicalMessage: 'database unavailable',
    });
  });
  it('shares one request between identical reads that are in flight', async () => {
    let finish;
    fetch.mockReturnValue(new Promise((resolve) => { finish = resolve; }));

    const first = apiFetch('/assets');
    const second = apiFetch('/assets');
    const other = apiFetch('/capacity');
    expect(fetch).toHaveBeenCalledTimes(2);
    finish({ ok: true, status: 200, json: async () => ({ success: true }) });

    await expect(first).resolves.toEqual({ success: true });
    await expect(second).resolves.toEqual({ success: true });
    await other;

    await apiFetch('/assets');
    expect(fetch).toHaveBeenCalledTimes(3);
  });

  it('never shares a request that changes state', async () => {
    fetch.mockResolvedValue({ ok: true, status: 200, json: async () => ({ success: true }) });

    await Promise.all([
      apiFetch('/assets', { method: 'POST', body: '{}' }),
      apiFetch('/assets', { method: 'POST', body: '{}' }),
    ]);

    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('does not keep a failed read for later callers', async () => {
    fetch.mockRejectedValueOnce(new TypeError('network down'));
    fetch.mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ success: true }) });

    await expect(apiFetch('/assets')).rejects.toMatchObject({ kind: 'offline' });
    await expect(apiFetch('/assets')).resolves.toEqual({ success: true });
  });

});
