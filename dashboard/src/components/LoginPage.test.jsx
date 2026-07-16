import React from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ThemeProvider } from '../ThemeContext';
import LoginPage from './LoginPage';

const renderLogin = (onLogin = vi.fn()) => {
  render(
    <ThemeProvider>
      <LoginPage onLogin={onLogin} />
    </ThemeProvider>,
  );
  return onLogin;
};

const successfulLogin = () => {
  fetch
    .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ role: 'admin' }) })
    .mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ username: 'admin', role: 'admin', expires_at: '2026-07-16T12:00:00Z' }),
    });
};

describe('LoginPage', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn());
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('submits with the keyboard and verifies the cookie session before routing', async () => {
    const user = userEvent.setup();
    const onLogin = renderLogin();
    successfulLogin();

    await user.type(screen.getByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'admin123{Enter}');

    expect(fetch).toHaveBeenNthCalledWith(1, 'http://localhost:5000/auth/login', expect.objectContaining({
      method: 'POST',
      credentials: 'include',
      body: JSON.stringify({ username: 'admin', password: 'admin123' }),
    }));
    expect(fetch).toHaveBeenNthCalledWith(2, 'http://localhost:5000/auth/session', { credentials: 'include' });
    expect(onLogin).toHaveBeenCalledWith(expect.objectContaining({ username: 'admin', role: 'admin' }));
    expect(localStorage.getItem('auth_logged_in')).toBeNull();
    expect(localStorage.getItem('auth_role')).toBeNull();
  });

  it('supports password visibility without changing the entered value', async () => {
    const user = userEvent.setup();
    renderLogin();
    const password = screen.getByLabelText('Password');
    await user.type(password, 'secret-value');
    await user.click(screen.getByRole('button', { name: 'Show password' }));
    expect(password).toHaveAttribute('type', 'text');
    expect(password).toHaveValue('secret-value');
    await user.click(screen.getByRole('button', { name: 'Hide password' }));
    expect(password).toHaveAttribute('type', 'password');
  });

  it('blocks credential submission over insecure production transport', () => {
    vi.stubEnv('VITE_ENVIRONMENT', 'production');
    renderLogin();

    expect(screen.getByText('Insecure production connection')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Sign in securely' })).toBeDisabled();
    expect(fetch).not.toHaveBeenCalled();
  });

  it.each([
    [401, 'The username or password is incorrect.'],
    [429, 'Too many sign-in attempts. Wait one minute, then try again.'],
    [503, 'The platform is unavailable. Try again shortly or contact an administrator.'],
  ])('shows an actionable message for HTTP %s', async (status, message) => {
    const user = userEvent.setup();
    renderLogin();
    fetch.mockResolvedValue({ ok: false, status });

    await user.type(screen.getByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'wrong');
    await user.click(screen.getByRole('button', { name: 'Sign in securely' }));

    expect(await screen.findByText(message)).toBeVisible();
    expect(screen.getByRole('alert')).toHaveFocus();
    expect(screen.getByLabelText('Password')).toHaveValue('');
  });

  it('distinguishes an offline platform from rejected credentials', async () => {
    const user = userEvent.setup();
    renderLogin();
    fetch.mockRejectedValue(new TypeError('Failed to fetch'));

    await user.type(screen.getByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'wrong');
    await user.click(screen.getByRole('button', { name: 'Sign in securely' }));

    expect(await screen.findByText('The platform is offline or unreachable. Check your connection and try again.')).toBeVisible();
  });
});
