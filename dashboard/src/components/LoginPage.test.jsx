import React from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';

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

describe('LoginPage', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn());
  });

  it('submits credentials with the keyboard and establishes the local route session', async () => {
    const user = userEvent.setup();
    const onLogin = renderLogin();
    fetch.mockResolvedValue({
      ok: true,
      json: async () => ({ role: 'admin' }),
    });

    await user.type(screen.getByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'admin123{Enter}');

    expect(fetch).toHaveBeenCalledWith('http://localhost:5000/auth/login', expect.objectContaining({
      method: 'POST',
      credentials: 'include',
      body: JSON.stringify({ username: 'admin', password: 'admin123' }),
    }));
    expect(onLogin).toHaveBeenCalledWith('admin');
    expect(localStorage.getItem('auth_logged_in')).toBe('1');
  });

  it('shows an operator-facing message when the API cannot be reached', async () => {
    const user = userEvent.setup();
    renderLogin();
    fetch.mockRejectedValue(new TypeError('Failed to fetch'));

    await user.type(screen.getByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'wrong');
    await user.click(screen.getByRole('button', { name: 'Sign In' }));

    expect(await screen.findByText('Unable to connect to the server. Please check your connection.')).toBeVisible();
    expect(localStorage.getItem('auth_logged_in')).toBeNull();
  });
});
