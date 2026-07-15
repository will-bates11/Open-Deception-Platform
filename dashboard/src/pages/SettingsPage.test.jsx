import React from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { ThemeProvider } from '../ThemeContext';
import SettingsPage from './SettingsPage';

describe('SettingsPage', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true }));
  });

  it('checks connectivity and persists operator preferences', async () => {
    const user = userEvent.setup();
    render(
      <ThemeProvider>
        <SettingsPage />
      </ThemeProvider>,
    );

    expect(await screen.findByText('Connected')).toBeVisible();
    await user.click(screen.getByRole('checkbox', { name: 'Dark mode' }));
    expect(localStorage.getItem('theme')).toBe('dark');

    await user.selectOptions(screen.getByRole('combobox', { name: 'Refresh interval' }), '60');
    expect(localStorage.getItem('refreshInterval')).toBe('60');

    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});
