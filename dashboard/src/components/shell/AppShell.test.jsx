import React from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, useLocation } from 'react-router-dom';

import { ThemeProvider } from '../../ThemeContext';
import AppShell from './AppShell';

function LocationProbe() {
  const location = useLocation();
  return <span data-testid="location">{location.pathname}</span>;
}

function renderShell(path = '/alerts') {
  return render(
    <ThemeProvider>
      <MemoryRouter initialEntries={[path]}>
        <AppShell onLogout={vi.fn()} role="admin">
          <LocationProbe />
        </AppShell>
      </MemoryRouter>
    </ThemeProvider>,
  );
}

describe('AppShell', () => {
  beforeEach(() => {
    localStorage.clear();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({ status: 'healthy' }) }));
  });

  it('provides route context and a non-color active navigation marker', () => {
    renderShell();

    expect(screen.getByRole('heading', { level: 1, name: 'Recent Alerts' })).toBeVisible();
    expect(screen.getByRole('navigation', { name: 'Breadcrumb' })).toHaveTextContent('Alerts');
    const activeLink = screen.getByRole('link', { name: 'Alerts' });
    expect(activeLink).toHaveAttribute('aria-current', 'page');
    expect(activeLink.querySelector('.shell-nav__active-mark')).toBeInTheDocument();
  });

  it('persists the operator desktop navigation preference', async () => {
    const user = userEvent.setup();
    renderShell();

    await user.click(screen.getByRole('button', { name: 'Collapse navigation' }));
    expect(screen.getByRole('button', { name: 'Expand navigation' })).toBeVisible();
    expect(localStorage.getItem('shell_nav_collapsed')).toBe('true');
  });

  it('opens command access from the keyboard and navigates to a result', async () => {
    const user = userEvent.setup();
    renderShell('/');

    await user.keyboard('{Control>}k{/Control}');
    const dialog = screen.getByRole('dialog', { name: 'Search the platform' });
    expect(dialog).toBeVisible();
    const search = screen.getByRole('textbox', { name: 'Search routes' });
    expect(search).toHaveFocus();
    await user.type(search, 'asset');
    await user.click(screen.getByRole('option', { name: /Asset Management/ }));
    expect(screen.getByTestId('location')).toHaveTextContent('/assets');
  });

  it('starts each search with an empty query', async () => {
    const user = userEvent.setup();
    renderShell('/');

    await user.keyboard('{Control>}k{/Control}');
    await user.type(screen.getByRole('textbox', { name: 'Search routes' }), 'zzzz');
    expect(screen.queryByRole('option')).not.toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog', { name: 'Search the platform' })).not.toBeInTheDocument();

    await user.keyboard('{Control>}k{/Control}');
    expect(screen.getByRole('textbox', { name: 'Search routes' })).toHaveValue('');
    expect(screen.getAllByRole('option').length).toBeGreaterThan(1);
  });

  it('closes mobile navigation with Escape and restores trigger focus', async () => {
    const user = userEvent.setup();
    renderShell();
    const trigger = screen.getByRole('button', { name: 'Open navigation menu' });

    await user.click(trigger);
    expect(screen.getByRole('dialog', { name: 'Navigation' })).toBeVisible();
    expect(screen.getByRole('button', { name: 'Close navigation panel' })).toBeVisible();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog', { name: 'Navigation' })).not.toBeInTheDocument();
    expect(trigger).toHaveFocus();
  });
});
