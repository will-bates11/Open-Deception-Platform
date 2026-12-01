import React from 'react';
import { act, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';

import {
  alertRefreshMs,
  getRefreshSeconds,
  setRefreshSeconds,
  useRefreshSeconds,
} from './refreshPreference';

function Probe() {
  return <output data-testid="seconds">{useRefreshSeconds()}</output>;
}

describe('refresh preference', () => {
  beforeEach(() => localStorage.clear());

  it('defaults to 30 seconds and ignores unsupported stored values', () => {
    expect(getRefreshSeconds()).toBe(30);
    for (const value of ['5', 'abc', '', '0', '-10', '3600']) {
      localStorage.setItem('refreshInterval', value);
      expect(getRefreshSeconds()).toBe(30);
    }
  });

  it.each([10, 30, 60])('accepts the supported interval %i', (seconds) => {
    expect(setRefreshSeconds(String(seconds))).toBe(seconds);
    expect(getRefreshSeconds()).toBe(seconds);
  });

  it('falls back to the default when asked to store an unsupported value', () => {
    expect(setRefreshSeconds('7')).toBe(30);
    expect(localStorage.getItem('refreshInterval')).toBe('30');
  });

  it('updates mounted consumers when the preference changes in this tab', () => {
    render(<><Probe /><Probe /></>);
    expect(screen.getAllByTestId('seconds').map((node) => node.textContent)).toEqual(['30', '30']);

    act(() => { setRefreshSeconds(10); });

    expect(screen.getAllByTestId('seconds').map((node) => node.textContent)).toEqual(['10', '10']);
  });

  it('updates mounted consumers when another tab changes the preference', () => {
    render(<Probe />);

    act(() => {
      localStorage.setItem('refreshInterval', '60');
      window.dispatchEvent(new Event('storage'));
    });

    expect(screen.getByTestId('seconds')).toHaveTextContent('60');
  });

  it('refreshes the alert queue three times as often, with a floor', () => {
    expect(alertRefreshMs(30)).toBe(10000);
    expect(alertRefreshMs(60)).toBe(20000);
    expect(alertRefreshMs(10)).toBe(5000);
  });
});
