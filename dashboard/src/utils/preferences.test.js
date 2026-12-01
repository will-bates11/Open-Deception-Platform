import { renderHook, act } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';

import { formatBytes, formatDateTime, formatDuration } from './formatters';
import { MIN_PASSWORD_LENGTH, MISMATCH, passwordProblem } from './passwords';
import { applyDisplayPreferences, getPreference, resetPreferences, setPreference, usePreference } from './preferences';

describe('display preferences', () => {
  beforeEach(() => {
    localStorage.clear();
    delete document.documentElement.dataset.density;
  });

  it('falls back to defaults and ignores stored values that are not allowed', () => {
    expect(getPreference('density')).toBe('comfortable');
    expect(getPreference('timezone')).toBe('local');
    localStorage.setItem('odp-density', 'microscopic');
    expect(getPreference('density')).toBe('comfortable');
  });

  it('stores a valid value, applies it to the document, and notifies views', () => {
    const { result } = renderHook(() => usePreference('density'));

    act(() => { setPreference('density', 'compact'); });

    expect(localStorage.getItem('odp-density')).toBe('compact');
    expect(document.documentElement.dataset.density).toBe('compact');
    expect(result.current).toBe('compact');
  });

  it('rejects an invalid value and keeps the previous preference', () => {
    setPreference('timezone', 'utc');

    expect(() => setPreference('timezone', 'mars')).toThrow('not a valid timezone preference');
    expect(() => setPreference('unknown', 'x')).toThrow();
    expect(getPreference('timezone')).toBe('utc');
  });

  it('resets every preference to its default', () => {
    setPreference('density', 'compact');
    setPreference('timezone', 'utc');

    resetPreferences();

    expect(getPreference('density')).toBe('comfortable');
    expect(getPreference('timezone')).toBe('local');
    expect(document.documentElement.dataset.density).toBe('comfortable');
  });

  it('applies the stored density when the application starts', () => {
    localStorage.setItem('odp-density', 'compact');
    applyDisplayPreferences();
    expect(document.documentElement.dataset.density).toBe('compact');
  });
});

describe('timestamp formatting', () => {
  beforeEach(() => localStorage.clear());

  it('names the zone when UTC is selected so the value cannot be read as local time', () => {
    setPreference('timezone', 'utc');

    const formatted = formatDateTime('2026-07-15T17:58:00+02:00');

    expect(formatted).toContain('UTC');
    expect(formatted).toMatch(/3:58|15:58/);
  });

  it('uses the browser zone by default and handles missing and invalid values', () => {
    expect(formatDateTime('2026-07-15T12:00:00Z')).not.toContain('UTC');
    expect(formatDateTime(null)).toBe('Not recorded');
    expect(formatDateTime('', 'None')).toBe('None');
    expect(formatDateTime('not a date', 'Timestamp unavailable')).toBe('Timestamp unavailable');
    expect(formatDateTime(new Date('2026-07-15T12:00:00Z'))).toBeTruthy();
  });

  it('formats sizes and durations', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 KiB');
    expect(formatBytes(50 * 1024 * 1024)).toBe('50 MiB');
    expect(formatBytes(-1)).toBe('Unknown');
    expect(formatDuration(30)).toBe('Less than a minute');
    expect(formatDuration(3700)).toBe('1h 1m');
    expect(formatDuration(200000)).toBe('2d 7h');
    expect(formatDuration(Number.NaN)).toBe('Unknown');
  });
});

describe('password checks', () => {
  const good = 'x'.repeat(MIN_PASSWORD_LENGTH);

  it('explains each problem in turn', () => {
    expect(passwordProblem('short', 'short')).toContain(`${MIN_PASSWORD_LENGTH} characters`);
    expect(passwordProblem('administrator', 'administrator', { username: 'Administrator' })).toContain('username');
    expect(passwordProblem(good, good, { current: good })).toContain('differs');
    expect(passwordProblem(good, `${good}y`)).toBe(MISMATCH);
    expect(passwordProblem(good, good, { current: 'another-password', username: 'alice' })).toBe('');
  });
});
