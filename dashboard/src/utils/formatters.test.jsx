import { afterEach, describe, expect, it, vi } from 'vitest';

import { formatCount, formatIP, relativeTime } from './formatters';

describe('dashboard formatters', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('formats compact counts', () => {
    expect(formatCount(null)).toBe('0');
    expect(formatCount(999)).toBe('999');
    expect(formatCount(1500)).toBe('1.5K');
    expect(formatCount(2_500_000)).toBe('2.5M');
  });

  it('uses a safe label for a missing source address', () => {
    expect(formatIP()).toBe('Unknown');
    expect(formatIP('192.0.2.10')).toBe('192.0.2.10');
  });

  it('formats recent timestamps against the current time', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-07-15T20:00:00Z'));

    expect(relativeTime('2026-07-15T19:59:30Z')).toBe('Just now');
    expect(relativeTime('2026-07-15T19:45:00Z')).toBe('15m ago');
    expect(relativeTime('2026-07-15T17:00:00Z')).toBe('3h ago');
    expect(relativeTime('2026-07-13T20:00:00Z')).toBe('2d ago');
  });
});
