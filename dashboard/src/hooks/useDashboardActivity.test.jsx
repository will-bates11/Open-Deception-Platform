import { describe, expect, it } from 'vitest';

import { parseDashboardActivity } from './useDashboardActivity';

const validResult = {
  success: true,
  data: {
    range: '24h',
    from: '2026-07-14T18:00:00Z',
    to: '2026-07-15T18:00:00Z',
    generated_at: '2026-07-15T18:00:00Z',
    interval_seconds: 3600,
    total_events: 3,
    previous_total_events: 2,
    previous_high_severity: 0,
    unique_sources: 2,
    complete_history: true,
    severity_counts: { high: 1, medium: 1, low: 1, unknown: 0 },
    protocol_counts: [{ name: 'ssh', count: 2 }],
    event_type_counts: [{ name: 'ssh_login_attempt', count: 2 }],
    buckets: [{ start: '2026-07-15T17:00:00Z', total: 3, protocols: { ssh: 2, http: 1 } }],
    recent_high: [],
  },
};

describe('parseDashboardActivity', () => {
  it('accepts authoritative aggregation metadata', () => {
    expect(parseDashboardActivity(validResult, '24h')).toEqual(validResult.data);
  });

  it.each([
    [{ success: false }, 'unavailable'],
    [{ ...validResult, data: { ...validResult.data, range: '7d' } }, 'unavailable'],
    [{ ...validResult, data: { ...validResult.data, total_events: -1 } }, 'metadata'],
    [{ ...validResult, data: { ...validResult.data, severity_counts: { high: '1' } } }, 'severity'],
    [{ ...validResult, data: { ...validResult.data, buckets: [{ start: 'invalid', total: 1, protocols: {} }] } }, 'buckets'],
  ])('rejects invalid activity payloads', (result, message) => {
    expect(() => parseDashboardActivity(result, '24h')).toThrow(message);
  });
});
