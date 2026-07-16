import { describe, expect, it } from 'vitest';

import { parseDashboardSummary } from './useDashboardSummary';

const validResult = {
  success: true,
  data: {
    total_assets: 0,
    running_assets: 0,
    unhealthy_assets: 0,
    stopped_assets: 0,
    unhealthy_asset_ids: [],
    total_connections: 12,
    recent_alerts: 4,
    recent_alert_window: {
      hours: 24,
      from: '2026-07-14T12:00:00+00:00',
      to: '2026-07-15T12:00:00+00:00',
    },
    generated_at: '2026-07-15T12:00:00+00:00',
  },
};

describe('parseDashboardSummary', () => {
  it('preserves authoritative zero values and refresh metadata', () => {
    expect(parseDashboardSummary(validResult)).toEqual(validResult.data);
  });

  it.each([
    [{ success: false }, 'unavailable'],
    [{ ...validResult, data: { ...validResult.data, recent_alerts: -1 } }, 'recent_alerts'],
    [{ ...validResult, data: { ...validResult.data, total_connections: '12' } }, 'total_connections'],
    [{ ...validResult, data: { ...validResult.data, generated_at: 'invalid' } }, 'metadata'],
  ])('rejects an invalid response', (result, message) => {
    expect(() => parseDashboardSummary(result)).toThrow(message);
  });
});
