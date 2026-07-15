import { describe, expect, it } from 'vitest';

import {
  TIME_RANGE_CONFIG,
  buildEmptyTimeSeries,
  filterAlertsToRange,
  getRangeBounds,
  getTimeFromIso,
  processTimeSeriesData,
} from './timeSeries';

const REFERENCE_TIME = '2026-11-01T08:00:00.000Z';

const totalFor = (data, type) => data.reduce((sum, bucket) => sum + (bucket[type] || 0), 0);

describe('dashboard time ranges', () => {
  it.each([
    ['1h', 12, 5 * 60 * 1000],
    ['6h', 24, 15 * 60 * 1000],
    ['24h', 24, 60 * 60 * 1000],
    ['7d', 28, 6 * 60 * 60 * 1000],
    ['30d', 30, 24 * 60 * 60 * 1000],
  ])('builds the expected %s UTC domain', (rangeKey, bucketCount, intervalMs) => {
    const data = buildEmptyTimeSeries(rangeKey, REFERENCE_TIME, ['ssh'], 'en-US');

    expect(data).toHaveLength(bucketCount);
    expect(new Date(data[1].bucketStart).getTime() - new Date(data[0].bucketStart).getTime()).toBe(intervalMs);
    expect(data.every((bucket) => bucket.ssh === 0)).toBe(true);
  });

  it('includes exact boundaries and excludes events outside the selected range', () => {
    const { startMs, endMs } = getRangeBounds('1h', REFERENCE_TIME);
    const alerts = [
      { timestamp: new Date(startMs - 1).toISOString(), honeypot_type: 'dns' },
      { timestamp: new Date(startMs).toISOString(), honeypot_type: 'ssh' },
      { timestamp: new Date(endMs).toISOString(), honeypot_type: 'http' },
      { timestamp: new Date(endMs + 1).toISOString(), honeypot_type: 'ftp' },
    ];

    const aggregation = processTimeSeriesData(alerts, '1h', REFERENCE_TIME, 'en-US');

    expect(aggregation.alerts).toHaveLength(2);
    expect(aggregation.data[0].ssh).toBe(1);
    expect(aggregation.data.at(-1).http).toBe(1);
    expect(totalFor(aggregation.data, 'dns')).toBe(0);
    expect(totalFor(aggregation.data, 'ftp')).toBe(0);
  });

  it('aggregates out-of-order data and zero-fills sparse buckets', () => {
    const endMs = new Date(REFERENCE_TIME).getTime();
    const alerts = [
      { timestamp: new Date(endMs - 5 * 60 * 1000).toISOString(), honeypot_type: 'ssh' },
      { timestamp: new Date(endMs - 5 * 60 * 60 * 1000).toISOString(), honeypot_type: 'ftp' },
      { timestamp: new Date(endMs - 60 * 60 * 1000).toISOString(), honeypot_type: 'ssh' },
    ];

    const aggregation = processTimeSeriesData(alerts, '6h', REFERENCE_TIME, 'en-US');

    expect(aggregation.honeypotTypes).toEqual(['ftp', 'ssh']);
    expect(totalFor(aggregation.data, 'ssh')).toBe(2);
    expect(totalFor(aggregation.data, 'ftp')).toBe(1);
    expect(aggregation.data.some((bucket) => bucket.ssh === 0 && bucket.ftp === 0)).toBe(true);
  });

  it('keeps UTC buckets stable through the daylight-saving fallback', () => {
    const data = buildEmptyTimeSeries('6h', REFERENCE_TIME, ['ssh'], 'en-US');
    const starts = data.map((bucket) => new Date(bucket.bucketStart).getTime());

    expect(new Set(starts).size).toBe(24);
    expect(starts.slice(1).every((start, index) => start - starts[index] === 15 * 60 * 1000)).toBe(true);
  });

  it('defines empty-range and invalid-timestamp behavior', () => {
    const empty = processTimeSeriesData([], '30d', REFERENCE_TIME, 'en-US');
    const filtered = filterAlertsToRange(
      [{ timestamp: 'not-a-date', honeypot_type: 'ssh' }],
      '30d',
      REFERENCE_TIME,
    );

    expect(empty.data).toHaveLength(30);
    expect(empty.honeypotTypes).toEqual([]);
    expect(empty.data.every((bucket) => bucket.ssh === 0 && bucket.http === 0 && bucket.ftp === 0)).toBe(true);
    expect(filtered).toEqual([]);
  });

  it('uses the exact selected duration for API filtering', () => {
    const referenceMs = new Date(REFERENCE_TIME).getTime();

    Object.entries(TIME_RANGE_CONFIG).forEach(([rangeKey, range]) => {
      expect(getTimeFromIso(rangeKey, REFERENCE_TIME)).toBe(
        new Date(referenceMs - range.durationMs).toISOString(),
      );
    });
  });
});
