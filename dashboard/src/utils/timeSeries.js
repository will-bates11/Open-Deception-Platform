const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

export const TIME_RANGE_CONFIG = {
  '1h': {
    durationMs: HOUR_MS,
    intervalMs: 5 * MINUTE_MS,
    rangeLabel: 'Past hour',
    intervalLabel: '5-minute intervals',
    labelOptions: { hour: '2-digit', minute: '2-digit' },
  },
  '6h': {
    durationMs: 6 * HOUR_MS,
    intervalMs: 15 * MINUTE_MS,
    rangeLabel: 'Past 6 hours',
    intervalLabel: '15-minute intervals',
    labelOptions: { hour: '2-digit', minute: '2-digit' },
  },
  '24h': {
    durationMs: DAY_MS,
    intervalMs: HOUR_MS,
    rangeLabel: 'Past 24 hours',
    intervalLabel: 'hourly intervals',
    labelOptions: { hour: '2-digit', minute: '2-digit' },
  },
  '7d': {
    durationMs: 7 * DAY_MS,
    intervalMs: 6 * HOUR_MS,
    rangeLabel: 'Past 7 days',
    intervalLabel: '6-hour intervals',
    labelOptions: { month: 'short', day: 'numeric', hour: '2-digit' },
  },
  '30d': {
    durationMs: 30 * DAY_MS,
    intervalMs: DAY_MS,
    rangeLabel: 'Past 30 days',
    intervalLabel: 'daily intervals',
    labelOptions: { month: 'short', day: 'numeric' },
  },
};

export const TIME_RANGE_LABELS = Object.keys(TIME_RANGE_CONFIG);
export const DEFAULT_SERIES_TYPES = ['ssh', 'http', 'ftp'];

const toTimestamp = (value) => {
  const timestamp = value instanceof Date ? value.getTime() : new Date(value).getTime();
  return Number.isFinite(timestamp) ? timestamp : null;
};

const getRange = (rangeKey) => {
  const range = TIME_RANGE_CONFIG[rangeKey];
  if (!range) {
    throw new Error(`Unsupported time range: ${rangeKey}`);
  }
  return range;
};

export const getRangeBounds = (rangeKey, referenceTime = Date.now()) => {
  const range = getRange(rangeKey);
  const endMs = toTimestamp(referenceTime);
  if (endMs === null) {
    throw new Error('Invalid reference time');
  }
  return { startMs: endMs - range.durationMs, endMs };
};

export const getTimeFromIso = (rangeKey, referenceTime = Date.now()) => {
  const { startMs } = getRangeBounds(rangeKey, referenceTime);
  return new Date(startMs).toISOString();
};

export const filterAlertsToRange = (alerts, rangeKey, referenceTime = Date.now()) => {
  const { startMs, endMs } = getRangeBounds(rangeKey, referenceTime);
  return alerts.filter((alert) => {
    const timestamp = toTimestamp(alert.timestamp);
    return timestamp !== null && timestamp >= startMs && timestamp <= endMs;
  });
};

const formatBucketLabel = (bucketStartMs, rangeKey, locale) => {
  const { labelOptions } = getRange(rangeKey);
  return new Intl.DateTimeFormat(locale, labelOptions).format(new Date(bucketStartMs));
};

export const discoverHoneypotTypes = (alerts) => {
  const types = new Set();
  alerts.forEach((alert) => {
    types.add((alert.honeypot_type || 'other').toLowerCase());
  });
  return Array.from(types).sort();
};

export const buildEmptyTimeSeries = (
  rangeKey,
  referenceTime = Date.now(),
  seriesTypes = DEFAULT_SERIES_TYPES,
  locale,
) => {
  const range = getRange(rangeKey);
  const { startMs, endMs } = getRangeBounds(rangeKey, referenceTime);
  const bucketCount = Math.ceil(range.durationMs / range.intervalMs);

  return Array.from({ length: bucketCount }, (_, index) => {
    const bucketStartMs = startMs + (index * range.intervalMs);
    const bucket = {
      time: formatBucketLabel(bucketStartMs, rangeKey, locale),
      bucketStart: new Date(bucketStartMs).toISOString(),
      bucketStartMs,
      bucketEndMs: index === bucketCount - 1 ? endMs : bucketStartMs + range.intervalMs,
    };
    seriesTypes.forEach((type) => {
      bucket[type] = 0;
    });
    return bucket;
  });
};

export const processTimeSeriesData = (alerts, rangeKey, referenceTime = Date.now(), locale) => {
  const range = getRange(rangeKey);
  const inRangeAlerts = filterAlertsToRange(alerts, rangeKey, referenceTime);
  const discoveredTypes = discoverHoneypotTypes(inRangeAlerts);
  const seriesTypes = discoveredTypes.length > 0 ? discoveredTypes : DEFAULT_SERIES_TYPES;
  const timeSeries = buildEmptyTimeSeries(rangeKey, referenceTime, seriesTypes, locale);
  const { startMs } = getRangeBounds(rangeKey, referenceTime);

  inRangeAlerts.forEach((alert) => {
    const timestamp = toTimestamp(alert.timestamp);
    const bucketIndex = Math.min(
      timeSeries.length - 1,
      Math.floor((timestamp - startMs) / range.intervalMs),
    );
    const type = (alert.honeypot_type || 'other').toLowerCase();
    timeSeries[bucketIndex][type] += 1;
  });

  return {
    data: timeSeries.map(({
      bucketStartMs: _bucketStartMs,
      bucketEndMs: _bucketEndMs,
      ...bucket
    }) => bucket),
    honeypotTypes: discoveredTypes,
    alerts: inRangeAlerts,
  };
};

export const getChartDomainDescription = (rangeKey, data) => {
  const range = getRange(rangeKey);
  if (data.length === 0) {
    return `${range.rangeLabel}, ${range.intervalLabel}`;
  }
  return `${range.rangeLabel}, ${range.intervalLabel}, ${data[0].time} to ${data[data.length - 1].time}`;
};
