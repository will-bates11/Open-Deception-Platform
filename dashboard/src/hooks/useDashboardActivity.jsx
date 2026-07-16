import { useCallback, useEffect, useState } from 'react';

import { apiFetch } from '../utils/api';
import { TIME_RANGE_CONFIG } from '../utils/timeSeries';

const isCount = (value) => Number.isInteger(value) && value >= 0;
const isDate = (value) => typeof value === 'string' && Number.isFinite(new Date(value).getTime());

export const parseDashboardActivity = (result, expectedRange) => {
  const data = result?.data;
  if (!result?.success || !data || data.range !== expectedRange || !TIME_RANGE_CONFIG[data.range]) {
    throw new Error('Dashboard activity is unavailable');
  }
  if (
    !isCount(data.total_events)
    || !isCount(data.previous_total_events)
    || !isCount(data.previous_high_severity)
    || !isCount(data.unique_sources)
    || !isCount(data.interval_seconds)
    || !isDate(data.from)
    || !isDate(data.to)
    || !isDate(data.generated_at)
    || typeof data.complete_history !== 'boolean'
    || !Array.isArray(data.buckets)
    || !Array.isArray(data.protocol_counts)
    || !Array.isArray(data.event_type_counts)
    || !Array.isArray(data.recent_high)
  ) {
    throw new Error('Dashboard activity has invalid metadata');
  }
  for (const severity of ['high', 'medium', 'low', 'unknown']) {
    if (!isCount(data.severity_counts?.[severity])) throw new Error('Dashboard activity has invalid severity counts');
  }
  if (data.buckets.some((bucket) => !isDate(bucket.start) || !isCount(bucket.total) || typeof bucket.protocols !== 'object')) {
    throw new Error('Dashboard activity has invalid time buckets');
  }
  return data;
};

export default function useDashboardActivity(rangeKey, intervalMs = 30000) {
  const [activity, setActivity] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState(null);

  const fetchActivity = useCallback(async () => {
    setRefreshing(true);
    try {
      const result = await apiFetch(`/dashboard/activity?range=${encodeURIComponent(rangeKey)}`);
      setActivity(parseDashboardActivity(result, rangeKey));
      setError(null);
    } catch (requestError) {
      setError(requestError);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [rangeKey]);

  useEffect(() => {
    setLoading(true);
    fetchActivity();
    const interval = setInterval(fetchActivity, intervalMs);
    return () => clearInterval(interval);
  }, [fetchActivity, intervalMs]);

  return { activity, loading, refreshing, error, refetch: fetchActivity };
}
