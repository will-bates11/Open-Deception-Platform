import { useCallback, useEffect, useState } from 'react';

import { apiFetch } from '../utils/api';

const COUNT_FIELDS = [
  'total_assets',
  'running_assets',
  'unhealthy_assets',
  'stopped_assets',
  'total_connections',
  'recent_alerts',
];

const isValidDate = (value) => typeof value === 'string' && Number.isFinite(new Date(value).getTime());

export const parseDashboardSummary = (result) => {
  if (!result?.success || !result.data) {
    throw new Error('Dashboard summary is unavailable');
  }

  COUNT_FIELDS.forEach((field) => {
    if (!Number.isInteger(result.data[field]) || result.data[field] < 0) {
      throw new Error(`Dashboard summary has an invalid ${field} value`);
    }
  });

  const window = result.data.recent_alert_window;
  if (
    !Array.isArray(result.data.unhealthy_asset_ids)
    || !window
    || !Number.isInteger(window.hours)
    || window.hours <= 0
    || !isValidDate(window.from)
    || !isValidDate(window.to)
    || !isValidDate(result.data.generated_at)
  ) {
    throw new Error('Dashboard summary has invalid refresh metadata');
  }

  return result.data;
};

const useDashboardSummary = (intervalMs = 30000) => {
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState(null);

  const fetchSummary = useCallback(async () => {
    setRefreshing(true);
    try {
      const result = await apiFetch('/dashboard/summary');
      setSummary(parseDashboardSummary(result));
      setError(null);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    fetchSummary();
    const interval = setInterval(fetchSummary, intervalMs);
    return () => clearInterval(interval);
  }, [fetchSummary, intervalMs]);

  return { summary, loading, refreshing, error, refetch: fetchSummary };
};

export default useDashboardSummary;
