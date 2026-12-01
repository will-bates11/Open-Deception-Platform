import { useCallback, useEffect, useState } from 'react';

import { apiFetch } from '../utils/api';

const STATUSES = ['healthy', 'degraded', 'unavailable'];

export const parseSystemStatus = (result) => {
  const data = result?.data;
  if (!result?.success || !data || !Array.isArray(data.dependencies) || typeof data.version !== 'string') {
    throw new Error('Platform status is unavailable');
  }
  const dependencies = data.dependencies
    .filter((entry) => entry && typeof entry.name === 'string')
    .map((entry) => ({
      name: entry.name,
      // An unknown state is shown as unavailable instead of being trusted.
      status: STATUSES.includes(entry.status) ? entry.status : 'unavailable',
      detail: typeof entry.detail === 'string' ? entry.detail : '',
      checkedAt: entry.checked_at || null,
    }));
  return { ...data, dependencies };
};

/**
 * Poll the platform status. The last good answer is kept when a refresh
 * fails, together with the error, so the view can mark it as stale instead of
 * presenting old data as current.
 */
export default function useSystemStatus(intervalMs = 30000) {
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadedAt, setLoadedAt] = useState(null);

  const refetch = useCallback(async () => {
    try {
      setStatus(parseSystemStatus(await apiFetch('/system/status')));
      setLoadedAt(new Date());
      setError(null);
    } catch (requestError) {
      setError(requestError);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refetch();
    const interval = setInterval(refetch, intervalMs);
    return () => clearInterval(interval);
  }, [intervalMs, refetch]);

  return { status, error, loading, loadedAt, refetch };
}
