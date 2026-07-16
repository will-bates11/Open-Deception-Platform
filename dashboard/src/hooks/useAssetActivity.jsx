import { useCallback, useEffect, useState } from 'react';

import { apiFetch } from '../utils/api';

export const parseAssetActivity = (result) => {
  if (!result?.success || !Array.isArray(result.data?.alerts)) {
    throw new Error('Asset activity is unavailable');
  }
  return result.data.alerts;
};

export default function useAssetActivity(intervalMs = 30000) {
  const [events, setEvents] = useState([]);
  const [error, setError] = useState(null);

  const refetch = useCallback(async () => {
    try {
      setEvents(parseAssetActivity(await apiFetch('/alerts?limit=500')));
      setError(null);
    } catch (requestError) {
      setError(requestError);
    }
  }, []);

  useEffect(() => {
    refetch();
    const interval = setInterval(refetch, intervalMs);
    return () => clearInterval(interval);
  }, [intervalMs, refetch]);

  return { events, error, refetch };
}
