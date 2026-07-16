import { useCallback, useEffect, useState } from 'react';

import { apiFetch } from '../utils/api';

export const parseCapacity = (result) => {
  const data = result?.data;
  if (!result?.success || !data || typeof data.available !== 'boolean' || !data.usage || !data.limits) {
    throw new Error('Deployment capacity is unavailable');
  }
  return data;
};

export default function useCapacity(enabled, intervalMs = 30000) {
  const [capacity, setCapacity] = useState(null);
  const [error, setError] = useState(null);

  const refetch = useCallback(async () => {
    if (!enabled) return;
    try {
      setCapacity(parseCapacity(await apiFetch('/capacity')));
      setError(null);
    } catch (requestError) {
      setError(requestError);
    }
  }, [enabled]);

  useEffect(() => {
    if (!enabled) return undefined;
    refetch();
    const interval = setInterval(refetch, intervalMs);
    return () => clearInterval(interval);
  }, [enabled, intervalMs, refetch]);

  return { capacity, error, refetch };
}
