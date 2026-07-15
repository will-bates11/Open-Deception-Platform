import { useState, useEffect, useCallback } from 'react';
import { apiFetch } from '../utils/api';

export const parseAssets = (result) => {
  if (!result?.success || !result.data) {
    throw new Error('The assets response was incomplete.');
  }
  if (Array.isArray(result.data.assets)) return result.data.assets;
  if (result.data.assets_by_id && typeof result.data.assets_by_id === 'object') {
    return Object.values(result.data.assets_by_id);
  }
  if (!Array.isArray(result.data) && typeof result.data === 'object') {
    return Object.values(result.data);
  }
  throw new Error('The assets response did not contain a collection.');
};

const useAssets = (intervalMs = 30000) => {
  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);

  const fetchAssets = useCallback(async () => {
    setRefreshing(true);
    try {
      const result = await apiFetch('/assets');
      setAssets(parseAssets(result));
      setError(null);
      setLastUpdated(new Date().toISOString());
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    fetchAssets();
    const interval = setInterval(fetchAssets, intervalMs);
    return () => clearInterval(interval);
  }, [fetchAssets, intervalMs]);

  return { assets, loading, refreshing, error, lastUpdated, refetch: fetchAssets };
};

export default useAssets;
