import { useState, useEffect, useCallback } from 'react';
import { apiFetch } from '../utils/api';

const parseAssets = (result) => {
  if (!result.success || !result.data) return [];
  if (Array.isArray(result.data.assets)) return result.data.assets;
  if (result.data.assets_by_id && typeof result.data.assets_by_id === 'object') {
    return Object.values(result.data.assets_by_id);
  }
  if (!Array.isArray(result.data) && typeof result.data === 'object') {
    return Object.values(result.data);
  }
  return [];
};

const useAssets = (intervalMs = 30000) => {
  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchAssets = useCallback(async () => {
    try {
      const result = await apiFetch('/assets');
      setAssets(parseAssets(result));
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAssets();
    const interval = setInterval(fetchAssets, intervalMs);
    return () => clearInterval(interval);
  }, [fetchAssets, intervalMs]);

  return { assets, loading, error, refetch: fetchAssets };
};

export default useAssets;
