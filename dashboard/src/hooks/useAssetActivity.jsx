import { useCallback, useEffect, useState } from 'react';

import { apiFetch } from '../utils/api';

// Window the per-asset event counts cover.
export const ASSET_ACTIVITY_WINDOW_MS = 24 * 60 * 60 * 1000;
const EMPTY_ACTIVITY = { counts: {}, total: 0 };
// Events listed in an asset's detail panel.
const RECENT_EVENT_LIMIT = 8;

export const parseAssetActivity = (result) => {
  const entries = result?.data?.assets;
  if (!result?.success || !Array.isArray(entries)) {
    throw new Error('Asset activity is unavailable');
  }
  const counts = {};
  entries.forEach((entry) => {
    if (typeof entry?.honeypot_id !== 'string' || !Number.isFinite(entry.event_count)) return;
    counts[entry.honeypot_id] = { eventCount: entry.event_count, lastSeen: entry.last_seen || null };
  });
  const total = Number.isFinite(result.data.total)
    ? result.data.total
    : Object.values(counts).reduce((sum, entry) => sum + entry.eventCount, 0);
  return { counts, total };
};

/**
 * Count the events each asset recorded in the past 24 hours.
 *
 * The counts come from an aggregate query, so they cover every event in the
 * window instead of a capped sample of recent rows.
 */
export default function useAssetActivity(intervalMs = 30000) {
  const [activity, setActivity] = useState(EMPTY_ACTIVITY);
  const [error, setError] = useState(null);

  const refetch = useCallback(async () => {
    try {
      const timeFrom = new Date(Date.now() - ASSET_ACTIVITY_WINDOW_MS).toISOString();
      setActivity(parseAssetActivity(await apiFetch(`/analytics/assets?time_from=${encodeURIComponent(timeFrom)}`)));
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

  return { activity, error, refetch };
}

/**
 * Load the latest events of one asset while its detail panel is open.
 */
export function useAssetRecentEvents(assetId) {
  const [state, setState] = useState({ events: [], total: 0, error: null, loading: false });

  useEffect(() => {
    if (!assetId) {
      setState({ events: [], total: 0, error: null, loading: false });
      return undefined;
    }
    let cancelled = false;
    setState({ events: [], total: 0, error: null, loading: true });
    apiFetch(`/alerts?honeypot_id=${encodeURIComponent(assetId)}&limit=${RECENT_EVENT_LIMIT}`)
      .then((result) => {
        if (cancelled) return;
        const events = Array.isArray(result?.data?.alerts) ? result.data.alerts : [];
        const total = Number.isFinite(result?.data?.total) ? result.data.total : events.length;
        setState({ events, total, error: null, loading: false });
      })
      .catch((requestError) => {
        if (!cancelled) setState({ events: [], total: 0, error: requestError, loading: false });
      });
    return () => { cancelled = true; };
  }, [assetId]);

  return state;
}
