// The operator's data refresh preference, shared by every polling consumer.
import { useEffect, useState } from 'react';

export const REFRESH_STORAGE_KEY = 'refreshInterval';
export const REFRESH_OPTIONS_SECONDS = [10, 30, 60];
export const DEFAULT_REFRESH_SECONDS = 30;
const CHANGE_EVENT = 'odp:refresh-interval';

const readStoredSeconds = () => {
  try {
    return Number.parseInt(localStorage.getItem(REFRESH_STORAGE_KEY), 10);
  } catch {
    // Storage can be unavailable, for example in a locked-down browser profile.
    return Number.NaN;
  }
};

export const getRefreshSeconds = () => {
  const stored = readStoredSeconds();
  return REFRESH_OPTIONS_SECONDS.includes(stored) ? stored : DEFAULT_REFRESH_SECONDS;
};

export const setRefreshSeconds = (seconds) => {
  const value = REFRESH_OPTIONS_SECONDS.includes(Number(seconds)) ? Number(seconds) : DEFAULT_REFRESH_SECONDS;
  localStorage.setItem(REFRESH_STORAGE_KEY, String(value));
  // The storage event only fires in other tabs; notify consumers in this one.
  window.dispatchEvent(new Event(CHANGE_EVENT));
  return value;
};

// The alert queue is the most time-sensitive view, so it refreshes three times
// as often as the general interval, but never more often than every 5 seconds.
export const alertRefreshMs = (seconds) => Math.max(5000, Math.round((seconds * 1000) / 3));

export const useRefreshSeconds = () => {
  const [seconds, setSeconds] = useState(getRefreshSeconds);
  useEffect(() => {
    const update = () => setSeconds(getRefreshSeconds());
    window.addEventListener(CHANGE_EVENT, update);
    window.addEventListener('storage', update);
    return () => {
      window.removeEventListener(CHANGE_EVENT, update);
      window.removeEventListener('storage', update);
    };
  }, []);
  return seconds;
};
