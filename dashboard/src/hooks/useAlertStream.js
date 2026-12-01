import { useEffect, useRef, useState } from 'react';

import { API_BASE_URL } from '../utils/config';

// Delay before the first reconnect attempt; it doubles up to the maximum.
export const STREAM_RETRY_BASE_MS = 1000;
export const STREAM_RETRY_MAX_MS = 30000;
// Consecutive failed attempts after which the consumer should poll instead.
export const STREAM_FALLBACK_AFTER_FAILURES = 3;
// The server sends a heartbeat every 15 seconds. A stream that stays silent
// for this long has stalled without closing and is reopened.
export const STREAM_SILENCE_TIMEOUT_MS = 45000;

export const streamRetryDelay = (failures) => Math.min(STREAM_RETRY_MAX_MS, STREAM_RETRY_BASE_MS * 2 ** Math.max(0, failures - 1));

/**
 * Subscribe to the live alert stream.
 *
 * The stream is opened with the session cookie, reopened with exponential
 * backoff when it fails, and reported as unavailable after repeated failures
 * so that the caller can fall back to polling. Reconnect attempts continue in
 * the background and the state returns to live when one succeeds.
 *
 * States: ``off`` (disabled), ``connecting`` (first attempt), ``live``,
 * ``reconnecting`` (lost, retrying, not yet given up), and ``unavailable``
 * (retrying, caller should poll).
 */
export default function useAlertStream({ enabled = true, onEvent } = {}) {
  const [state, setState] = useState(enabled ? 'connecting' : 'off');
  const [lastEventAt, setLastEventAt] = useState(null);
  const handler = useRef(onEvent);
  handler.current = onEvent;

  useEffect(() => {
    if (!enabled || typeof EventSource === 'undefined') {
      setState(enabled ? 'unavailable' : 'off');
      return undefined;
    }

    let source = null;
    let failures = 0;
    let retryTimer = null;
    let silenceTimer = null;
    let stopped = false;

    const clearTimers = () => {
      window.clearTimeout(retryTimer);
      window.clearTimeout(silenceTimer);
    };

    const fail = () => {
      if (stopped) return;
      // Close explicitly so that this hook, not the browser, decides when to
      // try again.
      source?.close();
      source = null;
      window.clearTimeout(silenceTimer);
      failures += 1;
      setState(failures >= STREAM_FALLBACK_AFTER_FAILURES ? 'unavailable' : 'reconnecting');
      retryTimer = window.setTimeout(connect, streamRetryDelay(failures));
    };

    const watchForSilence = () => {
      window.clearTimeout(silenceTimer);
      silenceTimer = window.setTimeout(fail, STREAM_SILENCE_TIMEOUT_MS);
    };

    function connect() {
      if (stopped) return;
      source = new EventSource(`${API_BASE_URL}/alerts/stream`, { withCredentials: true });
      watchForSilence();
      source.onopen = () => {
        failures = 0;
        setState('live');
        watchForSilence();
      };
      source.addEventListener('heartbeat', watchForSilence);
      source.onmessage = (message) => {
        watchForSilence();
        let event;
        try {
          event = JSON.parse(message.data);
        } catch {
          return;
        }
        setLastEventAt(new Date());
        handler.current?.(event);
      };
      source.onerror = fail;
    }

    setState('connecting');
    connect();

    return () => {
      stopped = true;
      clearTimers();
      source?.close();
    };
  }, [enabled]);

  return { state, lastEventAt };
}
