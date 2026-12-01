import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import useAlertStream, {
  STREAM_FALLBACK_AFTER_FAILURES,
  STREAM_RETRY_MAX_MS,
  STREAM_SILENCE_TIMEOUT_MS,
  streamRetryDelay,
} from './useAlertStream';

class FakeEventSource {
  static instances = [];

  constructor(url, options) {
    this.url = url;
    this.options = options;
    this.listeners = {};
    this.closed = false;
    FakeEventSource.instances.push(this);
  }

  addEventListener(name, listener) {
    this.listeners[name] = listener;
  }

  close() {
    this.closed = true;
  }
}

const latest = () => FakeEventSource.instances.at(-1);

describe('useAlertStream', () => {
  beforeEach(() => {
    FakeEventSource.instances = [];
    vi.useFakeTimers();
    vi.stubGlobal('EventSource', FakeEventSource);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('opens the stream with the session cookie and reports events', () => {
    const onEvent = vi.fn();
    const { result } = renderHook(() => useAlertStream({ onEvent }));

    expect(result.current.state).toBe('connecting');
    expect(latest().url).toMatch(/\/alerts\/stream$/);
    expect(latest().options).toEqual({ withCredentials: true });

    act(() => latest().onopen());
    expect(result.current.state).toBe('live');
    expect(result.current.lastEventAt).toBeNull();

    act(() => latest().onmessage({ data: JSON.stringify({ id: 7, event_type: 'http_request' }) }));
    expect(onEvent).toHaveBeenCalledWith({ id: 7, event_type: 'http_request' });
    expect(result.current.lastEventAt).toBeInstanceOf(Date);
  });

  it('ignores a message that is not valid JSON', () => {
    const onEvent = vi.fn();
    const { result } = renderHook(() => useAlertStream({ onEvent }));
    act(() => latest().onopen());

    act(() => latest().onmessage({ data: 'not json' }));

    expect(onEvent).not.toHaveBeenCalled();
    expect(result.current.state).toBe('live');
  });

  it('backs off exponentially up to a ceiling', () => {
    expect([1, 2, 3, 4, 5].map(streamRetryDelay)).toEqual([1000, 2000, 4000, 8000, 16000]);
    expect(streamRetryDelay(20)).toBe(STREAM_RETRY_MAX_MS);
  });

  it('reconnects after a failure and reports fallback after repeated failures', () => {
    const { result } = renderHook(() => useAlertStream());
    act(() => latest().onopen());

    act(() => latest().onerror());
    expect(result.current.state).toBe('reconnecting');
    expect(latest().closed).toBe(true);
    expect(FakeEventSource.instances).toHaveLength(1);

    // No new attempt before the backoff delay has passed.
    act(() => vi.advanceTimersByTime(streamRetryDelay(1) - 1));
    expect(FakeEventSource.instances).toHaveLength(1);
    act(() => vi.advanceTimersByTime(1));
    expect(FakeEventSource.instances).toHaveLength(2);

    for (let failure = 2; failure <= STREAM_FALLBACK_AFTER_FAILURES; failure += 1) {
      act(() => latest().onerror());
      act(() => vi.advanceTimersByTime(streamRetryDelay(failure)));
    }
    expect(result.current.state).toBe('unavailable');
    expect(FakeEventSource.instances).toHaveLength(STREAM_FALLBACK_AFTER_FAILURES + 1);

    // Attempts continue in the background, and success restores the live state
    // and the short initial delay.
    act(() => latest().onopen());
    expect(result.current.state).toBe('live');
    act(() => latest().onerror());
    expect(result.current.state).toBe('reconnecting');
    act(() => vi.advanceTimersByTime(streamRetryDelay(1)));
    expect(FakeEventSource.instances).toHaveLength(STREAM_FALLBACK_AFTER_FAILURES + 2);
  });

  it('reopens a stream that goes silent, and heartbeats keep it open', () => {
    const { result } = renderHook(() => useAlertStream());
    act(() => latest().onopen());

    act(() => vi.advanceTimersByTime(STREAM_SILENCE_TIMEOUT_MS - 1000));
    act(() => latest().listeners.heartbeat());
    act(() => vi.advanceTimersByTime(STREAM_SILENCE_TIMEOUT_MS - 1000));
    expect(result.current.state).toBe('live');

    act(() => vi.advanceTimersByTime(1000));
    expect(result.current.state).toBe('reconnecting');
    expect(latest().closed).toBe(true);
  });

  it('closes the stream when disabled and reopens it when enabled again', () => {
    const { result, rerender } = renderHook(({ enabled }) => useAlertStream({ enabled }), { initialProps: { enabled: true } });
    act(() => latest().onopen());
    const first = latest();

    rerender({ enabled: false });
    expect(first.closed).toBe(true);
    expect(result.current.state).toBe('off');

    rerender({ enabled: true });
    expect(FakeEventSource.instances).toHaveLength(2);
    expect(result.current.state).toBe('connecting');
  });

  it('stops retrying after unmount', () => {
    const { unmount } = renderHook(() => useAlertStream());
    act(() => latest().onerror());
    unmount();

    act(() => vi.advanceTimersByTime(STREAM_RETRY_MAX_MS * 2));

    expect(FakeEventSource.instances).toHaveLength(1);
  });

  it('reports the stream as unavailable where the browser cannot open one', () => {
    vi.stubGlobal('EventSource', undefined);
    const { result } = renderHook(() => useAlertStream());
    expect(result.current.state).toBe('unavailable');
  });
});
