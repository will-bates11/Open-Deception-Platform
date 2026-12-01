import React from 'react';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import AlertList from './AlertList';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({ apiFetch: apiFetchMock }));

const alerts = [
  {
    id: 1, event_type: 'authentication_failed', severity: 'high', honeypot_type: 'ssh', protocol: 'ssh',
    source_ip: '203.0.113.10', session_id: 'session-7', honeypot_id: 'ssh-admin', timestamp: '2026-07-15T12:00:00Z',
    data: { username: 'root', password: 'hunter2' },
  },
  {
    id: 2, event_type: 'http_request', severity: 'low', honeypot_type: 'http', protocol: 'http',
    source_ip: '198.51.100.8', session_id: 'session-8', honeypot_id: 'http-edge', timestamp: '2026-07-15T12:01:00Z',
  },
];

function LocationState() {
  const location = useLocation();
  return <output data-testid="location-state">{location.search}</output>;
}

function renderList({ role = 'admin', entry = '/alerts' } = {}) {
  return render(<MemoryRouter initialEntries={[entry]}><AlertList role={role} /><LocationState /></MemoryRouter>);
}

// Applies the request's filters and paging the way the API does, so the
// component is exercised against whole-match totals and real pages.
function serveAlerts(dataset, path) {
  const params = new URL(path, 'http://api.test').searchParams;
  let matches = dataset
    .filter((event) => !params.get('severity') || event.severity === params.get('severity'))
    .filter((event) => !params.get('protocol') || event.protocol === params.get('protocol'))
    .filter((event) => !params.get('session_id') || event.session_id === params.get('session_id'))
    .filter((event) => !params.get('source_ip') || event.source_ip === params.get('source_ip'))
    .filter((event) => !params.get('q') || JSON.stringify(event).includes(params.get('q')));
  if (params.get('sort') === 'oldest') matches = [...matches].reverse();
  const offset = Number(params.get('offset') || 0);
  const limit = Number(params.get('limit') || 50);
  return {
    data: {
      alerts: matches.slice(offset, offset + limit),
      total: matches.length,
      summary: {
        high_priority: matches.filter((event) => event.severity === 'high').length,
        unique_sources: new Set(matches.map((event) => event.source_ip)).size,
      },
    },
  };
}

const manyAlerts = Array.from({ length: 612 }, (_, index) => ({
  ...alerts[index % 2],
  id: index + 1,
  source_ip: `198.51.${Math.floor(index / 250)}.${index % 250}`,
  session_id: `session-${index}`,
}));

function mockApi(dataset = alerts) {
  apiFetchMock.mockImplementation((path) => {
    const single = path.match(/^\/alerts\/(\d+)$/);
    if (single) {
      const alert = dataset.find((event) => String(event.id) === single[1]);
      return alert ? Promise.resolve({ data: { alert } }) : Promise.reject(Object.assign(new Error('missing'), { status: 404 }));
    }
    if (path.startsWith('/alerts')) return Promise.resolve(serveAlerts(dataset, path));
    if (path === '/assets') return Promise.resolve({ data: { assets: [{ id: 'ssh-admin', type: 'ssh', status: 'running' }] } });
    throw new Error(`Unexpected request: ${path}`);
  });
}

const listRequests = () => apiFetchMock.mock.calls
  .map(([path]) => path)
  .filter((path) => path.startsWith('/alerts?') && !path.includes('session_id=') && !path.includes('source_ip='))
  .map((path) => new URL(path, 'http://api.test').searchParams);

describe('AlertList investigation workflows', () => {
  beforeEach(() => {
    localStorage.clear();
    apiFetchMock.mockReset();
    mockApi();
  });

  it('restores URL filters and updates shareable search state', async () => {
    const user = userEvent.setup();
    renderList({ entry: '/alerts?severity=high' });

    expect(await screen.findByRole('button', { name: 'Open authentication failed details' })).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Open http request details' })).not.toBeInTheDocument();
    await user.type(screen.getByRole('textbox', { name: 'Search events' }), '203.0.113.10');
    expect(screen.getByTestId('location-state')).toHaveTextContent('severity=high');
    expect(screen.getByTestId('location-state')).toHaveTextContent('q=203.0.113.10');
  });

  it('applies filters, ordering, and paging on the server', async () => {
    renderList({ entry: '/alerts?severity=high&protocol=ssh&sort=severity&q=session-7&page=1' });
    await screen.findByRole('button', { name: 'Open authentication failed details' });

    const params = listRequests().at(-1);
    expect(params.get('severity')).toBe('high');
    expect(params.get('protocol')).toBe('ssh');
    expect(params.get('sort')).toBe('severity');
    expect(params.get('q')).toBe('session-7');
    expect(params.get('limit')).toBe('25');
    expect(params.get('offset')).toBe('0');
    expect(params.get('time_from')).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it('omits default filters from the request and ignores unknown filter values', async () => {
    renderList({ entry: '/alerts?severity=critical&protocol=gopher&sort=random&status=resolved' });
    await screen.findByRole('button', { name: 'Open authentication failed details' });

    const params = listRequests()[0];
    for (const name of ['severity', 'protocol', 'sort', 'q', 'status']) expect(params.has(name)).toBe(false);
  });

  it('shows totals for the whole match', async () => {
    mockApi(manyAlerts);
    renderList();
    await screen.findByText('Showing 1 to 25 of 612');

    const summary = screen.getByRole('region', { name: 'Current investigation summary' });
    expect(summary).toHaveTextContent('612Matching events');
    expect(summary).toHaveTextContent('306High priority');
    expect(summary).toHaveTextContent('612Unique sources');
    expect(screen.getByText('Page 1 of 25')).toBeVisible();
  });

  it('reaches events beyond the first 500 through pagination', async () => {
    const user = userEvent.setup();
    mockApi(manyAlerts);
    renderList({ entry: '/alerts?page=24' });

    expect(await screen.findByText('Showing 576 to 600 of 612')).toBeVisible();
    expect(listRequests().at(-1).get('offset')).toBe('575');
    await user.click(screen.getByRole('button', { name: 'Next' }));
    expect(await screen.findByText('Showing 601 to 612 of 612')).toBeVisible();
    expect(listRequests().at(-1).get('offset')).toBe('600');
    expect(screen.getByText('198.51.2.111')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Previous' }));
    expect(await screen.findByText('Showing 576 to 600 of 612')).toBeVisible();
  });

  it('applies a filter to the whole range and returns to the first page', async () => {
    const user = userEvent.setup();
    mockApi(manyAlerts);
    renderList({ entry: '/alerts?page=20' });
    await screen.findByText('Showing 476 to 500 of 612');

    await user.selectOptions(screen.getByRole('combobox', { name: 'Severity' }), 'high');

    expect(await screen.findByText('Showing 1 to 25 of 306')).toBeVisible();
    expect(screen.getByTestId('location-state')).not.toHaveTextContent('page=');
    expect(screen.getByRole('region', { name: 'Current investigation summary' })).toHaveTextContent('306Matching events');
  });

  it('moves to the last page when the address points past it', async () => {
    mockApi(manyAlerts);
    renderList({ entry: '/alerts?page=400' });

    expect(await screen.findByText('Showing 601 to 612 of 612')).toBeVisible();
    expect(screen.getByTestId('location-state')).toHaveTextContent('page=25');
  });

  it('offers only controls that change the result', async () => {
    renderList();
    await screen.findByRole('button', { name: 'Open authentication failed details' });

    expect(screen.queryByRole('combobox', { name: 'Status' })).not.toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'Critical' })).not.toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Status' })).not.toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Owner' })).not.toBeInTheDocument();
    const protocols = within(screen.getByRole('combobox', { name: 'Protocol' })).getAllByRole('option').map((option) => option.value);
    expect(protocols).toEqual(['all', 'dns', 'ftp', 'http', 'mysql', 'smtp', 'ssh', 'telnet']);
  });

  it('distinguishes a filter with no matches from an empty platform', async () => {
    const user = userEvent.setup();
    renderList({ entry: '/alerts?protocol=dns' });

    expect(await screen.findByRole('heading', { name: 'No events match this view' })).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(await screen.findByRole('button', { name: 'Open authentication failed details' })).toBeVisible();

    mockApi([]);
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('No alerts recorded')).toBeVisible();
  });

  it('opens correlated detail, pivots to a session, and restores focus on Escape', async () => {
    const user = userEvent.setup();
    renderList();
    const investigate = await screen.findByRole('button', { name: /investigate authentication failed/i });
    await user.click(investigate);
    expect(screen.getByRole('dialog', { name: 'Investigation detail' })).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'timeline' }));
    expect(screen.getByText('Session timeline')).toBeVisible();
    expect(await screen.findByText('1 correlated event')).toBeVisible();
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(investigate).toHaveFocus();
  });

  it('loads the session timeline from the API instead of the visible page', async () => {
    const user = userEvent.setup();
    const session = manyAlerts.map((event, index) => (index % 100 === 0 ? { ...event, session_id: 'shared-session' } : event));
    mockApi(session);
    renderList();
    await user.click((await screen.findAllByRole('button', { name: /^Investigate/ }))[0]);
    await user.click(screen.getByRole('button', { name: 'timeline' }));

    expect(await screen.findByText('7 correlated events')).toBeVisible();
    const timeline = apiFetchMock.mock.calls.map(([path]) => path).find((path) => path.includes('session_id=shared-session'));
    expect(new URL(timeline, 'http://api.test').searchParams.get('sort')).toBe('oldest');
  });

  it('opens an event from a shared link that is not on the loaded page', async () => {
    mockApi(manyAlerts);
    renderList({ entry: '/alerts?event=600' });

    expect(await screen.findByRole('dialog', { name: 'Investigation detail' })).toBeVisible();
    expect(screen.getByText('Event 600')).toBeVisible();
    expect(apiFetchMock.mock.calls.map(([path]) => path)).toContain('/alerts/600');
  });

  it('keeps captured credential values behind the admin boundary', async () => {
    const user = userEvent.setup();
    renderList({ role: 'viewer' });
    await user.click(await screen.findByRole('button', { name: /investigate authentication failed/i }));
    expect(screen.getByText('Restricted to administrators')).toBeVisible();
    expect(screen.queryByText('hunter2')).not.toBeInTheDocument();
  });

  it('saves the current filter view', async () => {
    const user = userEvent.setup();
    renderList({ entry: '/alerts?severity=high' });
    await screen.findByRole('button', { name: 'Open authentication failed details' });
    await user.click(screen.getByRole('button', { name: 'Save view' }));
    expect(screen.getByRole('button', { name: 'View 1' })).toBeVisible();
    expect(JSON.parse(localStorage.getItem('odp-alert-saved-views'))).toEqual([
      expect.objectContaining({ params: { severity: 'high' } }),
    ]);
  });

  it('ignores a slower response for a page the user has already left', async () => {
    const user = userEvent.setup();
    const pending = [];
    apiFetchMock.mockImplementation((path) => {
      if (path === '/assets') return Promise.resolve({ data: { assets: [] } });
      const offset = new URL(path, 'http://api.test').searchParams.get('offset');
      if (offset === '25') return new Promise((resolve) => { pending.push(() => resolve(serveAlerts(manyAlerts, path))); });
      return Promise.resolve(serveAlerts(manyAlerts, path));
    });
    renderList();
    await screen.findByText('Showing 1 to 25 of 612');
    await user.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => expect(pending).toHaveLength(1));
    await user.click(screen.getByRole('button', { name: 'Next' }));
    expect(await screen.findByText('Showing 51 to 75 of 612')).toBeVisible();

    pending[0]();
    await new Promise((resolve) => { setTimeout(resolve, 20); });
    expect(screen.getByText('Showing 51 to 75 of 612')).toBeVisible();
  });

  it('preserves loaded evidence and displays a stale warning after refresh failure', async () => {
    const user = userEvent.setup();
    let alertCalls = 0;
    apiFetchMock.mockImplementation((path) => {
      if (path.startsWith('/alerts')) {
        alertCalls += 1;
        return alertCalls === 1
          ? Promise.resolve(serveAlerts(alerts, path))
          : Promise.reject(Object.assign(new Error('offline'), { kind: 'offline' }));
      }
      return Promise.resolve({ data: { assets: [] } });
    });
    renderList();
    expect(await screen.findByRole('button', { name: 'Open authentication failed details' })).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('Showing saved data')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Open authentication failed details' })).toBeVisible();
  });
  describe('live stream', () => {
    class FakeEventSource {
      static instances = [];

      constructor() {
        this.listeners = {};
        this.closed = false;
        FakeEventSource.instances.push(this);
      }

      addEventListener(name, listener) { this.listeners[name] = listener; }

      close() { this.closed = true; }
    }
    const stream = () => FakeEventSource.instances.at(-1);
    const pause = (milliseconds) => new Promise((resolve) => { setTimeout(resolve, milliseconds); });

    beforeEach(() => {
      FakeEventSource.instances = [];
      vi.stubGlobal('EventSource', FakeEventSource);
    });

    it('polls at the preferred interval when the stream is unavailable', async () => {
      vi.stubGlobal('EventSource', undefined);
      localStorage.setItem('refreshInterval', '60');
      renderList();
      await screen.findByRole('button', { name: 'Open authentication failed details' });

      expect(screen.getByTestId('stream-state')).toHaveTextContent('Polling every 20s');
      expect(screen.getByTestId('stream-detail')).toHaveTextContent('The live stream is unavailable');
    });

    it('shows the live state and reloads once for a burst of streamed events', async () => {
      renderList();
      await screen.findByRole('button', { name: 'Open authentication failed details' });
      expect(screen.getByTestId('stream-state')).toHaveTextContent('Connecting');

      act(() => stream().onopen());
      expect(screen.getByTestId('stream-state')).toHaveTextContent('Live stream');
      expect(screen.getByTestId('stream-detail')).toHaveTextContent('Waiting for the next event');
      const before = listRequests().length;

      act(() => {
        stream().onmessage({ data: JSON.stringify({ id: 90 }) });
        stream().onmessage({ data: JSON.stringify({ id: 91 }) });
        stream().onmessage({ data: JSON.stringify({ id: 92 }) });
      });
      await waitFor(() => expect(listRequests()).toHaveLength(before + 1), { timeout: 3000 });
      await pause(300);

      expect(listRequests()).toHaveLength(before + 1);
      expect(screen.getByTestId('stream-detail')).toHaveTextContent('Last event received');
    });

    it('does not reload when the stream first connects', async () => {
      renderList();
      await screen.findByRole('button', { name: 'Open authentication failed details' });
      const before = listRequests().length;

      act(() => stream().onopen());
      await pause(200);

      expect(listRequests()).toHaveLength(before);
    });

    it('reloads once when the stream returns after an interruption', async () => {
      renderList();
      await screen.findByRole('button', { name: 'Open authentication failed details' });
      act(() => stream().onopen());
      const before = listRequests().length;

      act(() => stream().onerror());
      expect(screen.getByTestId('stream-state')).toHaveTextContent('Reconnecting');
      await waitFor(() => expect(FakeEventSource.instances).toHaveLength(2), { timeout: 3000 });
      act(() => stream().onopen());

      await waitFor(() => expect(listRequests()).toHaveLength(before + 1));
      expect(screen.getByTestId('stream-state')).toHaveTextContent('Live stream');
    });

    it('closes the stream while the queue is paused', async () => {
      const user = userEvent.setup();
      renderList();
      await screen.findByRole('button', { name: 'Open authentication failed details' });
      act(() => stream().onopen());

      await user.click(screen.getByRole('button', { name: 'Pause' }));
      expect(stream().closed).toBe(true);
      expect(screen.getByTestId('stream-state')).toHaveTextContent('Queue paused');

      await user.click(screen.getByRole('button', { name: 'Resume' }));
      expect(FakeEventSource.instances).toHaveLength(2);
    });
  });

});
