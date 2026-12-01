import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Activity, BellRing, BookmarkPlus, ChevronLeft, ChevronRight, CirclePause,
  CirclePlay, RefreshCw, Search, ShieldAlert, Wifi, WifiOff,
} from 'lucide-react';

import AlertDetail from './AlertDetail';
import useAlertStream from '../hooks/useAlertStream';
import { apiFetch } from '../utils/api';
import { getCollectionState } from '../utils/dataState';
import Button from './ui/Button';
import DataState from './ui/DataState';
import './AlertList.css';
import { alertRefreshMs, useRefreshSeconds } from '../utils/refreshPreference';

const PAGE_SIZE = 25;
const SAVED_VIEWS_KEY = 'odp-alert-saved-views';
const RANGES = {
  '1h': 60 * 60 * 1000,
  '6h': 6 * 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  all: null,
};

const label = (value) => String(value || 'unknown').replaceAll('_', ' ');
const protocolFor = (event) => String(event.protocol || event.honeypot_type || 'unknown').toLowerCase();
const exactTime = (value) => {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Timestamp unavailable' : date.toLocaleString();
};
const relativeTime = (value) => {
  const milliseconds = Date.now() - new Date(value).getTime();
  if (!Number.isFinite(milliseconds)) return 'Unknown time';
  const minutes = Math.max(0, Math.floor(milliseconds / 60000));
  if (minutes < 1) return 'Just now';
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
};
const eventMessage = (event) => event.message || `${label(event.event_type)}${event.source_ip ? ` from ${event.source_ip}` : ''}`;

function readSavedViews() {
  try {
    const value = JSON.parse(localStorage.getItem(SAVED_VIEWS_KEY) || '[]');
    return Array.isArray(value) ? value.slice(0, 6) : [];
  } catch {
    return [];
  }
}

// Protocols the platform can deploy. The filter offers all of them because
// the loaded page is only a slice of the matching events.
const PROTOCOLS = ['dns', 'ftp', 'http', 'mysql', 'smtp', 'ssh', 'telnet'];
const SEVERITIES = ['high', 'medium', 'low'];
const SORTS = ['newest', 'oldest', 'severity'];
// Wait after a streamed event before reloading, so a burst causes one reload.
const STREAM_RELOAD_DELAY_MS = 1000;
// Events shown on the detail timeline for one session or source.
const RELATED_EVENT_LIMIT = 100;

export default function AlertList({ role = 'viewer' }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const [alerts, setAlerts] = useState([]);
  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState(null);
  const [assetError, setAssetError] = useState(null);
  const [paused, setPaused] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [savedViews, setSavedViews] = useState(readSavedViews);
  const refreshSeconds = useRefreshSeconds();
  const [totals, setTotals] = useState({ total: 0, highPriority: 0, uniqueSources: 0 });
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [related, setRelated] = useState({ events: [], total: 0 });
  const activeView = useRef('');

  const query = searchParams.get('q') || '';
  const severity = SEVERITIES.includes(searchParams.get('severity')) ? searchParams.get('severity') : 'all';
  const protocol = PROTOCOLS.includes(searchParams.get('protocol')) ? searchParams.get('protocol') : 'all';
  const range = RANGES[searchParams.get('range')] === undefined ? '24h' : searchParams.get('range');
  const sort = SORTS.includes(searchParams.get('sort')) ? searchParams.get('sort') : 'newest';
  const page = Math.max(1, Math.floor(Number(searchParams.get('page'))) || 1);
  const selectedId = searchParams.get('event');

  const updateParams = useCallback((updates, replace = false) => {
    setSearchParams((current) => {
      const next = new URLSearchParams(current);
      Object.entries(updates).forEach(([key, value]) => {
        if (value == null || value === '' || value === 'all' || (key === 'page' && value === 1)) next.delete(key);
        else next.set(key, String(value));
      });
      if (!Object.hasOwn(updates, 'page') && Object.keys(updates).some((key) => key !== 'event')) next.delete('page');
      return next;
    }, { replace });
  }, [setSearchParams]);

  // Search text is sent to the API after a short pause so typing does not
  // issue one request per keystroke.
  const [serverQuery, setServerQuery] = useState(query);
  useEffect(() => {
    const timer = window.setTimeout(() => setServerQuery(query), 300);
    return () => window.clearTimeout(timer);
  }, [query]);
  const searchText = serverQuery.trim();
  const hasActiveFilters = Boolean(searchText) || severity !== 'all' || protocol !== 'all';

  // Filtering, ordering, and paging all happen in the API, so every event in
  // the selected range is reachable and the counts describe the whole match.
  const fetchAlerts = useCallback(async () => {
    const view = `${page}|${range}|${severity}|${protocol}|${sort}|${searchText}`;
    activeView.current = view;
    setRefreshing(true);
    const rangeMs = RANGES[range];
    const params = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String((page - 1) * PAGE_SIZE) });
    if (rangeMs) params.set('time_from', new Date(Date.now() - rangeMs).toISOString());
    if (severity !== 'all') params.set('severity', severity);
    if (protocol !== 'all') params.set('protocol', protocol);
    if (sort !== 'newest') params.set('sort', sort);
    if (searchText) params.set('q', searchText);
    try {
      const result = await apiFetch(`/alerts?${params}`);
      // A slower response for a page or filter the user has left must not
      // replace the rows of the current one.
      if (view !== activeView.current) return;
      const loaded = Array.isArray(result.data?.alerts) ? result.data.alerts : [];
      const total = Number.isFinite(result.data?.total) ? result.data.total : loaded.length;
      setAlerts(loaded);
      setTotals({
        total,
        highPriority: Number.isFinite(result.data?.summary?.high_priority) ? result.data.summary.high_priority : null,
        uniqueSources: Number.isFinite(result.data?.summary?.unique_sources) ? result.data.summary.unique_sources : null,
      });
      setError(null);
      setLastUpdated(new Date());
    } catch (requestError) {
      if (view !== activeView.current) return;
      setError(requestError);
    } finally {
      if (view === activeView.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, [page, protocol, range, searchText, severity, sort]);

  const fetchAssets = useCallback(async () => {
    try {
      const result = await apiFetch('/assets');
      setAssets(Array.isArray(result.data?.assets) ? result.data.assets : []);
      setAssetError(null);
    } catch (requestError) {
      setAssetError(requestError);
    }
  }, []);

  useEffect(() => { fetchAlerts(); }, [fetchAlerts]);
  useEffect(() => { fetchAssets(); }, [fetchAssets]);

  // New events arrive over the live stream. A burst of them triggers one
  // reload of the current page, not one per event.
  const reloadTimer = useRef(null);
  const latestFetch = useRef(fetchAlerts);
  latestFetch.current = fetchAlerts;
  const handleStreamEvent = useCallback(() => {
    if (reloadTimer.current) return;
    reloadTimer.current = window.setTimeout(() => {
      reloadTimer.current = null;
      latestFetch.current();
    }, STREAM_RELOAD_DELAY_MS);
  }, []);
  useEffect(() => () => window.clearTimeout(reloadTimer.current), []);
  const stream = useAlertStream({ enabled: !paused, onEvent: handleStreamEvent });
  const streaming = stream.state === 'live';

  // Events published while the stream was interrupted or paused are picked
  // up by one reload when it comes back. The first connection after the page
  // opens needs none, because the page has just loaded its rows.
  const needsCatchUp = useRef(false);
  useEffect(() => {
    if (['reconnecting', 'unavailable', 'off'].includes(stream.state)) needsCatchUp.current = true;
    if (streaming && needsCatchUp.current) {
      needsCatchUp.current = false;
      latestFetch.current();
    }
  }, [stream.state, streaming]);

  // Polling covers the time before the stream is established and any period
  // in which it is unavailable. While the stream is live it is not needed.
  useEffect(() => {
    if (paused || streaming) return undefined;
    const timer = window.setInterval(fetchAlerts, alertRefreshMs(refreshSeconds));
    return () => window.clearInterval(timer);
  }, [fetchAlerts, paused, refreshSeconds, streaming]);

  const pollSeconds = Math.round(alertRefreshMs(refreshSeconds) / 1000);
  const delivery = error
    ? { tone: 'degraded', label: 'Refresh degraded', detail: 'The latest refresh failed. Loaded events are kept until the next attempt succeeds.' }
    : paused
      ? { tone: 'paused', label: 'Queue paused', detail: 'Updates are paused. Resume to reconnect the live stream.' }
      : streaming
        ? { tone: 'live', label: 'Live stream', detail: stream.lastEventAt ? `Connected. Last event received ${exactTime(stream.lastEventAt)}.` : 'Connected. Waiting for the next event.' }
        : stream.state === 'unavailable'
          ? { tone: 'fallback', label: `Polling every ${pollSeconds}s`, detail: 'The live stream is unavailable. The queue is refreshed by polling while reconnecting.' }
          : { tone: 'paused', label: stream.state === 'reconnecting' ? 'Reconnecting' : 'Connecting', detail: `${stream.state === 'reconnecting' ? 'The live stream was interrupted and is reconnecting.' : 'Opening the live stream.'} The queue is refreshed every ${pollSeconds} seconds meanwhile.` };

  const pageCount = Math.max(1, Math.ceil(totals.total / PAGE_SIZE));
  // Events can leave the range or the filters between requests, which can
  // leave the address pointing past the last page.
  useEffect(() => {
    if (!loading && !error && page > pageCount) updateParams({ page: pageCount }, true);
  }, [error, loading, page, pageCount, updateParams]);

  // The open event is usually on the loaded page. A shared link or a page
  // change can reference one that is not, so it is then read by identifier.
  const selectedOnPage = alerts.find((event) => String(event.id) === selectedId) || null;
  useEffect(() => {
    if (!selectedId) {
      setSelectedAlert(null);
      return undefined;
    }
    if (selectedOnPage) {
      setSelectedAlert(selectedOnPage);
      return undefined;
    }
    if (!/^[1-9][0-9]*$/.test(selectedId)) return undefined;
    let cancelled = false;
    apiFetch(`/alerts/${selectedId}`)
      .then((result) => { if (!cancelled && result.data?.alert) setSelectedAlert(result.data.alert); })
      .catch(() => { if (!cancelled) setSelectedAlert(null); });
    return () => { cancelled = true; };
  }, [selectedId, selectedOnPage]);

  // The timeline needs the whole session or source history, which is rarely
  // on the loaded page.
  const selectedSession = selectedAlert?.session_id || '';
  const selectedSource = selectedAlert?.source_ip || '';
  useEffect(() => {
    if (!selectedSession && !selectedSource) {
      setRelated({ events: [], total: 0 });
      return undefined;
    }
    let cancelled = false;
    const params = new URLSearchParams({ limit: String(RELATED_EVENT_LIMIT), sort: 'oldest' });
    if (selectedSession) params.set('session_id', selectedSession);
    else params.set('source_ip', selectedSource);
    apiFetch(`/alerts?${params}`)
      .then((result) => {
        if (cancelled) return;
        const events = Array.isArray(result.data?.alerts) ? result.data.alerts : [];
        setRelated({ events, total: Number.isFinite(result.data?.total) ? result.data.total : events.length });
      })
      .catch(() => { if (!cancelled) setRelated({ events: [], total: 0 }); });
    return () => { cancelled = true; };
  }, [selectedSession, selectedSource]);

  const dataState = getCollectionState({ loading, error, hasData: alerts.length > 0 });
  const canRender = ['ready', 'partial'].includes(dataState.kind);
  const noMatches = dataState.kind === 'empty' && hasActiveFilters;
  const matchingCount = totals.total;
  const highCount = totals.highPriority ?? 'Unavailable';
  const sourceCount = totals.uniqueSources ?? 'Unavailable';
  const firstRow = (page - 1) * PAGE_SIZE + 1;
  const lastRow = Math.min(firstRow + alerts.length - 1, totals.total);

  const saveView = () => {
    const saved = {
      id: `${Date.now()}`,
      name: `View ${savedViews.length + 1}`,
      params: Object.fromEntries([...searchParams.entries()].filter(([key]) => !['event', 'page'].includes(key))),
    };
    const next = [...savedViews, saved].slice(-6);
    setSavedViews(next);
    localStorage.setItem(SAVED_VIEWS_KEY, JSON.stringify(next));
  };

  const applyPivot = (key, value) => {
    const updates = { event: null, page: 1 };
    if (key === 'source') updates.q = value;
    if (key === 'session') updates.q = value;
    if (key === 'asset') updates.q = value;
    if (key === 'protocol') updates.protocol = value;
    updateParams(updates);
  };

  return (
    <div className="investigation-workspace">
      <header className="investigation-hero">
        <div>
          <span className="eyebrow">Detection operations</span>
          <h2>Alert Investigation</h2>
          <p>Triage captured activity, correlate related events, and preserve the exact evidence behind each decision.</p>
        </div>
        <div className="stream-controls">
          <span className={`stream-state stream-state--${delivery.tone}`} data-testid="stream-state" title={delivery.detail}>
            {delivery.tone === 'degraded' || delivery.tone === 'fallback' ? <WifiOff aria-hidden="true" /> : paused ? <CirclePause aria-hidden="true" /> : <Wifi aria-hidden="true" />}
            {delivery.label}
          </span>
          <Button variant="secondary" size="sm" onClick={() => setPaused((value) => !value)} leadingIcon={paused ? <CirclePlay /> : <CirclePause />}>
            {paused ? 'Resume' : 'Pause'}
          </Button>
          <Button variant="secondary" size="sm" onClick={fetchAlerts} loading={refreshing} leadingIcon={<RefreshCw />}>Refresh</Button>
        </div>
      </header>

      <p className="sr-only" role="status" data-testid="stream-detail">{delivery.detail}</p>

      <section className="investigation-metrics" aria-label="Current investigation summary">
        <div><BellRing aria-hidden="true" /><span><strong>{matchingCount}</strong><small>Matching events</small></span></div>
        <div><ShieldAlert aria-hidden="true" /><span><strong>{highCount}</strong><small>High priority</small></span></div>
        <div><Activity aria-hidden="true" /><span><strong>{sourceCount}</strong><small>Unique sources</small></span></div>
        <div><Wifi aria-hidden="true" /><span><strong>{lastUpdated ? relativeTime(lastUpdated) : 'Pending'}</strong><small>Last synchronized</small></span></div>
      </section>

      <section className="investigation-console" aria-label="Alert queue">
        <div className="queue-toolbar">
          <label className="queue-search"><Search aria-hidden="true" /><span className="sr-only">Search events</span><input value={query} onChange={(event) => updateParams({ q: event.target.value })} placeholder="Search source, session, asset, or event" /></label>
          <label><span>Severity</span><select value={severity} onChange={(event) => updateParams({ severity: event.target.value })}><option value="all">All severities</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></label>
          <label><span>Protocol</span><select value={protocol} onChange={(event) => updateParams({ protocol: event.target.value })}><option value="all">All protocols</option>{PROTOCOLS.map((value) => <option key={value} value={value}>{value.toUpperCase()}</option>)}</select></label>
          <label><span>Time range</span><select value={range} onChange={(event) => updateParams({ range: event.target.value })}><option value="1h">Last hour</option><option value="6h">Last 6 hours</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="all">All retained</option></select></label>
          <label><span>Sort</span><select value={sort} onChange={(event) => updateParams({ sort: event.target.value })}><option value="newest">Newest first</option><option value="oldest">Oldest first</option><option value="severity">Priority first</option></select></label>
          <Button variant="ghost" size="sm" onClick={saveView} leadingIcon={<BookmarkPlus />}>Save view</Button>
        </div>

        {savedViews.length > 0 && <div className="saved-views" aria-label="Saved alert views"><span>Saved views</span>{savedViews.map((view) => <button key={view.id} type="button" onClick={() => setSearchParams(view.params)}>{view.name}</button>)}</div>}
        {dataState.kind === 'partial' && <DataState state={dataState} onRetry={fetchAlerts} compact />}
        {assetError && canRender && <p className="context-warning">Asset context is temporarily unavailable. Event evidence remains available.</p>}

        {noMatches ? (
          <div className="queue-empty"><Search aria-hidden="true" /><h2>No events match this view</h2><p>Clear or broaden the active filters to return to the live queue.</p><Button variant="secondary" onClick={() => setSearchParams({})}>Clear filters</Button></div>
        ) : !canRender ? (
          <DataState state={dataState} onRetry={fetchAlerts} emptyTitle="No alerts recorded" emptyDescription="The platform is online and no honeypot events were recorded in this time range." />
        ) : (
          <div className="event-table-wrap" role="region" aria-label="Investigation event table" tabIndex="0">
            <table className="event-table">
              <thead><tr><th>Priority</th><th>Event</th><th>Source</th><th>Protocol</th><th>Asset</th><th>Observed</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>{alerts.map((event) => (
                <tr key={`${event.id}-${event.timestamp}`}>
                  <td data-label="Priority"><span className={`severity-mark severity-mark--${event.severity || 'unknown'}`}><span aria-hidden="true" />{event.severity || 'unknown'}</span></td>
                  <td data-label="Event"><button type="button" className="event-link" aria-label={`Open ${label(event.event_type)} details`} onClick={() => updateParams({ event: event.id }, true)}><strong>{label(event.event_type)}</strong><small>{eventMessage(event)}</small></button></td>
                  <td data-label="Source"><code>{event.source_ip || 'Unknown'}</code>{event.source_port && <small>:{event.source_port}</small>}</td>
                  <td data-label="Protocol"><span className={`protocol-chip protocol-chip--${protocolFor(event)}`}>{protocolFor(event)}</span></td>
                  <td data-label="Asset"><code title={event.honeypot_id}>{event.honeypot_id || 'Unassigned'}</code></td>
                  <td data-label="Observed"><time dateTime={event.timestamp} title={exactTime(event.timestamp)}>{relativeTime(event.timestamp)}</time></td>
                  <td><Button variant="ghost" size="sm" onClick={() => updateParams({ event: event.id }, true)} aria-label={`Investigate ${eventMessage(event)}`}>Investigate</Button></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}

        {canRender && <footer className="queue-pagination"><span>Showing {firstRow} to {lastRow} of {totals.total}</span><div><Button variant="ghost" size="sm" disabled={page <= 1} onClick={() => updateParams({ page: page - 1 })} leadingIcon={<ChevronLeft />}>Previous</Button><span>Page {Math.min(page, pageCount)} of {pageCount}</span><Button variant="ghost" size="sm" disabled={page >= pageCount} onClick={() => updateParams({ page: page + 1 })} trailingIcon={<ChevronRight />}>Next</Button></div></footer>}
      </section>

      <AlertDetail alert={selectedAlert} events={related.events} relatedTotal={related.total} assets={assets} role={role} onClose={() => updateParams({ event: null }, true)} onPivot={applyPivot} />
    </div>
  );
}
