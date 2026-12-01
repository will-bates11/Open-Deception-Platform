import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Activity, BellRing, BookmarkPlus, ChevronLeft, ChevronRight, CirclePause,
  CirclePlay, RefreshCw, Search, ShieldAlert, Wifi, WifiOff,
} from 'lucide-react';

import AlertDetail from './AlertDetail';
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
const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };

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

// Rows loaded into the page per request. The API reports the full match count,
// which the page shows together with a notice when rows are withheld.
const LOADED_EVENT_LIMIT = 500;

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
  const [totals, setTotals] = useState(null);
  const [knownProtocols, setKnownProtocols] = useState([]);

  const query = searchParams.get('q') || '';
  const severity = searchParams.get('severity') || 'all';
  const protocol = searchParams.get('protocol') || 'all';
  const status = searchParams.get('status') || 'all';
  const range = RANGES[searchParams.get('range')] === undefined ? '24h' : searchParams.get('range');
  const sort = searchParams.get('sort') || 'newest';
  const page = Math.max(1, Number(searchParams.get('page')) || 1);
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
  // issue one request per keystroke. The loaded rows are filtered immediately.
  const [serverQuery, setServerQuery] = useState(query);
  useEffect(() => {
    const timer = window.setTimeout(() => setServerQuery(query), 300);
    return () => window.clearTimeout(timer);
  }, [query]);

  // Filters are applied by the API, so they cover the whole time range and not
  // only the rows loaded into the page. The key identifies which filter set a
  // response belongs to.
  const filterKey = `${range}|${severity}|${protocol}|${sort}|${serverQuery.trim()}`;

  const fetchAlerts = useCallback(async () => {
    setRefreshing(true);
    const rangeMs = RANGES[range];
    const params = new URLSearchParams({ limit: String(LOADED_EVENT_LIMIT) });
    if (rangeMs) params.set('time_from', new Date(Date.now() - rangeMs).toISOString());
    if (severity !== 'all') params.set('severity', severity);
    if (protocol !== 'all') params.set('protocol', protocol);
    if (sort !== 'newest') params.set('sort', sort);
    if (serverQuery.trim()) params.set('q', serverQuery.trim());
    try {
      const result = await apiFetch(`/alerts?${params}`);
      const loaded = Array.isArray(result.data?.alerts) ? result.data.alerts : [];
      setAlerts(loaded);
      setKnownProtocols((current) => [...new Set([...current, ...loaded.map(protocolFor)])].sort());
      setTotals({
        key: filterKey,
        total: Number.isFinite(result.data?.total) ? result.data.total : loaded.length,
        highPriority: result.data?.summary?.high_priority,
        uniqueSources: result.data?.summary?.unique_sources,
      });
      setError(null);
      setLastUpdated(new Date());
    } catch (requestError) {
      setError(requestError);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [filterKey, protocol, range, serverQuery, severity, sort]);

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
  useEffect(() => {
    if (paused) return undefined;
    const timer = window.setInterval(fetchAlerts, alertRefreshMs(refreshSeconds));
    return () => window.clearInterval(timer);
  }, [fetchAlerts, paused, refreshSeconds]);

  // Keep every protocol seen so far selectable while one protocol is filtered.
  const protocols = useMemo(
    () => [...new Set([...knownProtocols, ...alerts.map(protocolFor), ...(protocol !== 'all' ? [protocol] : [])])].sort(),
    [alerts, knownProtocols, protocol],
  );
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return alerts
      .filter((event) => severity === 'all' || event.severity === severity)
      .filter((event) => protocol === 'all' || protocolFor(event) === protocol)
      .filter((event) => status === 'all' || (event.status || 'new') === status)
      .filter((event) => !needle || [eventMessage(event), event.source_ip, event.session_id, event.honeypot_id, event.event_type]
        .some((value) => String(value || '').toLowerCase().includes(needle)))
      .sort((a, b) => {
        if (sort === 'oldest') return new Date(a.timestamp) - new Date(b.timestamp);
        if (sort === 'severity') return (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0);
        return new Date(b.timestamp) - new Date(a.timestamp);
      });
  }, [alerts, protocol, query, severity, sort, status]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, pageCount);
  const visible = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);
  const selectedAlert = alerts.find((event) => String(event.id) === selectedId) || null;
  const dataState = getCollectionState({ loading, error, hasData: alerts.length > 0 });
  const canRender = ['ready', 'partial'].includes(dataState.kind);
  // Totals from the API describe every matching event in the range. They apply
  // when they belong to the current filters and no local-only filter is active.
  const serverTotals = totals && totals.key === filterKey && serverQuery === query && status === 'all' ? totals : null;
  const matchingCount = serverTotals ? Math.max(serverTotals.total, filtered.length) : filtered.length;
  const highCount = serverTotals && Number.isFinite(serverTotals.highPriority)
    ? serverTotals.highPriority
    : filtered.filter((event) => ['critical', 'high'].includes(event.severity)).length;
  const sourceCount = serverTotals && Number.isFinite(serverTotals.uniqueSources)
    ? serverTotals.uniqueSources
    : new Set(filtered.map((event) => event.source_ip).filter(Boolean)).size;
  const truncated = serverTotals && serverTotals.total > alerts.length;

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
          <span className={`stream-state stream-state--${error ? 'degraded' : paused ? 'paused' : 'live'}`}>
            {error ? <WifiOff aria-hidden="true" /> : paused ? <CirclePause aria-hidden="true" /> : <Wifi aria-hidden="true" />}
            {error ? 'Refresh degraded' : paused ? 'Queue paused' : 'Polling live'}
          </span>
          <Button variant="secondary" size="sm" onClick={() => setPaused((value) => !value)} leadingIcon={paused ? <CirclePlay /> : <CirclePause />}>
            {paused ? 'Resume' : 'Pause'}
          </Button>
          <Button variant="secondary" size="sm" onClick={fetchAlerts} loading={refreshing} leadingIcon={<RefreshCw />}>Refresh</Button>
        </div>
      </header>

      <section className="investigation-metrics" aria-label="Current investigation summary">
        <div><BellRing aria-hidden="true" /><span><strong>{matchingCount}</strong><small>Matching events</small></span></div>
        <div><ShieldAlert aria-hidden="true" /><span><strong>{highCount}</strong><small>High priority</small></span></div>
        <div><Activity aria-hidden="true" /><span><strong>{sourceCount}</strong><small>Unique sources</small></span></div>
        <div><Wifi aria-hidden="true" /><span><strong>{lastUpdated ? relativeTime(lastUpdated) : 'Pending'}</strong><small>Last synchronized</small></span></div>
      </section>

      <section className="investigation-console" aria-label="Alert queue">
        <div className="queue-toolbar">
          <label className="queue-search"><Search aria-hidden="true" /><span className="sr-only">Search events</span><input value={query} onChange={(event) => updateParams({ q: event.target.value })} placeholder="Search source, session, asset, or event" /></label>
          <label><span>Severity</span><select value={severity} onChange={(event) => updateParams({ severity: event.target.value })}><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></label>
          <label><span>Protocol</span><select value={protocol} onChange={(event) => updateParams({ protocol: event.target.value })}><option value="all">All protocols</option>{protocols.map((value) => <option key={value} value={value}>{value.toUpperCase()}</option>)}</select></label>
          <label><span>Status</span><select value={status} onChange={(event) => updateParams({ status: event.target.value })}><option value="all">All statuses</option><option value="new">New</option><option value="reviewing">Reviewing</option><option value="resolved">Resolved</option></select></label>
          <label><span>Time range</span><select value={range} onChange={(event) => updateParams({ range: event.target.value })}><option value="1h">Last hour</option><option value="6h">Last 6 hours</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="all">All retained</option></select></label>
          <label><span>Sort</span><select value={sort} onChange={(event) => updateParams({ sort: event.target.value })}><option value="newest">Newest first</option><option value="oldest">Oldest first</option><option value="severity">Priority first</option></select></label>
          <Button variant="ghost" size="sm" onClick={saveView} leadingIcon={<BookmarkPlus />}>Save view</Button>
        </div>

        {savedViews.length > 0 && <div className="saved-views" aria-label="Saved alert views"><span>Saved views</span>{savedViews.map((view) => <button key={view.id} type="button" onClick={() => setSearchParams(view.params)}>{view.name}</button>)}</div>}
        {dataState.kind === 'partial' && <DataState state={dataState} onRetry={fetchAlerts} compact />}
        {assetError && canRender && <p className="context-warning">Asset context is temporarily unavailable. Event evidence remains available.</p>}

        {!canRender ? (
          <DataState state={dataState} onRetry={fetchAlerts} emptyTitle="No alerts recorded" emptyDescription="The platform is online and no honeypot events were recorded in this time range." />
        ) : filtered.length === 0 ? (
          <div className="queue-empty"><Search aria-hidden="true" /><h2>No events match this view</h2><p>Clear or broaden the active filters to return to the live queue.</p><Button variant="secondary" onClick={() => setSearchParams({})}>Clear filters</Button></div>
        ) : (
          <div className="event-table-wrap" role="region" aria-label="Investigation event table" tabIndex="0">
            <table className="event-table">
              <thead><tr><th>Priority</th><th>Event</th><th>Source</th><th>Protocol</th><th>Asset</th><th>Status</th><th>Owner</th><th>Observed</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>{visible.map((event) => (
                <tr key={`${event.id}-${event.timestamp}`}>
                  <td data-label="Priority"><span className={`severity-mark severity-mark--${event.severity || 'unknown'}`}><span aria-hidden="true" />{event.severity || 'unknown'}</span></td>
                  <td data-label="Event"><button type="button" className="event-link" aria-label={`Open ${label(event.event_type)} details`} onClick={() => updateParams({ event: event.id }, true)}><strong>{label(event.event_type)}</strong><small>{eventMessage(event)}</small></button></td>
                  <td data-label="Source"><code>{event.source_ip || 'Unknown'}</code>{event.source_port && <small>:{event.source_port}</small>}</td>
                  <td data-label="Protocol"><span className={`protocol-chip protocol-chip--${protocolFor(event)}`}>{protocolFor(event)}</span></td>
                  <td data-label="Asset"><code title={event.honeypot_id}>{event.honeypot_id || 'Unassigned'}</code></td>
                  <td data-label="Status"><span className="triage-status"><span aria-hidden="true" />{event.status || 'New'}</span></td>
                  <td data-label="Owner">{event.owner || event.assignee || 'Unassigned'}</td>
                  <td data-label="Observed"><time dateTime={event.timestamp} title={exactTime(event.timestamp)}>{relativeTime(event.timestamp)}</time></td>
                  <td><Button variant="ghost" size="sm" onClick={() => updateParams({ event: event.id }, true)} aria-label={`Investigate ${eventMessage(event)}`}>Investigate</Button></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}

        {canRender && truncated && (
          <p className="queue-truncation" role="status">
            Showing the {sort === 'oldest' ? 'oldest' : sort === 'severity' ? 'highest-priority' : 'newest'} {alerts.length} of {serverTotals.total} matching events. Narrow the filters or the time range to reach the rest.
          </p>
        )}

        {canRender && filtered.length > 0 && <footer className="queue-pagination"><span>Showing {(safePage - 1) * PAGE_SIZE + 1} to {Math.min(safePage * PAGE_SIZE, filtered.length)} of {filtered.length}</span><div><Button variant="ghost" size="sm" disabled={safePage === 1} onClick={() => updateParams({ page: safePage - 1 })} leadingIcon={<ChevronLeft />}>Previous</Button><span>Page {safePage} of {pageCount}</span><Button variant="ghost" size="sm" disabled={safePage === pageCount} onClick={() => updateParams({ page: safePage + 1 })} trailingIcon={<ChevronRight />}>Next</Button></div></footer>}
      </section>

      <AlertDetail alert={selectedAlert} events={alerts} assets={assets} role={role} onClose={() => updateParams({ event: null }, true)} onPivot={applyPivot} />
    </div>
  );
}
