import React, { useCallback, useEffect, useState } from 'react';
import { CircleCheck, CircleHelp, CircleX, RefreshCw, TriangleAlert } from 'lucide-react';

import useCapacity from '../../hooks/useCapacity';
import useSystemStatus from '../../hooks/useSystemStatus';
import { API_BASE_URL } from '../../utils/config';
import { getCollectionState } from '../../utils/dataState';
import { formatBytes, formatDateTime, formatDuration } from '../../utils/formatters';
import { discardBody } from '../../utils/http';
import { useRefreshSeconds } from '../../utils/refreshPreference';
import Banner from '../ui/Banner';
import Button from '../ui/Button';
import DataState from '../ui/DataState';

const DEPENDENCY_LABELS = {
  database: 'Database',
  event_store: 'Event store',
  client_addresses: 'Client addresses',
  honeypots: 'Honeypot assets',
  integrations: 'Integrations',
  metrics: 'Metrics endpoint',
};
// State is always given as an icon and a word, never by color alone.
const STATES = {
  healthy: { label: 'Healthy', Icon: CircleCheck },
  degraded: { label: 'Degraded', Icon: TriangleAlert },
  unavailable: { label: 'Unavailable', Icon: CircleX },
  stale: { label: 'Stale', Icon: CircleHelp },
};

function State({ state, label }) {
  const { label: defaultLabel, Icon } = STATES[state] || STATES.unavailable;
  return <span className={`health-state health-state--${state}`}><Icon aria-hidden="true" />{label || defaultLabel}</span>;
}

function ConnectionTest() {
  const [result, setResult] = useState(null);
  const [testing, setTesting] = useState(false);

  const test = useCallback(async () => {
    setTesting(true);
    const started = performance.now();
    let outcome;
    try {
      const response = await fetch(`${API_BASE_URL}/health`, { signal: AbortSignal.timeout(5000) });
      discardBody(response);
      outcome = response.ok
        ? { state: 'healthy', summary: 'Connected', detail: `The API answered with HTTP ${response.status}.` }
        : { state: 'degraded', summary: 'Error', detail: `The API answered with HTTP ${response.status}.` };
    } catch (requestError) {
      outcome = {
        state: 'unavailable',
        summary: 'Disconnected',
        detail: requestError?.name === 'TimeoutError' ? 'The API did not answer within 5 seconds.' : 'The API could not be reached from this browser.',
      };
    }
    setResult({ ...outcome, testedAt: new Date(), milliseconds: Math.round(performance.now() - started) });
    setTesting(false);
  }, []);

  useEffect(() => { test(); }, [test]);

  return (
    <section className="admin-card" aria-labelledby="connection-title">
      <div className="admin-card__title">
        <h3 id="connection-title">API connection</h3>
        <Button variant="secondary" size="sm" onClick={test} loading={testing} leadingIcon={<RefreshCw />}>Retry</Button>
      </div>
      <dl className="admin-facts">
        <div><dt>Target</dt><dd><code>{API_BASE_URL}/health</code></dd></div>
        <div><dt>Result</dt><dd><span role="status" className="setting-value">{result ? <State state={result.state} label={result.summary} /> : 'Checking'}</span></dd></div>
        {result && <div><dt>Detail</dt><dd data-volatile>{result.detail} Response time {result.milliseconds} ms.</dd></div>}
        {result && <div><dt>Tested</dt><dd data-volatile><time dateTime={result.testedAt.toISOString()}>{formatDateTime(result.testedAt)}</time></dd></div>}
      </dl>
    </section>
  );
}

export default function HealthSection({ role }) {
  const refreshSeconds = useRefreshSeconds();
  const { status, error, loading, loadedAt, refetch } = useSystemStatus(refreshSeconds * 1000);
  const isAdmin = role === 'admin';
  const { capacity, error: capacityError } = useCapacity(isAdmin, refreshSeconds * 1000);
  // Data that could not be refreshed is old, however recent it looks.
  const stale = Boolean(status && error);

  return (
    <div className="admin-section">
      <header className="admin-section__header">
        <div>
          <h2>Platform health</h2>
          <p>The state of the API and of everything it depends on, as the platform itself reports it.</p>
        </div>
        <Button variant="secondary" size="sm" onClick={refetch} leadingIcon={<RefreshCw />}>Refresh status</Button>
      </header>

      <div className="admin-grid">
        <ConnectionTest />

        <section className="admin-card admin-card--wide" aria-labelledby="dependencies-title">
          <h3 id="dependencies-title">Dependencies</h3>
          {stale && (
            <Banner variant="warning" title="Showing saved status">
              The latest refresh failed, so the states below may be out of date. Last loaded {formatDateTime(loadedAt)}.
            </Banner>
          )}
          {!status ? (
            <DataState state={getCollectionState({ loading, error, hasData: false })} onRetry={refetch} compact />
          ) : (
            <ul className="health-list">
              {status.dependencies.map((dependency) => (
                <li key={dependency.name}>
                  <div>
                    <strong>{DEPENDENCY_LABELS[dependency.name] || dependency.name}</strong>
                    <span>{dependency.detail}</span>
                  </div>
                  <State state={stale ? 'stale' : dependency.status} />
                </li>
              ))}
            </ul>
          )}
        </section>

        {status && (
          <section className="admin-card" aria-labelledby="platform-title">
            <h3 id="platform-title">Platform</h3>
            <dl className="admin-facts">
              <div><dt>Version</dt><dd>{status.version}</dd></div>
              <div><dt>Environment</dt><dd className="admin-capitalize">{status.environment}</dd></div>
              <div><dt>Running for</dt><dd>{formatDuration(status.uptime_seconds)}</dd></div>
              <div><dt>Started</dt><dd>{formatDateTime(status.started_at)}</dd></div>
              <div><dt>Database</dt><dd>{status.database === 'postgresql' ? 'PostgreSQL' : 'SQLite'}</dd></div>
            </dl>
          </section>
        )}

        {status && (
          <section className="admin-card" aria-labelledby="storage-title">
            <h3 id="storage-title">Event storage</h3>
            <dl className="admin-facts">
              <div><dt>Stored events</dt><dd>{status.storage.event_rows.toLocaleString()}</dd></div>
              <div><dt>Size on disk</dt><dd>{status.storage.persistent ? formatBytes(status.storage.event_bytes) : 'Kept in memory only'}</dd></div>
              <div><dt>Retention by age</dt><dd>{status.storage.retention_days > 0 ? `${status.storage.retention_days} days` : 'Unlimited'}</dd></div>
              <div><dt>Retention by count</dt><dd>{status.storage.max_rows > 0 ? `${status.storage.max_rows.toLocaleString()} events` : 'Unlimited'}</dd></div>
            </dl>
            <p className="admin-note">Retention is set with <code>EVENT_RETENTION_DAYS</code> and <code>EVENT_MAX_ROWS</code> when the platform is deployed.</p>
          </section>
        )}

        {status && (
          <section className="admin-card" aria-labelledby="monitoring-title">
            <h3 id="monitoring-title">Monitoring</h3>
            <dl className="admin-facts">
              <div><dt>Metrics endpoint</dt><dd>{status.monitoring.metrics_enabled ? <code>{API_BASE_URL}/metrics</code> : 'Disabled'}</dd></div>
              <div><dt>Access</dt><dd>{status.monitoring.metrics_token_required ? 'Requires the metrics token' : 'No token configured'}</dd></div>
            </dl>
            <p className="admin-note">Prometheus scrapes this endpoint. Dashboards and alert rules are provisioned from <code>monitoring/</code> in the repository.</p>
          </section>
        )}

        {isAdmin && (
          <section className="admin-card" aria-labelledby="capacity-title">
            <h3 id="capacity-title">Deployment capacity</h3>
            {capacityError && !capacity ? (
              <p className="admin-note">Capacity could not be loaded.</p>
            ) : !capacity ? (
              <p className="admin-note">Loading capacity.</p>
            ) : (
              <>
                <dl className="admin-facts">
                  <div><dt>New deployments</dt><dd><State state={capacity.available ? 'healthy' : 'degraded'} label={capacity.available ? 'Accepted' : 'Blocked'} /></dd></div>
                  <div><dt>Assets</dt><dd>{capacity.usage.global_assets} of {capacity.limits.global_assets}</dd></div>
                </dl>
                {(capacity.reasons || []).length > 0 && (
                  <ul className="admin-reasons">
                    {capacity.reasons.map((reason) => <li key={reason.code || reason.message || reason}>{reason.message || String(reason)}</li>)}
                  </ul>
                )}
              </>
            )}
          </section>
        )}
      </div>
    </div>
  );
}
