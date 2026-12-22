import React, { useCallback, useEffect, useState } from 'react';
import { Send } from 'lucide-react';

import { apiFetch, getApiErrorMessage } from '../../utils/api';
import { getCollectionState } from '../../utils/dataState';
import { formatDateTime } from '../../utils/formatters';
import { useRefreshSeconds } from '../../utils/refreshPreference';
import Banner from '../ui/Banner';
import Button from '../ui/Button';
import DataState from '../ui/DataState';
import { Switch } from '../ui/FormControls';

const PLUGIN_LABELS = { siem_connector: 'SIEM webhook', syslog_forwarder: 'Syslog' };
const FORMAT_LABELS = { json: 'JSON', cef: 'CEF' };
const label = (name) => PLUGIN_LABELS[name] || String(name).replaceAll('_', ' ');

function PluginStatus({ status }) {
  if (!status || Object.keys(status).length === 0) return null;
  return (
    <dl className="admin-facts">
      <div><dt>Destination</dt><dd>{status.configured ? <code>{status.target}</code> : 'Not configured'}</dd></div>
      {status.configuration_error && <div><dt>Configuration</dt><dd>{status.configuration_error}</dd></div>}
      {status.configured && status.format && <div><dt>Format</dt><dd>{FORMAT_LABELS[status.format] || status.format}</dd></div>}
      {status.configured && 'secret_configured' in status && <div><dt>Shared secret</dt><dd>{status.secret_configured ? 'Configured, value not shown' : 'Not configured'}</dd></div>}
      {status.configured && <div><dt>Last delivery</dt><dd>{status.last_success_at ? formatDateTime(status.last_success_at) : 'None since the API started'}</dd></div>}
      {status.last_failure_at && <div><dt>Last failure</dt><dd>{formatDateTime(status.last_failure_at)}: {status.last_error}</dd></div>}
      {status.undelivered > 0 && <div><dt>Not delivered</dt><dd>{status.undelivered} since the API started</dd></div>}
    </dl>
  );
}

function TestResult({ result }) {
  return (
    <div className={`admin-test admin-test--${result.ok ? 'ok' : 'failed'}`} role="status">
      <strong>{result.ok ? 'Test succeeded' : 'Test failed'}</strong>
      <dl className="admin-facts">
        <div><dt>Target</dt><dd>{result.target ? <code>{result.target}</code> : 'Not configured'}</dd></div>
        <div><dt>Result</dt><dd>{result.detail}{Number.isFinite(result.duration_ms) ? ` Response time ${result.duration_ms} ms.` : ''}</dd></div>
        <div><dt>Tested</dt><dd>{formatDateTime(result.tested_at)}</dd></div>
      </dl>
    </div>
  );
}

export default function IntegrationsSection({ role }) {
  const canManage = role === 'admin';
  const refreshSeconds = useRefreshSeconds();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [pending, setPending] = useState({});
  const [tests, setTests] = useState({});
  const [testing, setTesting] = useState('');

  const load = useCallback(async () => {
    try {
      const result = await apiFetch('/plugins');
      setData({
        plugins: Array.isArray(result.data?.plugins) ? result.data.plugins : [],
        delivery: result.data?.delivery || null,
        warnings: Array.isArray(result.data?.warnings) ? result.data.warnings : [],
      });
      setError(null);
    } catch (requestError) {
      setError(requestError);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const interval = setInterval(load, refreshSeconds * 1000);
    return () => clearInterval(interval);
  }, [load, refreshSeconds]);

  const setEnabled = async (plugin, enabled) => {
    // The switch shows the requested state while the request runs and returns
    // to the stored state if the request fails.
    setPending((current) => ({ ...current, [plugin.name]: enabled }));
    setNotice(null);
    try {
      await apiFetch(`/plugins/${encodeURIComponent(plugin.name)}/${enabled ? 'enable' : 'disable'}`, { method: 'POST' });
      await load();
      setNotice({ variant: 'success', message: `${label(plugin.name)} was ${enabled ? 'enabled' : 'disabled'}.` });
    } catch (requestError) {
      setNotice({ variant: 'danger', message: `${label(plugin.name)} was not changed: ${getApiErrorMessage(requestError)}` });
    } finally {
      setPending((current) => {
        const next = { ...current };
        delete next[plugin.name];
        return next;
      });
    }
  };

  const runTest = async (plugin) => {
    setTesting(plugin.name);
    try {
      const result = await apiFetch(`/plugins/${encodeURIComponent(plugin.name)}/test`, { method: 'POST' });
      setTests((current) => ({ ...current, [plugin.name]: result.data }));
      load();
    } catch (requestError) {
      setTests((current) => ({
        ...current,
        [plugin.name]: { ok: false, target: plugin.status?.target || null, detail: getApiErrorMessage(requestError), tested_at: new Date().toISOString() },
      }));
    } finally {
      setTesting('');
    }
  };

  const dataState = getCollectionState({ loading, error, hasData: Boolean(data) && data.plugins.length > 0 });
  const canRender = ['ready', 'partial'].includes(dataState.kind);

  return (
    <div className="admin-section">
      <header className="admin-section__header">
        <div>
          <h2>Integrations</h2>
          <p>Plugins that receive every event, and the state of their deliveries.{!canManage && ' Changing them requires administrator access.'}</p>
        </div>
      </header>
      {notice && <Banner variant={notice.variant} onDismiss={() => setNotice(null)}>{notice.message}</Banner>}
      {(data?.warnings || []).map((warning) => <Banner key={warning} variant="warning" title="Configuration problem">{warning}</Banner>)}
      {dataState.kind === 'partial' && <DataState state={dataState} onRetry={load} compact />}

      {!canRender ? (
        <DataState state={dataState} onRetry={load} emptyTitle="No plugins loaded" emptyDescription="Events are stored and shown here, and are not forwarded to another system." />
      ) : (
        <div className="admin-grid admin-grid--wide">
          {data.delivery && (
            <section className="admin-card admin-card--wide" aria-labelledby="delivery-title">
              <h3 id="delivery-title">Delivery since the API started</h3>
              <dl className="admin-counters">
                <div><dt>Waiting</dt><dd>{Number(data.delivery.queued).toLocaleString()}</dd></div>
                <div><dt>Delivered</dt><dd>{Number(data.delivery.delivered).toLocaleString()}</dd></div>
                <div><dt>Failed</dt><dd>{Number(data.delivery.failed).toLocaleString()}</dd></div>
                <div><dt>Dropped</dt><dd>{Number(data.delivery.dropped).toLocaleString()}</dd></div>
              </dl>
              <p className="admin-note">Dropped events were not handed to plugins because the delivery queue was full. They are still stored.</p>
            </section>
          )}
          {data.plugins.map((plugin) => {
            const enabled = pending[plugin.name] ?? plugin.enabled;
            return (
              <section className="admin-card" key={plugin.name} aria-labelledby={`plugin-${plugin.name}`}>
                <div className="admin-card__title">
                  <h3 id={`plugin-${plugin.name}`}>{label(plugin.name)}</h3>
                  <span className="admin-version">Version {plugin.version}</span>
                </div>
                {canManage ? (
                  <Switch
                    label="Enabled"
                    description={`${label(plugin.name)} ${enabled ? 'receives' : 'does not receive'} events.`}
                    checked={enabled}
                    disabled={plugin.name in pending}
                    onChange={(event) => setEnabled(plugin, event.target.checked)}
                  />
                ) : (
                  <p className="admin-readonly"><strong>{plugin.enabled ? 'Enabled' : 'Disabled'}</strong></p>
                )}
                <PluginStatus status={plugin.status} />
                {canManage && plugin.supports_test && (
                  <div className="admin-form__actions">
                    <Button variant="secondary" size="sm" loading={testing === plugin.name} leadingIcon={<Send />} onClick={() => runTest(plugin)}>Send test event</Button>
                  </div>
                )}
                {tests[plugin.name] && <TestResult result={tests[plugin.name]} />}
              </section>
            );
          })}
        </div>
      )}
      <p className="admin-note">Destinations and secrets are set through the environment of the deployment (<code>SIEM_WEBHOOK_URL</code>, <code>SIEM_WEBHOOK_SECRET</code>, <code>SIEM_SYSLOG_HOST</code>) and cannot be changed here. Administrative actions are written to the application log; a history of them is not available in the dashboard.</p>
    </div>
  );
}
