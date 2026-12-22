import React, { useMemo, useState } from 'react';
import { apiFetch, getApiErrorMessage } from '../utils/api';
import { useAssetRecentEvents } from '../hooks/useAssetActivity';
import { formatDateTime, relativeTime } from '../utils/formatters';
import Button from './ui/Button';
import DataState from './ui/DataState';
import Drawer from './ui/Drawer';
import { Field, Input, Select } from './ui/FormControls';
import Modal from './ui/Modal';
import './AssetManager.css';

const ASSET_TYPES = [
  { value: 'http', label: 'HTTP', port: 8080, transport: 'TCP', summary: 'Web application and API deception', template: 'Apache landing page' },
  { value: 'ftp', label: 'FTP', port: 2121, transport: 'TCP', summary: 'File transfer credential collection', template: 'Legacy file server' },
  { value: 'ssh', label: 'SSH', port: 2222, transport: 'TCP', summary: 'Interactive access and credential telemetry', template: 'Linux bastion host' },
  { value: 'dns', label: 'DNS', port: 5353, transport: 'UDP', summary: 'Name resolution reconnaissance detection', template: 'Authoritative resolver' },
  { value: 'smtp', label: 'SMTP', port: 2525, transport: 'TCP', summary: 'Mail relay probing and command capture', template: 'Corporate mail relay' },
  { value: 'mysql', label: 'MySQL', port: 3307, transport: 'TCP', summary: 'Database discovery and login telemetry', template: 'Application database' },
  { value: 'telnet', label: 'Telnet', port: 2323, transport: 'TCP', summary: 'Legacy remote access interaction', template: 'Network appliance' },
];

const initialForm = { type: 'http', port: '8080', host: '0.0.0.0', response_type: 'apache', advanced: false };
const statusLabel = (status) => status === 'error' || status === 'unhealthy' ? 'Needs attention' : status || 'unknown';
const assetType = (value) => ASSET_TYPES.find((item) => item.value === value) || ASSET_TYPES[0];
const portRangeError = (port) => (Number.isInteger(port) && port >= 1 && port <= 65535 ? '' : 'Enter a port from 1 to 65535.');
// A bounded deployment publishes only its default service ports and one
// range per transport. The API reports them with the capacity status.
const publishedPortError = (capacity, transport, port) => {
  const published = capacity?.published_ports?.[transport.toLowerCase()];
  if (!published || !Number.isInteger(port)) return '';
  const [start, end] = published.range;
  if (published.defaults.includes(port) || (port >= start && port <= end)) return '';
  return `${transport} port ${port} is not published by this deployment. Use ${published.defaults.join(', ')} or a port from ${start} to ${end}.`;
};
const formatTimestamp = (value) => formatDateTime(value);

const downloadJson = (name, payload) => {
  const url = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  URL.revokeObjectURL(url);
};

export default function AssetManager({
  assets,
  onAssetUpdate,
  canManage = false,
  dataState = { kind: assets.length > 0 ? 'ready' : 'empty', stale: false },
  refreshing = false,
  lastUpdated = null,
  activity = { counts: {}, total: 0 },
  activityError = null,
  capacity = null,
  capacityError = null,
  onActivityUpdate = () => {},
  onCapacityUpdate = () => {},
}) {
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [typeFilter, setTypeFilter] = useState('all');
  const [sort, setSort] = useState('status');
  const [view, setView] = useState('list');
  const [selected, setSelected] = useState(() => new Set());
  const [detailAsset, setDetailAsset] = useState(null);
  const [editAsset, setEditAsset] = useState(null);
  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardStep, setWizardStep] = useState(0);
  const [deployForm, setDeployForm] = useState(initialForm);
  const [confirmation, setConfirmation] = useState(null);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState(null);
  const [deployFailure, setDeployFailure] = useState(null);
  const [editFailure, setEditFailure] = useState(null);

  const hasUsableData = ['ready', 'empty', 'partial'].includes(dataState.kind);
  const mutationsDisabled = loading || refreshing || dataState.stale || !hasUsableData;
  const filteredAssets = useMemo(() => {
    const rank = { error: 0, unhealthy: 0, stopped: 1, pending: 2, running: 3 };
    return assets
      .filter((asset) => statusFilter === 'all' || asset.status === statusFilter)
      .filter((asset) => typeFilter === 'all' || asset.type === typeFilter)
      .filter((asset) => `${asset.id} ${asset.type} ${asset.config?.host} ${asset.config?.port}`.toLowerCase().includes(query.toLowerCase()))
      .sort((left, right) => {
        if (sort === 'type') return String(left.type).localeCompare(String(right.type));
        if (sort === 'port') return Number(left.config?.port || 0) - Number(right.config?.port || 0);
        if (sort === 'newest') return String(right.created_at || '').localeCompare(String(left.created_at || ''));
        return (rank[left.status] ?? 4) - (rank[right.status] ?? 4);
      });
  }, [assets, query, sort, statusFilter, typeFilter]);

  const metrics = useMemo(() => ({
    total: assets.length,
    running: assets.filter((asset) => asset.status === 'running').length,
    attention: assets.filter((asset) => ['error', 'unhealthy', 'stopped'].includes(asset.status)).length,
    events: activity.total,
  }), [activity.total, assets]);

  const openWizard = (source = null) => {
    const type = source?.type || 'http';
    const definition = assetType(type);
    setDeployForm({
      ...initialForm,
      type,
      port: String(source?.config?.port || definition.port),
      host: source?.config?.host || '0.0.0.0',
      response_type: source?.config?.response_type || 'apache',
    });
    setWizardStep(0);
    setWizardOpen(true);
  };

  const handleTypeChange = (type) => {
    const definition = assetType(type);
    setDeployForm((current) => ({ ...current, type, port: String(definition.port) }));
  };

  const port = Number(deployForm.port);
  const portConflict = assets.find((asset) => {
    const existingType = assetType(asset.type);
    return Number(asset.config?.port) === port && existingType.transport === assetType(deployForm.type).transport;
  });
  const formErrors = {
    port: portRangeError(port),
    host: deployForm.host.trim() ? '' : 'Enter a bind address.',
    conflict: portConflict ? `${assetType(deployForm.type).transport} port ${port} is already used by ${portConflict.id}. Choose another port.` : '',
    published: publishedPortError(capacity, assetType(deployForm.type).transport, port),
    capacity: !capacity ? 'Capacity check is still running.' : !capacity.available ? capacity.reasons?.[0]?.message || 'Deployment capacity is unavailable.' : '',
  };
  const preflightReady = !Object.values(formErrors).some(Boolean) && !capacityError;
  // A refusal applies to the configuration that was submitted, so it clears
  // as soon as the form changes.
  const deployKey = JSON.stringify(deployForm);
  const deployRefusal = deployFailure?.key === deployKey ? deployFailure.text : '';

  const editPort = editAsset ? Number(editAsset.config.port) : null;
  const editTransport = editAsset ? assetType(editAsset.type).transport : '';
  const editConflict = editAsset && assets.find((asset) => asset.id !== editAsset.id && Number(asset.config?.port) === editPort && assetType(asset.type).transport === editTransport);
  const editPortError = !editAsset ? '' : portRangeError(editPort)
    || (editConflict ? `${editTransport} port ${editPort} is already used by ${editConflict.id}. Choose another port.` : '')
    || publishedPortError(capacity, editTransport, editPort);
  const editKey = editAsset ? `${editAsset.id}|${editAsset.config.host}|${editAsset.config.port}` : '';
  const editRefusal = editFailure?.key === editKey ? editFailure.text : '';

  const refreshAll = async () => {
    await Promise.all([onAssetUpdate(), onActivityUpdate(), canManage ? onCapacityUpdate() : Promise.resolve()]);
  };

  const deployAsset = async () => {
    if (!preflightReady) return;
    setLoading(true);
    setMessage(null);
    const config = { host: deployForm.host.trim(), port };
    if (deployForm.type === 'http') config.response_type = deployForm.response_type;
    try {
      const result = await apiFetch('/assets', { method: 'POST', body: JSON.stringify({ type: deployForm.type, config }) });
      if (!result.success) throw new Error(result.message || 'Deployment failed');
      setMessage({ tone: 'success', text: `Successfully deployed ${deployForm.type} honeypot` });
      setWizardOpen(false);
      await refreshAll();
    } catch (error) {
      setMessage({ tone: 'error', text: `Error deploying asset: ${getApiErrorMessage(error)}` });
      setDeployFailure({ key: deployKey, text: getApiErrorMessage(error) });
    } finally {
      setLoading(false);
    }
  };

  const updateAsset = async (event) => {
    event.preventDefault();
    const nextPort = Number(editAsset.config.port);
    if (editPortError) return;
    setLoading(true);
    try {
      await apiFetch(`/assets/${encodeURIComponent(editAsset.id)}/config`, {
        method: 'PUT',
        body: JSON.stringify({ ...editAsset.config, port: nextPort }),
      });
      setMessage({ tone: 'success', text: `Configuration updated for ${editAsset.id}` });
      setEditAsset(null);
      await refreshAll();
    } catch (error) {
      setMessage({ tone: 'error', text: `Error updating asset: ${getApiErrorMessage(error)}` });
      setEditFailure({ key: editKey, text: getApiErrorMessage(error) });
    } finally {
      setLoading(false);
    }
  };

  const executeAction = async () => {
    const { action, ids } = confirmation;
    setLoading(true);
    setConfirmation(null);
    const results = await Promise.allSettled(ids.map((id) => apiFetch(
      action === 'remove' ? `/assets/${encodeURIComponent(id)}` : `/assets/${encodeURIComponent(id)}/actions/${action}`,
      { method: action === 'remove' ? 'DELETE' : 'POST' },
    )));
    const failed = results.filter((result) => result.status === 'rejected');
    setMessage(failed.length
      ? { tone: 'error', text: `${ids.length - failed.length} of ${ids.length} assets updated. ${failed.length} require attention.` }
      : { tone: 'success', text: action === 'remove' ? `Successfully removed ${ids.length} asset${ids.length === 1 ? '' : 's'}` : `${action} completed for ${ids.length} asset${ids.length === 1 ? '' : 's'}` });
    setSelected(new Set());
    setLoading(false);
    await refreshAll();
  };

  const toggleSelected = (id) => setSelected((current) => {
    const next = new Set(current);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  });

  const activeDetails = (detailAsset && assets.find((asset) => asset.id === detailAsset.id)) || detailAsset;
  const recent = useAssetRecentEvents(activeDetails?.id || null);
  const countLabel = hasUsableData ? assets.length : 'Unavailable';

  return (
    <div className="asset-manager">
      <header className="asset-workspace-header">
        <div>
          <span className="asset-eyebrow">Deception coverage</span>
          <h2>Deploy and operate assets safely</h2>
          <p>Validate capacity, monitor runtime health, and manage the full honeypot lifecycle from one workspace.</p>
        </div>
        <div className="asset-header-actions">
          <Button variant="secondary" onClick={refreshAll} disabled={loading || refreshing}>{refreshing ? 'Refreshing' : 'Refresh assets'}</Button>
          {canManage && <Button onClick={() => openWizard()} disabled={mutationsDisabled}>Deploy New Asset</Button>}
        </div>
      </header>

      {!canManage && <div className="asset-role-note"><span><strong>Viewer access:</strong> You can inspect coverage and activity. Deployment and lifecycle controls require administrator access.</span></div>}
      {dataState.stale && <DataState state={dataState} onRetry={refreshAll} compact />}
      {message && <div className={`asset-message asset-message--${message.tone}`} role="status">{message.text}</div>}

      <section className="asset-metrics" aria-label="Asset posture">
        <div><span className="asset-metric-dot" aria-hidden="true" /><span>Total assets<strong>{hasUsableData ? metrics.total : 'Unavailable'}</strong><small>Persisted inventory</small></span></div>
        <div><span className="asset-metric-dot asset-metric-dot--running" aria-hidden="true" /><span>Running<strong>{hasUsableData ? metrics.running : 'Unavailable'}</strong><small>Accepting traffic</small></span></div>
        <div><span className="asset-metric-dot asset-metric-dot--warning" aria-hidden="true" /><span>Needs attention<strong>{hasUsableData ? metrics.attention : 'Unavailable'}</strong><small>Stopped or unhealthy</small></span></div>
        <div><span className="asset-metric-dot" aria-hidden="true" /><span>Recent events<strong>{activityError ? 'Unavailable' : metrics.events}</strong><small>Past 24 hours</small></span></div>
      </section>

      {canManage && <section className={`capacity-strip ${capacity?.available ? 'capacity-strip--ready' : ''}`} aria-label="Deployment capacity">
        <span className="capacity-strip__label">Deployment preflight</span>
        {capacityError ? <strong>Capacity check unavailable</strong> : capacity ? <><strong>{capacity.available ? 'Ready for deployment' : 'Deployment blocked'}</strong><span>{capacity.usage.global_assets} of {capacity.limits.global_assets} global slots used</span>{capacity.reasons?.[0] && <span>{capacity.reasons[0].message}</span>}</> : <strong>Checking capacity</strong>}
      </section>}

      <section className="asset-collection" aria-labelledby="asset-inventory-title">
        <div className="asset-collection-heading">
          <div><h3 id="asset-inventory-title">Deployed Assets ({countLabel})</h3>{lastUpdated && <span>Updated {relativeTime(lastUpdated)}</span>}</div>
          <div className="asset-view-toggle" role="group" aria-label="Asset view">
            <button type="button" aria-pressed={view === 'list'} onClick={() => setView('list')}>List</button>
            <button type="button" aria-pressed={view === 'topology'} onClick={() => setView('topology')}>Topology</button>
          </div>
        </div>

        <div className="asset-toolbar">
          <label className="asset-search"><span className="sr-only">Search assets</span><input type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search ID, type, host, or port" aria-label="Search assets" /></label>
          <label><span>Status</span><select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)} aria-label="Filter by status"><option value="all">All statuses</option><option value="running">Running</option><option value="stopped">Stopped</option><option value="unhealthy">Unhealthy</option><option value="error">Error</option></select></label>
          <label><span>Protocol</span><select value={typeFilter} onChange={(event) => setTypeFilter(event.target.value)} aria-label="Filter by protocol"><option value="all">All protocols</option>{ASSET_TYPES.map((type) => <option key={type.value} value={type.value}>{type.label}</option>)}</select></label>
          <label><span>Sort</span><select value={sort} onChange={(event) => setSort(event.target.value)} aria-label="Sort assets"><option value="status">Attention first</option><option value="type">Protocol</option><option value="port">Port</option><option value="newest">Newest</option></select></label>
        </div>

        {canManage && selected.size > 0 && <div className="bulk-bar"><strong>{selected.size} selected</strong><Button size="sm" variant="secondary" onClick={() => setConfirmation({ action: 'restart', ids: [...selected] })}>Restart</Button><Button size="sm" variant="secondary" onClick={() => setConfirmation({ action: 'stop', ids: [...selected] })}>Stop</Button><Button size="sm" variant="danger" onClick={() => setConfirmation({ action: 'remove', ids: [...selected] })}>Remove</Button><button type="button" onClick={() => setSelected(new Set())}>Clear</button></div>}

        {!hasUsableData ? <DataState state={dataState} onRetry={refreshAll} /> : dataState.kind === 'empty' ? <DataState state={dataState} onRetry={refreshAll} emptyTitle="No assets deployed" emptyDescription="Run a capacity preflight and deploy a honeypot when you are ready to begin monitoring." /> : filteredAssets.length === 0 ? <div className="asset-filter-empty"><strong>No assets match these filters</strong><button type="button" onClick={() => { setQuery(''); setStatusFilter('all'); setTypeFilter('all'); }}>Clear filters</button></div> : view === 'topology' ? (
          <div className="asset-topology"><div className="topology-core"><strong>Open Deception Platform</strong><span>{metrics.running} active listeners</span></div><div className="topology-grid">{filteredAssets.map((asset) => <button type="button" key={asset.id} onClick={() => setDetailAsset(asset)}><span className={`asset-status asset-status--${asset.status}`} /> <strong>{assetType(asset.type).label}</strong><small>{asset.config?.host}:{asset.config?.port}</small><span>{statusLabel(asset.status)}</span></button>)}</div></div>
        ) : (
          <div className="assets-grid">
            {canManage && <label className="select-all"><input type="checkbox" checked={filteredAssets.length > 0 && filteredAssets.every((asset) => selected.has(asset.id))} onChange={(event) => setSelected(event.target.checked ? new Set(filteredAssets.map((asset) => asset.id)) : new Set())} /> Select all visible assets</label>}
            {filteredAssets.map((asset) => {
              const definition = assetType(asset.type);
              const eventCount = activity.counts[asset.id]?.eventCount || 0;
              return <article key={asset.id} className="asset-card">
                <div className="asset-card__leading">{canManage && <input type="checkbox" aria-label={`Select ${asset.id}`} checked={selected.has(asset.id)} onChange={() => toggleSelected(asset.id)} />}<span className={`asset-protocol asset-protocol--${asset.type}`}>{definition.label}</span></div>
                <div className="asset-card__identity"><div><strong>{definition.label} honeypot</strong><code title={asset.id}>{asset.id}</code></div><span className={`asset-status-label asset-status-label--${asset.status}`}><span aria-hidden="true" />{statusLabel(asset.status)}</span></div>
                <dl className="asset-card__facts"><div><dt>Listener</dt><dd>{asset.config?.host || 'Not set'}:{asset.config?.port || 'Not set'} / {definition.transport}</dd></div><div><dt>Events, 24 hours</dt><dd>{activityError ? 'Unavailable' : eventCount}</dd></div><div><dt>Last change</dt><dd>{asset.last_updated ? relativeTime(asset.last_updated) : asset.created_at ? relativeTime(asset.created_at) : 'Not recorded'}</dd></div></dl>
                <div className="asset-card__actions"><Button size="sm" variant="secondary" onClick={() => setDetailAsset(asset)}>Inspect</Button>{canManage && <><Button size="sm" variant="ghost" onClick={() => setEditAsset({ ...asset, config: { ...asset.config } })} disabled={mutationsDisabled}>Edit</Button><Button size="sm" variant="ghost" onClick={() => setConfirmation({ action: asset.status === 'running' ? 'restart' : 'start', ids: [asset.id] })} disabled={mutationsDisabled}>{asset.status === 'running' ? 'Restart' : 'Start'}</Button><Button size="sm" variant="ghost" onClick={() => openWizard(asset)} disabled={mutationsDisabled}>Clone</Button><Button size="sm" variant="ghost" onClick={() => setConfirmation({ action: 'remove', ids: [asset.id] })} disabled={mutationsDisabled}>Remove</Button></>}</div>
              </article>;
            })}
          </div>
        )}
      </section>

      <Modal isOpen={wizardOpen} onClose={() => !loading && setWizardOpen(false)} title="Deploy deception asset" className="asset-wizard">
        <ol className="wizard-steps" aria-label="Deployment progress"><li aria-current={wizardStep === 0 ? 'step' : undefined}>1 Protocol</li><li aria-current={wizardStep === 1 ? 'step' : undefined}>2 Network</li><li aria-current={wizardStep === 2 ? 'step' : undefined}>3 Review</li></ol>
        {wizardStep === 0 && <div className="protocol-picker" role="radiogroup" aria-label="Honeypot protocol">{ASSET_TYPES.map((type) => <label key={type.value} className={deployForm.type === type.value ? 'is-selected' : ''}><input type="radio" name="asset-type" value={type.value} checked={deployForm.type === type.value} onChange={() => handleTypeChange(type.value)} /><strong>{type.label}</strong><span>{type.summary}</span><small>{type.template}</small></label>)}</div>}
        {wizardStep === 1 && <div className="wizard-fields"><Field label="Listener port" required error={formErrors.port || formErrors.conflict || formErrors.published} hint={`${assetType(deployForm.type).transport} listener, recommended ${assetType(deployForm.type).port}.`}><Input type="number" min="1" max="65535" value={deployForm.port} onChange={(event) => setDeployForm((current) => ({ ...current, port: event.target.value }))} /></Field><Field label="Bind address" required error={formErrors.host} hint="Use 0.0.0.0 to accept traffic on published interfaces."><Input value={deployForm.host} onChange={(event) => setDeployForm((current) => ({ ...current, host: event.target.value }))} /></Field>{deployForm.type === 'http' && <Field label="Web response template" hint="Choose the page presented to visitors."><Select value={deployForm.response_type} onChange={(event) => setDeployForm((current) => ({ ...current, response_type: event.target.value }))}><option value="apache">Apache default page</option><option value="nginx">Nginx welcome page</option><option value="custom">Generic application</option></Select></Field>}<details><summary>Advanced configuration</summary><p>Runtime changes replace the listener safely. Network policy and port publishing remain controlled by the platform environment.</p></details></div>}
        {wizardStep === 2 && <div className="preflight-review">{deployRefusal ? <div className="preflight-result preflight-result--fail" role="alert"><strong>Deployment refused</strong><span>{deployRefusal}</span></div> : <div className={`preflight-result ${preflightReady ? 'preflight-result--pass' : 'preflight-result--fail'}`}><strong>{preflightReady ? 'Preflight passed' : 'Correct the items below'}</strong><span>{preflightReady ? 'Capacity, listener, protocol, and configuration checks are ready.' : Object.values(formErrors).find(Boolean) || 'Capacity information could not be verified.'}</span></div>}<dl><div><dt>Protocol</dt><dd>{assetType(deployForm.type).label} / {assetType(deployForm.type).transport}</dd></div><div><dt>Listener</dt><dd>{deployForm.host}:{deployForm.port}</dd></div><div><dt>Template</dt><dd>{assetType(deployForm.type).template}</dd></div><div><dt>Capacity</dt><dd>{capacity ? `${capacity.usage.global_assets} of ${capacity.limits.global_assets} slots used` : 'Unavailable'}</dd></div></dl></div>}
        <div className="wizard-actions"><Button variant="secondary" onClick={() => wizardStep === 0 ? setWizardOpen(false) : setWizardStep((step) => step - 1)} disabled={loading}>{wizardStep === 0 ? 'Cancel' : 'Back'}</Button>{wizardStep < 2 ? <Button onClick={() => setWizardStep((step) => step + 1)} disabled={wizardStep === 1 && Boolean(formErrors.port || formErrors.host || formErrors.conflict || formErrors.published)}>Continue</Button> : <Button onClick={deployAsset} disabled={!preflightReady} loading={loading}>Deploy asset</Button>}</div>
      </Modal>

      <Drawer isOpen={Boolean(activeDetails)} onClose={() => setDetailAsset(null)} title="Asset details">
        {activeDetails && <div className="asset-detail"><div className="asset-detail__hero"><span className={`asset-protocol asset-protocol--${activeDetails.type}`}>{assetType(activeDetails.type).label}</span><div><h3>{assetType(activeDetails.type).label} honeypot</h3><code>{activeDetails.id}</code></div><span className={`asset-status-label asset-status-label--${activeDetails.status}`}><span />{statusLabel(activeDetails.status)}</span></div><section><h4>Runtime and configuration</h4><dl><div><dt>Status</dt><dd>{activeDetails.status}</dd></div><div><dt>Host</dt><dd>{activeDetails.config?.host || 'Not set'}</dd></div><div><dt>Port</dt><dd>{activeDetails.config?.port || 'Not set'}</dd></div><div><dt>Created</dt><dd>{formatTimestamp(activeDetails.created_at)}</dd></div><div><dt>Last updated</dt><dd>{formatTimestamp(activeDetails.last_updated)}</dd></div><div><dt>Owner</dt><dd>{activeDetails.owner || 'System'}</dd></div></dl></section><section><div className="asset-detail__section-title"><h4>Recent traffic</h4><span>{recent.error || recent.loading ? '' : recent.total > recent.events.length ? `Latest ${recent.events.length} of ${recent.total} events` : `${recent.total} ${recent.total === 1 ? 'event' : 'events'}`}</span></div>{recent.error ? <p>Traffic history is temporarily unavailable.</p> : recent.loading ? <p>Loading recent events.</p> : recent.events.length === 0 ? <p>No events recorded for this asset.</p> : <ul className="asset-event-list">{recent.events.map((event, index) => <li key={event.id || `${event.timestamp}-${index}`}><span className={`event-severity event-severity--${event.severity}`} /> <div><strong>{String(event.event_type || 'event').replaceAll('_', ' ')}</strong><span>{event.source_ip || 'Unknown source'} · {formatTimestamp(event.timestamp)}</span></div></li>)}</ul>}</section><section><div className="asset-detail__section-title"><h4>Audit and export</h4><Button size="sm" variant="secondary" onClick={() => downloadJson(`${activeDetails.id}.json`, activeDetails)}>Export JSON</Button></div><p>Last lifecycle action: <strong>{activeDetails.last_action || 'Deployment'}</strong></p></section></div>}
      </Drawer>

      <Modal isOpen={Boolean(editAsset)} onClose={() => !loading && setEditAsset(null)} title="Edit asset configuration">
        {editAsset && <form className="wizard-fields" onSubmit={updateAsset}><p className="form-impact">Saving performs a controlled listener replacement. If startup fails, the previous runtime and configuration are restored.</p><Field label="Bind address" required><Input value={editAsset.config.host || ''} onChange={(event) => setEditAsset((current) => ({ ...current, config: { ...current.config, host: event.target.value } }))} /></Field><Field label="Listener port" required error={editPortError || editRefusal}><Input type="number" min="1" max="65535" value={editAsset.config.port || ''} onChange={(event) => setEditAsset((current) => ({ ...current, config: { ...current.config, port: event.target.value } }))} /></Field><div className="wizard-actions"><Button variant="secondary" onClick={() => setEditAsset(null)}>Cancel</Button><Button type="submit" loading={loading} disabled={Boolean(editPortError)}>Save and restart</Button></div></form>}
      </Modal>

      <Modal isOpen={Boolean(confirmation)} onClose={() => !loading && setConfirmation(null)} title={`Confirm ${confirmation?.action || 'action'}`}>
        {confirmation && <div className="confirmation"><div className="confirmation__warning"><span><strong>{confirmation.action === 'remove' ? 'This permanently removes persisted configuration.' : `This will ${confirmation.action} the selected runtime listeners.`}</strong><small>Exact scope: {confirmation.ids.length} asset{confirmation.ids.length === 1 ? '' : 's'}</small></span></div><ul>{confirmation.ids.map((id) => <li key={id}><code>{id}</code></li>)}</ul><div className="wizard-actions"><Button variant="secondary" onClick={() => setConfirmation(null)}>Cancel</Button><Button variant={confirmation.action === 'remove' ? 'danger' : 'primary'} onClick={executeAction} loading={loading}>Confirm {confirmation.action}</Button></div></div>}
      </Modal>
    </div>
  );
}
