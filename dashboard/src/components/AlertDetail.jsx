import React, { useEffect, useMemo, useState } from 'react';
import { Clipboard, Download, Eye, EyeOff, Link2, LockKeyhole } from 'lucide-react';

import Button from './ui/Button';
import Drawer from './ui/Drawer';
import './AlertDetail.css';

const text = (value) => value == null || value === '' ? 'Not recorded' : String(value);
const label = (value) => String(value || 'unknown').replaceAll('_', ' ');
const protocolFor = (event) => String(event?.protocol || event?.honeypot_type || 'unknown').toLowerCase();
const timestamp = (value) => {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Timestamp unavailable' : date.toLocaleString();
};

function downloadJson(event) {
  const blob = new Blob([JSON.stringify(event, null, 2)], { type: 'application/json' });
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = href;
  anchor.download = `event-${event.id || 'evidence'}.json`;
  anchor.click();
  URL.revokeObjectURL(href);
}

export default function AlertDetail({ alert, events = [], relatedTotal = events.length, assets = [], role = 'viewer', onClose, onPivot }) {
  const [tab, setTab] = useState('summary');
  const [showSecret, setShowSecret] = useState(false);
  useEffect(() => { setTab('summary'); setShowSecret(false); }, [alert?.id]);

  const related = useMemo(() => {
    if (!alert) return [];
    const values = events.filter((event) => {
      if (alert.session_id) return event.session_id === alert.session_id;
      return alert.source_ip && event.source_ip === alert.source_ip;
    });
    return [...values].sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
  }, [alert, events]);
  const asset = assets.find((item) => item.id === alert?.honeypot_id);
  const data = alert?.data && typeof alert.data === 'object' ? alert.data : {};
  const username = data.username || data.user;
  const password = data.password || data.passwd || data.credential;

  const copyEvidence = async () => {
    const value = JSON.stringify(alert, null, 2);
    if (navigator.clipboard) await navigator.clipboard.writeText(value);
  };

  return (
    <Drawer isOpen={Boolean(alert)} onClose={onClose} title="Investigation detail">
      {alert && <article className="investigation-detail">
        <header className="detail-hero">
          <div><span className={`severity-mark severity-mark--${alert.severity || 'unknown'}`}><span aria-hidden="true" />{alert.severity || 'unknown'}</span></div>
          <h2>{label(alert.event_type)}</h2>
          <p>{alert.message || `Activity captured by the ${protocolFor(alert).toUpperCase()} deception service.`}</p>
          <code>Event {text(alert.id)}</code>
        </header>

        <nav className="detail-tabs" aria-label="Investigation detail sections">
          {['summary', 'timeline', 'raw'].map((value) => <button key={value} type="button" aria-current={tab === value ? 'page' : undefined} onClick={() => setTab(value)}>{value}</button>)}
        </nav>

        {tab === 'summary' && <div className="detail-sections">
          <section><h3>Normalized evidence</h3><dl className="evidence-grid">
            <div><dt>Exact timestamp</dt><dd><time dateTime={alert.timestamp}>{timestamp(alert.timestamp)}</time></dd></div>
            <div><dt>Source</dt><dd><code>{text(alert.source_ip)}{alert.source_port ? `:${alert.source_port}` : ''}</code></dd></div>
            <div><dt>Protocol</dt><dd>{protocolFor(alert).toUpperCase()}</dd></div>
            <div><dt>Session</dt><dd><code>{text(alert.session_id)}</code></dd></div>
            <div><dt>Asset</dt><dd><code>{text(alert.honeypot_id)}</code></dd></div>
            <div><dt>Asset state</dt><dd>{asset ? `${asset.type.toUpperCase()} · ${asset.status}` : 'Context unavailable'}</dd></div>
          </dl></section>

          <section><h3>Correlation pivots</h3><div className="pivot-grid">
            <Button variant="secondary" size="sm" disabled={!alert.source_ip} onClick={() => onPivot('source', alert.source_ip)} leadingIcon={<Link2 />}>Source activity</Button>
            <Button variant="secondary" size="sm" disabled={!alert.session_id} onClick={() => onPivot('session', alert.session_id)} leadingIcon={<Link2 />}>Session timeline</Button>
            <Button variant="secondary" size="sm" disabled={!alert.honeypot_id} onClick={() => onPivot('asset', alert.honeypot_id)} leadingIcon={<Link2 />}>Asset events</Button>
            <Button variant="secondary" size="sm" onClick={() => onPivot('protocol', protocolFor(alert))} leadingIcon={<Link2 />}>Protocol activity</Button>
          </div></section>

          <section><h3>Captured credential context</h3>{role !== 'admin' ? <div className="restricted-evidence"><LockKeyhole aria-hidden="true" /><div><strong>Restricted to administrators</strong><p>Credential values are redacted by the API for viewer sessions.</p></div></div> : !username && !password ? <p className="detail-muted">No credential fields were captured in this event.</p> : <dl className="credential-evidence"><div><dt>Username</dt><dd><code>{text(username)}</code></dd></div><div><dt>Password</dt><dd><code>{showSecret ? text(password) : '••••••••'}</code><button type="button" onClick={() => setShowSecret((value) => !value)} aria-label={showSecret ? 'Hide captured password' : 'Reveal captured password'}>{showSecret ? <EyeOff aria-hidden="true" /> : <Eye aria-hidden="true" />}</button></dd></div></dl>}</section>

          <section><h3>Workflow record</h3><div className="workflow-unavailable"><strong>Not configured</strong><p>Case assignment, notes, tags, and audit history are not configured by this deployment. Event evidence remains immutable.</p></div></section>
        </div>}

        {tab === 'timeline' && <section className="timeline-section"><div><h3>{alert.session_id ? 'Session timeline' : 'Related source activity'}</h3><span>{relatedTotal > related.length ? `First ${related.length} of ${relatedTotal} correlated events` : `${related.length} correlated ${related.length === 1 ? 'event' : 'events'}`}</span></div>{related.length === 0 ? <p>No related events are available in the retention window.</p> : <ol>{related.map((event) => <li key={`${event.id}-${event.timestamp}`}><span className={`timeline-dot timeline-dot--${event.severity}`} aria-hidden="true" /><div><time dateTime={event.timestamp}>{timestamp(event.timestamp)}</time><strong>{label(event.event_type)}</strong><small>{protocolFor(event).toUpperCase()} · {text(event.honeypot_id)}</small></div></li>)}</ol>}</section>}

        {tab === 'raw' && <section className="raw-evidence"><h3>Raw event evidence</h3><p>Rendered as plain text. Values are never interpreted as markup.</p><pre>{JSON.stringify(alert, null, 2)}</pre></section>}

        <footer className="detail-actions"><Button variant="secondary" size="sm" onClick={copyEvidence} leadingIcon={<Clipboard />}>Copy evidence</Button><Button variant="secondary" size="sm" onClick={() => downloadJson(alert)} leadingIcon={<Download />}>Export JSON</Button></footer>
      </article>}
    </Drawer>
  );
}
